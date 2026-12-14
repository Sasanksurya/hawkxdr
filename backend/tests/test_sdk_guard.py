"""The SDK guard client, against the real API and against servers that fail."""

import asyncio
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
import pytest

from hawkxdr.api.app import create_app
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.settings import ApiSettings
from hawkxdr.tenants import guard_settings
from hawkxdr_sdk import ClientFailMode, GuardResult, HawkXDRClient, HawkXDRError, Signer
from tests.conftest import Tenant, make_tenant
from tests.test_guard import MARKER, record, signer_for, stub_engine, with_guard_key, with_settings

FAIL_MODES: list[tuple[ClientFailMode, str]] = [("closed", "block"), ("open", "allow")]


@pytest.fixture
async def tenant(factory: SessionFactory) -> Tenant:
    return await with_guard_key(factory, await make_tenant(factory))


@asynccontextmanager
async def sdk(
    settings: ApiSettings, signer: Signer, **options: Any
) -> AsyncIterator[HawkXDRClient]:
    """Yield an SDK client wired to a started application."""
    api = create_app(settings)
    async with api.router.lifespan_context(api):
        # Generous by default: these tests are not about the timeout.
        options.setdefault("guard_timeout_seconds", 10.0)
        transport = httpx.ASGITransport(app=api)
        async with HawkXDRClient("http://test", signer, transport=transport, **options) as client:
            yield client


def stubbed(handler: Any, **options: Any) -> HawkXDRClient:
    signer = Signer("key", "hsk_0000000000000000", "secret")
    return HawkXDRClient("http://test", signer, transport=httpx.MockTransport(handler), **options)


async def test_allow_and_block(
    api_settings: ApiSettings, factory: SessionFactory, tenant: Tenant
) -> None:
    settings = with_settings(api_settings, guard_max_content_bytes=16)
    async with sdk(settings, signer_for(tenant)) as client:
        allowed = await client.guard.check(
            "input", "hello", session_id="s-1", actor_id="a-1", metadata={"n": 1}
        )
        blocked = await client.guard.check(
            "tool_call", "x" * 17, tool={"name": "search", "arguments": {"q": "y"}}
        )

    assert (allowed.action, allowed.allowed, allowed.matches) == ("allow", True, ())
    assert (allowed.client_failure, allowed.would_have_action) == (None, None)
    assert (blocked.action, blocked.allowed) == ("block", False)
    assert blocked.matches[0].rule_id
    assert blocked.matches[0].severity
    assert blocked.decision_id is not None
    row = await record(factory, tenant, blocked.decision_id)
    assert (row.tool_name, row.action) == ("search", "block")


async def test_dry_run_and_kill_switch_results(
    api_settings: ApiSettings, factory: SessionFactory, tenant: Tenant
) -> None:
    settings = with_settings(
        api_settings, guard_max_content_bytes=1, guard_settings_cache_seconds=0.001
    )
    await guard_settings.change(factory, tenant.org_id, "test", dry_run=True)
    async with sdk(settings, signer_for(tenant)) as client:
        dry = await client.guard.check("input", "two bytes")
        await guard_settings.change(factory, tenant.org_id, "test", kill_switch=True)
        await asyncio.sleep(0.01)
        bypassed = await client.guard.check("input", "two bytes")

    assert (dry.action, dry.would_have_action, dry.bypassed) == ("allow", "block", False)
    assert (bypassed.action, bypassed.would_have_action, bypassed.bypassed) == ("allow", None, True)


def assert_client_failure(result: GuardResult, action: str, reason: str) -> None:
    assert (result.action, result.client_failure) == (action, reason)
    assert (result.decision_id, result.matches, result.engine_error) == (None, (), False)


@pytest.mark.parametrize(("mode", "action"), FAIL_MODES)
async def test_timeout(mode: ClientFailMode, action: str) -> None:
    signer = Signer("key", "hsk_0000000000000000", "secret")
    async with (
        stub_engine(None) as url,
        HawkXDRClient(url, signer, guard_timeout_seconds=0.2, guard_fail_mode=mode) as client,
    ):
        started = time.monotonic()
        result = await client.guard.check("input", "hello")
    assert time.monotonic() - started < 3
    assert_client_failure(result, action, "timeout")


@pytest.mark.parametrize(("mode", "action"), FAIL_MODES)
async def test_network_error(mode: ClientFailMode, action: str) -> None:
    signer = Signer("key", "hsk_0000000000000000", "secret")
    async with HawkXDRClient("http://127.0.0.1:1", signer, guard_fail_mode=mode) as client:
        assert_client_failure(await client.guard.check("input", "hello"), action, "network")


@pytest.mark.parametrize(("mode", "action"), FAIL_MODES)
async def test_server_503(
    api_settings: ApiSettings, tenant: Tenant, mode: ClientFailMode, action: str
) -> None:
    # Without the nonce store the real server refuses with 503.
    settings = with_settings(api_settings, redis_url="redis://127.0.0.1:1/0")
    async with sdk(settings, signer_for(tenant), guard_fail_mode=mode) as client:
        assert_client_failure(await client.guard.check("input", "hello"), action, "http_503")


@pytest.mark.parametrize(
    ("response", "reason"),
    [
        (httpx.Response(500), "http_500"),
        (httpx.Response(502), "http_502"),
        (httpx.Response(408), "http_408"),
        (httpx.Response(429), "http_429"),
        (httpx.Response(302), "http_302"),
        (httpx.Response(200, text="<html>"), "bad_response"),
        (httpx.Response(200, json=[]), "bad_response"),
        (httpx.Response(200, json={"action": "allow"}), "bad_response"),
        (
            httpx.Response(
                200,
                json={"action": "maybe", "decision_id": "d", "matches": [], "engine_error": False},
            ),
            "bad_response",
        ),
    ],
)
async def test_other_failures_use_the_fail_mode(response: httpx.Response, reason: str) -> None:
    async with stubbed(lambda request: response) as client:
        assert_client_failure(await client.guard.check("input", "hello"), "block", reason)


async def test_refused_requests_raise_without_the_body(
    api_settings: ApiSettings, tenant: Tenant
) -> None:
    unauthorised = Signer(tenant.key.raw, tenant.secret.key_id, "not-the-secret")
    async with sdk(api_settings, unauthorised, guard_fail_mode="open") as client:
        with pytest.raises(HawkXDRError) as refused:
            await client.guard.check("input", MARKER)
    assert refused.value.status_code == 401
    async with sdk(api_settings, signer_for(tenant), guard_fail_mode="open") as client:
        with pytest.raises(HawkXDRError) as invalid:
            await client.guard.check("input", MARKER, session_id="")
    assert str(invalid.value) == "HawkXDR returned 422"


def test_unknown_fail_mode_is_refused() -> None:
    with pytest.raises(ValueError, match="fail_mode"):
        stubbed(lambda request: httpx.Response(200), guard_fail_mode="Open")


async def test_content_is_never_logged(
    api_settings: ApiSettings, tenant: Tenant, capsys: pytest.CaptureFixture[str]
) -> None:
    def broken(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"cannot send {request.content!r}")

    # The application routes every log, the SDK's and httpx's included, to stderr.
    settings = with_settings(api_settings, log_level="DEBUG")
    async with sdk(settings, signer_for(tenant)) as client:
        await client.guard.check("input", MARKER, metadata={"note": MARKER})
        async with stubbed(broken) as failing:
            await failing.guard.check("input", MARKER)
        async with stubbed(lambda request: httpx.Response(200, text=MARKER)) as garbled:
            await garbled.guard.check("input", MARKER)

    captured = capsys.readouterr()
    logs = captured.out + captured.err
    assert logs.count("guard check got no decision") == 2
    assert MARKER not in logs
