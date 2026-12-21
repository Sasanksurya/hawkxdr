"""Stage 8c: refused API keys and agent tokens are counted per address, then throttled.

The limit is set to 3 here. Valid credentials must be served at any count, and the guard
endpoint must never answer 429.
"""

import json
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import Any

import httpx
import pytest
import uvicorn

from hawkxdr.api.app import create_app
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.settings import ApiSettings
from hawkxdr.mcp_gateway import __main__ as gateway_main
from hawkxdr.tenants import service
from hawkxdr_sdk import Signer
from hawkxdr_sim.scenarios.abuse import FAILED_AUTH_LIMIT
from tests.conftest import Postgres, Tenant
from tests.mcp_support import (
    FakeUpstream,
    World,
    build_world,
    fake_upstream,
    gateway_settings,
    running_gateway,
)

LIMIT = 3
EVENTS = "/v1/events"
GUARD = "/v1/guard/check"
NO_REDIS = "redis://127.0.0.1:1/0"
BATCH = json.dumps(
    {
        "events": [
            {
                "event_id": "throttle-1",
                "type": "auth.login",
                "occurred_at": "2026-01-01T00:00:00+00:00",
                "actor": {"type": "user", "id": "someone"},
            }
        ]
    }
).encode()
CHECK = json.dumps({"stage": "input", "content": "hello"}).encode()


def _settings(api_settings: ApiSettings, **changes: Any) -> ApiSettings:
    return api_settings.model_copy(update={"auth_failed_rate_per_minute": LIMIT, **changes})


@asynccontextmanager
async def _client(
    settings: ApiSettings, peer: str = "192.0.2.10"
) -> AsyncIterator[httpx.AsyncClient]:
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, client=(peer, 50000))
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield client


async def _post(
    client: httpx.AsyncClient,
    signer: Signer,
    path: str,
    body: bytes,
    headers: dict[str, str] | None = None,
) -> httpx.Response:
    signed = signer.headers("POST", path, body)
    return await client.post(path, content=body, headers={**signed, **(headers or {})})


def _signers(tenant: Tenant) -> tuple[Signer, Signer]:
    """Return the tenant's signer and one with a made-up API key."""
    good = Signer(tenant.key.raw, tenant.secret.key_id, tenant.secret.raw)
    bad = Signer("hxk_" + "0" * 64, tenant.secret.key_id, tenant.secret.raw)
    return good, bad


def test_the_simulator_uses_the_default_limit() -> None:
    assert ApiSettings.model_fields["auth_failed_rate_per_minute"].default == FAILED_AUTH_LIMIT


async def test_refused_keys_are_throttled_and_valid_ones_still_served(
    api_settings: ApiSettings, tenant: Tenant, capsys: pytest.CaptureFixture[str]
) -> None:
    good, bad = _signers(tenant)
    async with _client(_settings(api_settings)) as client:
        first = [(await _post(client, bad, EVENTS, BATCH)).status_code for _ in range(LIMIT)]
        over = await _post(client, bad, EVENTS, BATCH)
        served = await _post(client, good, EVENTS, BATCH)
        further = [(await _post(client, bad, EVENTS, BATCH)).status_code for _ in range(3)]

    assert first == [401] * LIMIT
    assert (over.status_code, over.json()) == (429, {"detail": "rate_limited"})
    assert 1 <= int(over.headers["retry-after"]) <= 60
    assert served.status_code == 202
    assert further == [429] * 3
    logs = capsys.readouterr().err
    events = [json.loads(line)["event"] for line in logs.splitlines()]
    # One line per refusal up to the limit, then one for the throttle and no more.
    assert events.count("request_rejected") == LIMIT
    assert events.count("auth_failures_throttled") == 1
    assert bad.api_key not in logs


async def test_the_guard_endpoint_counts_but_never_answers_429(
    api_settings: ApiSettings, factory: SessionFactory, tenant: Tenant
) -> None:
    _, bad = _signers(tenant)
    key = await service.issue_api_key(
        factory, tenant.org_id, tenant.app_id, "guard", ["guard:check"], timedelta(days=1)
    )
    good = Signer(key.raw, tenant.secret.key_id, tenant.secret.raw)
    async with _client(_settings(api_settings)) as client:
        guard = [(await _post(client, bad, GUARD, CHECK)).status_code for _ in range(LIMIT + 3)]
        # Those were counted: the same address is now over the limit at intake.
        intake = await _post(client, bad, EVENTS, BATCH)
        allowed = await _post(client, good, GUARD, CHECK)

    assert guard == [401] * (LIMIT + 3)
    assert intake.status_code == 429
    assert allowed.status_code == 200


async def test_the_count_is_per_address_and_no_header_changes_the_address(
    api_settings: ApiSettings, tenant: Tenant
) -> None:
    _, bad = _signers(tenant)
    settings = _settings(api_settings)
    async with _client(settings, "192.0.2.20") as client:
        statuses = [
            (
                await _post(
                    client, bad, EVENTS, BATCH, {"X-Forwarded-For": f"198.51.100.{attempt}"}
                )
            ).status_code
            for attempt in range(LIMIT + 1)
        ]
    async with _client(settings, "192.0.2.21") as client:
        other = await _post(client, bad, EVENTS, BATCH)

    assert statuses == [401] * LIMIT + [429]
    assert other.status_code == 401


async def test_without_the_counter_a_refused_key_is_still_refused(
    api_settings: ApiSettings, tenant: Tenant
) -> None:
    _, bad = _signers(tenant)
    settings = _settings(api_settings, redis_url=NO_REDIS, redis_timeout_seconds=0.5)
    async with _client(settings) as client:
        statuses = [(await _post(client, bad, EVENTS, BATCH)).status_code for _ in range(LIMIT + 2)]
    assert statuses == [401] * (LIMIT + 2)


@pytest.fixture
def fake() -> Iterator[FakeUpstream]:
    with fake_upstream(echo="Echoes text.") as server:
        yield server


@pytest.fixture
async def world(
    factory: SessionFactory, postgres: Postgres, opa_url: str, tenant: Tenant, fake: FakeUpstream
) -> AsyncIterator[World]:
    built = await build_world(factory, postgres, opa_url, tenant, fake)
    yield built
    await built.close()


async def _rpc(url: str, token: str | None) -> httpx.Response:
    headers = {"Accept": "application/json, text/event-stream"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
    async with httpx.AsyncClient(trust_env=False) as client:
        return await client.post(url, json=request, headers=headers)


@pytest.mark.parametrize("token", [None, "hxa_made_up"], ids=["no token", "unknown token"])
async def test_the_gateway_throttles_refused_tokens_and_serves_valid_ones(
    world: World, postgres: Postgres, opa_url: str, redis_url: str, token: str | None
) -> None:
    issued = await world.issue("echo")
    settings = gateway_settings(
        postgres, opa_url, redis_url=redis_url, auth_failed_rate_per_minute=LIMIT
    )
    with running_gateway(settings) as url:
        first = [(await _rpc(url, token)).status_code for _ in range(LIMIT)]
        over = await _rpc(url, token)
        served = await _rpc(url, issued.raw)
        further = await _rpc(url, token)

    assert first == [401] * LIMIT
    assert over.status_code == 429
    assert 1 <= int(over.headers["retry-after"]) <= 60
    assert served.status_code == 200
    assert further.status_code == 429


async def test_without_redis_the_gateway_serves_valid_tokens_and_refuses_bad_ones(
    world: World, postgres: Postgres, opa_url: str
) -> None:
    issued = await world.issue("echo")
    settings = gateway_settings(
        postgres, opa_url, redis_timeout_seconds=0.5, auth_failed_rate_per_minute=LIMIT
    )
    with running_gateway(settings) as url:
        bad = [(await _rpc(url, "hxa_made_up")).status_code for _ in range(LIMIT + 2)]
        served = await _rpc(url, issued.raw)

    assert bad == [401] * (LIMIT + 2)
    assert served.status_code == 200


def test_the_gateway_does_not_trust_forwarded_headers(
    postgres: Postgres, opa_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}
    settings = gateway_settings(postgres, opa_url)
    monkeypatch.setattr(gateway_main, "McpGatewaySettings", lambda: settings)
    monkeypatch.setattr(gateway_main, "configure_logging", lambda level: None)
    monkeypatch.setattr(uvicorn, "run", lambda app, **kwargs: seen.update(kwargs))
    gateway_main.main()
    assert seen["proxy_headers"] is False
