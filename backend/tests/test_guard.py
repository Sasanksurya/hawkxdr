"""The inline guard, against a real OPA, Postgres and Redis."""

import asyncio
import hashlib
import json
import re
import shutil
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from redis.asyncio import Redis
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import create_async_engine
from testcontainers.core.container import DockerContainer

from hawkxdr.core import tracing
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import GuardDecisionRecord, OutboxMessage
from hawkxdr.core.db.session import tenant_session
from hawkxdr.core.settings import ApiSettings
from hawkxdr.event_bus import Envelope
from hawkxdr.guard.base import FailMode
from hawkxdr.incidents.engine import Correlator
from hawkxdr.tenants import guard_settings, service
from hawkxdr.workers import HandlerRegistry
from hawkxdr.workers.processing import PermanentError, process
from hawkxdr_sdk import Signer
from tests.conftest import (
    BACKEND,
    OPA_ARGS,
    OPA_IMAGE,
    POLICIES,
    Postgres,
    Tenant,
    client_for,
    make_tenant,
    opa_server,
)
from tests.pipeline import Pipeline, empty_outbox, eventually, processed

PATH = "/v1/guard/check"
UNAUTHORIZED = (401, {"detail": "unauthorized"})
MARKER = "content-that-must-never-be-kept-7f3a9c"


async def with_guard_key(factory: SessionFactory, tenant: Tenant) -> Tenant:
    key = await service.issue_api_key(
        factory, tenant.org_id, tenant.app_id, "guard", ["guard:check"]
    )
    return replace(tenant, key=key)


@pytest.fixture
async def tenant(factory: SessionFactory) -> Tenant:
    return await with_guard_key(factory, await make_tenant(factory))


@pytest.fixture
async def other_tenant(factory: SessionFactory) -> Tenant:
    return await with_guard_key(factory, await make_tenant(factory))


def signer_for(tenant: Tenant) -> Signer:
    return Signer(tenant.key.raw, tenant.secret.key_id, tenant.secret.raw)


def body_of(content: str = "What is the weather?", **changes: Any) -> bytes:
    return json.dumps({"stage": "input", "content": content, **changes}).encode()


async def send(
    client: httpx.AsyncClient, tenant: Tenant, body: bytes | None = None
) -> tuple[int, Any]:
    payload = body_of() if body is None else body
    headers = signer_for(tenant).headers("POST", PATH, payload)
    response = await client.post(PATH, content=payload, headers=headers)
    return response.status_code, response.json()


async def check(settings: ApiSettings, tenant: Tenant, body: bytes | None = None) -> Any:
    async with client_for(settings) as client:
        status, result = await send(client, tenant, body)
    assert status == 200, result
    return result


def with_settings(settings: ApiSettings, **changes: Any) -> ApiSettings:
    return ApiSettings.model_validate({**settings.model_dump(), **changes})


async def decision_ids(factory: SessionFactory, tenant: Tenant) -> set[UUID]:
    async with tenant_session(factory, tenant.org_id) as session:
        return set(await session.scalars(select(GuardDecisionRecord.id)))


async def record(factory: SessionFactory, tenant: Tenant, decision_id: str) -> GuardDecisionRecord:
    async with tenant_session(factory, tenant.org_id) as session:
        return (
            await session.scalars(
                select(GuardDecisionRecord).where(GuardDecisionRecord.id == UUID(decision_id))
            )
        ).one()


async def test_normal_content_is_allowed_and_recorded(
    api_settings: ApiSettings, factory: SessionFactory, tenant: Tenant
) -> None:
    content = "Wie ist das Wetter in München?"
    body = body_of(content, session_id="s-1", actor_id="user-1", metadata={"model": "m", "n": 1})
    result = await check(api_settings, tenant, body)

    assert result == {
        "decision_id": result["decision_id"],
        "action": "allow",
        "matches": [],
        "engine_error": False,
        "bypassed": False,
        "would_have_action": None,
    }
    row = await record(factory, tenant, result["decision_id"])
    assert (row.app_id, row.stage, row.action) == (tenant.app_id, "input", "allow")
    assert row.content_sha256 == hashlib.sha256(content.encode()).hexdigest()
    assert row.content_length == len(content.encode())
    assert (row.session_id, row.actor_id, row.tool_name, row.engine_error) == (
        "s-1",
        "user-1",
        None,
        False,
    )
    async with tenant_session(factory, tenant.org_id) as session:
        message = (
            await session.scalars(
                select(OutboxMessage).where(OutboxMessage.topic == "guard.decisions")
            )
        ).one()
    assert message.payload == {
        "event_row_id": result["decision_id"],
        "received_at": row.created_at.isoformat(),
        "app_id": str(tenant.app_id),
        "type": "guard.decision",
    }


@pytest.mark.parametrize("stage", ["output", "tool_call"])
async def test_other_stages_and_tool_calls_are_allowed(
    api_settings: ApiSettings, factory: SessionFactory, tenant: Tenant, stage: str
) -> None:
    body = body_of("", stage=stage, tool={"name": "search", "arguments": {"q": ["a", 1]}})
    result = await check(api_settings, tenant, body)
    assert result["action"] == "allow"
    row = await record(factory, tenant, result["decision_id"])
    assert (row.stage, row.tool_name) == (stage, "search")


@pytest.mark.parametrize(
    ("content", "action"),
    [("x" * 100, "allow"), ("x" * 101, "block"), ("é" * 51, "block")],
    ids=["at-limit", "over", "over-in-bytes"],
)
async def test_content_size_limit(
    api_settings: ApiSettings, tenant: Tenant, content: str, action: str
) -> None:
    settings = with_settings(api_settings, guard_max_content_bytes=100)
    result = await check(settings, tenant, body_of(content))
    assert result["action"] == action
    assert [match["rule_id"] for match in result["matches"]] == (
        [] if action == "allow" else ["baseline.content_too_large"]
    )
    assert result["engine_error"] is False


@pytest.mark.parametrize(
    "body",
    [
        body_of(MARKER, stage="system"),
        body_of(MARKER, stage=""),
        body_of(MARKER, extra=1),
        body_of(MARKER, org_id=str(uuid4())),
        body_of(MARKER, session_id=""),
        body_of(MARKER, tool={"arguments": {}}),
        body_of(MARKER, metadata={"nested": {"a": 1}}),
        body_of(MARKER, metadata={str(n): n for n in range(21)}),
        body_of(MARKER, metadata={"big": "x" * 5000}),
        body_of(MARKER + "\x00"),
        json.dumps({"stage": "input"}).encode(),
        json.dumps({"stage": "input", "content": 1}).encode(),
        f"{{{MARKER}".encode(),
    ],
)
async def test_invalid_requests_are_refused_without_echo(
    api_settings: ApiSettings, factory: SessionFactory, tenant: Tenant, body: bytes
) -> None:
    before = await decision_ids(factory, tenant)
    async with client_for(api_settings) as client:
        status, result = await send(client, tenant, body)
    assert status == 422
    assert MARKER not in json.dumps(result)
    assert await decision_ids(factory, tenant) == before


async def test_oversized_body_is_refused(api_settings: ApiSettings, tenant: Tenant) -> None:
    settings = with_settings(api_settings, guard_max_content_bytes=100, guard_max_body_bytes=200)
    async with client_for(settings) as client:
        assert (await send(client, tenant, body_of("x" * 300)))[0] == 413


async def test_unauthentic_requests_are_rejected(
    api_settings: ApiSettings,
    factory: SessionFactory,
    tenant: Tenant,
    other_tenant: Tenant,
) -> None:
    events_only = await service.issue_api_key(
        factory, tenant.org_id, tenant.app_id, "events", ["events:write"]
    )
    mine = signer_for(tenant)
    body = body_of()
    good = mine.headers("POST", PATH, body)
    forged = {
        "bad secret": Signer(mine.api_key, mine.key_id, "guess").headers("POST", PATH, body),
        "changed body": mine.headers("POST", PATH, body_of("other")),
        "signed for intake": mine.headers("POST", "/v1/events", body),
        "stale": mine.headers("POST", PATH, body, timestamp=int(time.time()) - 3600),
        "no scope": Signer(events_only.raw, mine.key_id, mine.signing_secret).headers(
            "POST", PATH, body
        ),
        "other tenant's signing key": Signer(
            mine.api_key, other_tenant.secret.key_id, other_tenant.secret.raw
        ).headers("POST", PATH, body),
        "unsigned": {"Authorization": good["Authorization"]},
    }
    before = await decision_ids(factory, tenant)
    async with client_for(api_settings) as client:
        for reason, headers in forged.items():
            response = await client.post(PATH, content=body, headers=headers)
            assert (response.status_code, response.json()) == UNAUTHORIZED, reason
        assert await decision_ids(factory, tenant) == before

        assert (await client.post(PATH, content=body, headers=good)).status_code == 200
        replayed = await client.post(PATH, content=body, headers=good)
    assert (replayed.status_code, replayed.json()) == UNAUTHORIZED
    assert len(await decision_ids(factory, tenant) - before) == 1


async def test_tenant_cannot_read_anothers_decision(
    api_settings: ApiSettings, factory: SessionFactory, tenant: Tenant, other_tenant: Tenant
) -> None:
    decision_id = UUID((await check(api_settings, tenant))["decision_id"])
    async with tenant_session(factory, other_tenant.org_id) as session:
        found = await session.scalar(
            text("SELECT id FROM guard_decisions WHERE id = :id"), {"id": decision_id}
        )
    assert found is None
    assert decision_id in await decision_ids(factory, tenant)
    assert decision_id not in await decision_ids(factory, other_tenant)


@asynccontextmanager
async def stub_engine(answer: bytes | None) -> AsyncIterator[str]:
    """Serve ``answer`` to every request, or never reply when it is ``None``."""
    release = asyncio.Event()

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await reader.read(65536)
        if answer is None:
            await release.wait()
        else:
            head = f"HTTP/1.1 200 OK\r\nContent-Length: {len(answer)}\r\n"
            writer.write(f"{head}Connection: close\r\n\r\n".encode() + answer)
            await writer.drain()
        writer.close()

    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    try:
        yield f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    finally:
        release.set()
        server.close()
        await server.wait_closed()


async def assert_fails_closed(
    settings: ApiSettings, factory: SessionFactory, tenant: Tenant
) -> None:
    result = await check(settings, tenant)
    assert (result["action"], result["engine_error"], result["matches"]) == ("block", True, [])
    row = await record(factory, tenant, result["decision_id"])
    assert (row.action, row.engine_error) == ("block", True)


async def test_engine_down_blocks(
    api_settings: ApiSettings, factory: SessionFactory, tenant: Tenant
) -> None:
    down = with_settings(api_settings, opa_url="http://127.0.0.1:1")
    await assert_fails_closed(down, factory, tenant)


async def test_slow_engine_blocks_at_the_timeout(
    api_settings: ApiSettings, factory: SessionFactory, tenant: Tenant
) -> None:
    async with stub_engine(None) as url:
        slow = with_settings(api_settings, opa_url=url, opa_timeout_seconds=0.2)
        started = time.monotonic()
        await assert_fails_closed(slow, factory, tenant)
    assert time.monotonic() - started < 3


@pytest.mark.parametrize(
    "answer",
    [
        b"{}",
        b"not json",
        b'{"result": {"action": "maybe", "matches": []}}',
        b'{"result": {"action": "allow"}}',
    ],
    ids=["policy-not-loaded", "not-json", "unknown-action", "missing-matches"],
)
async def test_unusable_answer_blocks(
    api_settings: ApiSettings, factory: SessionFactory, tenant: Tenant, answer: bytes
) -> None:
    async with stub_engine(answer) as url:
        await assert_fails_closed(with_settings(api_settings, opa_url=url), factory, tenant)


async def test_fail_open_allows_and_says_so(
    api_settings: ApiSettings, factory: SessionFactory, tenant: Tenant
) -> None:
    await guard_settings.change(factory, tenant.org_id, "test", fail_mode=FailMode.OPEN)
    settings = with_settings(api_settings, opa_url="http://127.0.0.1:1")
    result = await check(settings, tenant)
    assert (result["action"], result["engine_error"]) == ("allow", True)
    assert (await record(factory, tenant, result["decision_id"])).engine_error


async def test_failing_builtin_in_a_rule_blocks(
    api_settings: ApiSettings, factory: SessionFactory, tenant: Tenant, tmp_path: Path
) -> None:
    policies = tmp_path / "policies"
    shutil.copytree(POLICIES, policies)
    # Without strict builtin errors this rule would be skipped and the content allowed.
    (policies / "guard" / "broken.rego").write_text(
        "package hawkxdr.guard.rules.broken\n\n"
        'matches contains {"rule_id": "broken"} if 1 / (input.content_bytes * 0) > 0\n'
    )
    for path in (tmp_path, policies, *policies.rglob("*")):
        path.chmod(0o755 if path.is_dir() else 0o644)
    with opa_server(policies) as (url, _):
        await assert_fails_closed(with_settings(api_settings, opa_url=url), factory, tenant)


async def test_engine_api_refuses_changes(opa_url: str) -> None:
    async with httpx.AsyncClient(base_url=opa_url) as client:
        replaced = await client.put("/v1/policies/x", content="package x")
        written = await client.put("/v1/data/hawkxdr", json={})
    assert (replaced.status_code, written.status_code) == (401, 401)


@pytest.mark.parametrize("table", ["guard_decisions", "outbox"])
async def test_unrecorded_decision_is_503_and_leaves_nothing(
    api_settings: ApiSettings,
    factory: SessionFactory,
    postgres: Postgres,
    tenant: Tenant,
    table: str,
) -> None:
    """Failing either write fails both, and the caller gets no decision."""
    before = await decision_ids(factory, tenant)
    owner = create_async_engine(postgres.owner_url)
    try:
        async with owner.begin() as connection:
            await connection.execute(text(f"REVOKE INSERT ON public.{table} FROM hawkxdr_app"))
        async with client_for(api_settings) as client:
            assert await send(client, tenant) == (503, {"detail": "service unavailable"})
    finally:
        async with owner.begin() as connection:
            await connection.execute(text(f"GRANT INSERT ON public.{table} TO hawkxdr_app"))
        await owner.dispose()
    assert await decision_ids(factory, tenant) == before


async def test_decision_reaches_a_worker(
    postgres: Postgres,
    redis_url: str,
    opa_url: str,
    tmp_path: Path,
    factory: SessionFactory,
    tenant: Tenant,
) -> None:
    await empty_outbox(postgres)
    pipeline = Pipeline(
        postgres, redis_url, f"test:{uuid4().hex}", tmp_path / "heartbeat", opa_url=opa_url
    )
    result = await check(pipeline.api(opa_timeout_seconds=5.0), tenant)
    decision_id = UUID(result["decision_id"])

    async with pipeline.bus() as bus:
        async with pipeline.running_relay(), pipeline.running_worker(HandlerRegistry()):

            async def done() -> bool:
                return await processed(factory, tenant, [decision_id]) == [decision_id]

            await eventually(done)
        assert await bus.list_dead_letters(10) == []


async def test_message_for_a_missing_decision_is_permanent(
    factory: SessionFactory, tenant: Tenant
) -> None:
    envelope = Envelope(
        message_id=uuid4(),
        org_id=tenant.org_id,
        app_id=tenant.app_id,
        event_row_id=uuid4(),
        received_at="2026-01-01T00:00:00Z",
        type="guard.decision",
    )
    with pytest.raises(PermanentError, match="guard decision not found"):
        await process(factory, HandlerRegistry(), Correlator(), envelope)


async def test_content_is_kept_nowhere(
    postgres: Postgres,
    redis_url: str,
    opa: tuple[str, DockerContainer],
    tmp_path: Path,
    factory: SessionFactory,
    tenant: Tenant,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Rows, bus messages, spans, logs and responses, on success and on failure."""
    url, container = opa
    await empty_outbox(postgres)
    pipeline = Pipeline(
        postgres, redis_url, f"test:{uuid4().hex}", tmp_path / "heartbeat", opa_url=url
    )
    body = body_of(
        MARKER,
        stage="tool_call",
        tool={"name": "search", "arguments": {"q": MARKER}},
        metadata={"note": MARKER},
    )
    exporter = InMemorySpanExporter()
    tracing.shutdown()
    tracing.configure("test", exporter=exporter)
    try:
        answers = [await check(pipeline.api(opa_timeout_seconds=5.0), tenant, body)]
        small = pipeline.api(opa_timeout_seconds=5.0, guard_max_content_bytes=1)
        answers.append(await check(small, tenant, body))
        answers.append(await check(pipeline.api(opa_url="http://127.0.0.1:1"), tenant, body))
        async with pipeline.relay() as relay:
            assert await relay.publish_batch() == 3
        spans = [span.to_json() for span in exporter.get_finished_spans()]
    finally:
        tracing.shutdown()

    assert [answer["action"] for answer in answers] == ["allow", "block", "block"]
    async with tenant_session(factory, tenant.org_id) as session:
        rows = [
            row
            for table in ("guard_decisions", "outbox")
            for row in await session.scalars(text(f"SELECT row_to_json(t)::text FROM {table} t"))
        ]
    redis = Redis.from_url(redis_url)
    try:
        messages = str(await redis.xrange(pipeline.stream))
    finally:
        await redis.aclose()
    output = capsys.readouterr()
    logs = output.out + output.err
    engine_logs = b"".join(container.get_logs()).decode()

    # The checks ran and left traces to search, so an empty haystack cannot pass.
    assert len(rows) >= 7
    assert "guard.decision" in messages
    assert sum('"guard.opa"' in span for span in spans) == 3
    assert "guard_engine_error" in logs
    for place in (json.dumps(answers), *rows, messages, *spans, logs, engine_logs):
        assert MARKER not in place


def test_opa_is_pinned_the_same_everywhere() -> None:
    root = BACKEND.parent
    compose = (root / "deploy" / "docker-compose.yml").read_text()
    assert f"image: {OPA_IMAGE}\n" in compose
    assert all(argument in compose for argument in OPA_ARGS)
    version = OPA_IMAGE.rsplit(":", 1)[1]
    for path in ("Makefile", ".github/workflows/ci.yml"):
        found = set(re.findall(r"\b1\.\d+\.\d+\b", (root / path).read_text()))
        assert version in found, path
