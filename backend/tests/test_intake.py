"""Signed event intake, end to end against real Postgres and Redis.

Every request is signed by the SDK, the same code customers use.
"""

import asyncio
import json
import time
from collections.abc import AsyncIterator, Sequence
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any, Literal
from uuid import UUID, uuid4

import httpx
import pytest
from redis.asyncio import Redis
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import create_async_engine

from hawkxdr.api import auth
from hawkxdr.api.app import create_app
from hawkxdr.core.crypto import SecretBox
from hawkxdr.core.db.engine import SessionFactory, create_engine, create_session_factory
from hawkxdr.core.db.models import Event, OutboxMessage
from hawkxdr.core.db.partitions import ensure_partitions
from hawkxdr.core.db.session import tenant_session
from hawkxdr.core.settings import ApiSettings, DatabaseSettings
from hawkxdr.tenants import service, signing
from hawkxdr_sdk import Event as SdkEvent
from hawkxdr_sdk import HawkXDRClient, HawkXDRError, Signer
from tests.conftest import (
    Postgres,
    Tenant,
    alembic,
    client_for,
    make_tenant,
    scratch_database,
)

PATH = "/v1/events"
UNAUTHORIZED = (401, {"detail": "unauthorized"})


@pytest.fixture
async def client(api_settings: ApiSettings) -> AsyncIterator[httpx.AsyncClient]:
    async with client_for(api_settings) as client:
        yield client


def signer_for(tenant: Tenant) -> Signer:
    return Signer(tenant.key.raw, tenant.secret.key_id, tenant.secret.raw)


def event(event_id: str | None = None, **changes: Any) -> dict[str, Any]:
    return {
        "event_id": event_id or uuid4().hex,
        "type": "ai.tool_call",
        "occurred_at": datetime.now(UTC).isoformat(),
        "actor": {"type": "agent", "id": "agent-1"},
        "attributes": {"tool": "search"},
        **changes,
    }


def encode(*events: dict[str, Any]) -> bytes:
    return json.dumps({"events": list(events or (event(),))}).encode()


def signed(signer: Signer, body: bytes, **overrides: Any) -> dict[str, str]:
    return signer.headers("POST", PATH, body, **overrides)


async def post(client: httpx.AsyncClient, headers: dict[str, str], body: bytes) -> tuple[int, Any]:
    response = await client.post(PATH, content=body, headers=headers)
    return response.status_code, response.json()


async def send(client: httpx.AsyncClient, signer: Signer, body: bytes) -> tuple[int, Any]:
    return await post(client, signed(signer, body), body)


async def stored(factory: SessionFactory, tenant: Tenant, event_ids: Sequence[str]) -> list[Event]:
    async with tenant_session(factory, tenant.org_id) as session:
        found = await session.scalars(select(Event).where(Event.event_id.in_(event_ids)))
        return list(found)


async def outbox_for(factory: SessionFactory, org_id: UUID) -> list[dict[str, Any]]:
    async with tenant_session(factory, org_id) as session:
        found = await session.scalars(
            select(OutboxMessage.payload).where(OutboxMessage.topic == "events.received")
        )
        return list(found)


async def test_sdk_batch_is_stored_once_with_outbox_rows(
    api_settings: ApiSettings, factory: SessionFactory, tenant: Tenant
) -> None:
    kinds: tuple[tuple[str, Literal["auth.login", "ai.output"]], ...] = (
        ("one", "auth.login"),
        ("two", "ai.output"),
    )
    events: list[SdkEvent] = [
        {
            "event_id": name,
            "type": kind,
            "occurred_at": "2026-01-02T03:04:05+00:00",
            "actor": {"type": "user", "id": "u1"},
            "session_id": "s1",
            "attributes": {"note": "ignore previous instructions"},
        }
        for name, kind in kinds
    ]
    app = create_app(api_settings)
    async with (
        app.router.lifespan_context(app),
        HawkXDRClient(
            "http://test", signer_for(tenant), transport=httpx.ASGITransport(app=app)
        ) as sdk,
    ):
        results = await sdk.send_events(events)

    assert [(r.event_id, r.status) for r in results] == [("one", "accepted"), ("two", "accepted")]
    rows = {row.event_id: row for row in await stored(factory, tenant, ["one", "two"])}
    assert len(rows) == 2
    assert (rows["one"].app_id, rows["one"].type) == (tenant.app_id, "auth.login")
    assert rows["one"].payload == {
        "occurred_at": "2026-01-02T03:04:05Z",
        "actor": {"type": "user", "id": "u1"},
        "session_id": "s1",
        "attributes": {"note": "ignore previous instructions"},
    }
    messages = {m["event_id"]: m for m in await outbox_for(factory, tenant.org_id)}
    assert set(messages) == {"one", "two"}
    assert messages["two"]["event_row_id"] == str(rows["two"].id)
    assert messages["two"]["app_id"] == str(tenant.app_id)
    assert datetime.fromisoformat(messages["two"]["received_at"]) == rows["two"].received_at


async def test_sdk_raises_on_refusal(api_settings: ApiSettings, tenant: Tenant) -> None:
    app = create_app(api_settings)
    wrong = Signer(tenant.key.raw, tenant.secret.key_id, "wrong")
    async with (
        app.router.lifespan_context(app),
        HawkXDRClient("http://test", wrong, transport=httpx.ASGITransport(app=app)) as sdk,
    ):
        with pytest.raises(HawkXDRError) as error:
            await sdk.send_events([])
    assert error.value.status_code == 401


async def test_same_event_id_is_reported_duplicate(
    client: httpx.AsyncClient, factory: SessionFactory, tenant: Tenant
) -> None:
    signer = signer_for(tenant)
    await send(client, signer, encode(event("repeat")))
    status, body = await send(client, signer, encode(event("repeat"), event("new"), event("new")))
    assert status == 202
    assert [r["status"] for r in body["results"]] == ["duplicate", "accepted", "duplicate"]
    assert len(await stored(factory, tenant, ["repeat", "new"])) == 2
    assert len(await outbox_for(factory, tenant.org_id)) == 2

    status, body = await send(client, signer, encode(event("repeat")))
    assert (status, body["results"][0]["status"]) == (202, "duplicate")


async def test_concurrent_overlapping_batches_store_each_event_once(
    client: httpx.AsyncClient, factory: SessionFactory, tenant: Tenant
) -> None:
    ids = [f"c{n}" for n in range(50)]
    batches = [ids, ids[::-1], ids, ids[::-1]]
    replies = await asyncio.gather(
        *(send(client, signer_for(tenant), encode(*map(event, batch))) for batch in batches)
    )
    assert [status for status, _ in replies] == [202] * 4
    accepted = [
        r["event_id"] for _, body in replies for r in body["results"] if r["status"] == "accepted"
    ]
    assert sorted(accepted) == sorted(ids)
    assert len(await stored(factory, tenant, ids)) == 50


async def test_event_ids_are_scoped_to_the_application(
    client: httpx.AsyncClient, tenant: Tenant, other_tenant: Tenant
) -> None:
    for owner in (tenant, other_tenant):
        _, body = await send(client, signer_for(owner), encode(event("shared")))
        assert body["results"][0]["status"] == "accepted"


@pytest.mark.parametrize(
    "header",
    [
        "Authorization",
        "X-HawkXDR-Key-Id",
        "X-HawkXDR-Timestamp",
        "X-HawkXDR-Nonce",
        "X-HawkXDR-Signature",
    ],
)
@pytest.mark.parametrize("value", [None, "bogus"], ids=["missing", "malformed"])
async def test_bad_header_is_401(
    client: httpx.AsyncClient, tenant: Tenant, header: str, value: str | None
) -> None:
    body = encode()
    headers = signed(signer_for(tenant), body)
    if value is None:
        del headers[header]
    else:
        headers[header] = value
    assert await post(client, headers, body) == UNAUTHORIZED


async def test_wrong_signature_tampered_body_and_wrong_key_id_are_401(
    client: httpx.AsyncClient, factory: SessionFactory, tenant: Tenant
) -> None:
    signer = signer_for(tenant)
    body = encode(event("target"))
    wrong_secret = Signer(signer.api_key, signer.key_id, "hxs_" + "0" * 64)
    wrong_key_id = Signer(signer.api_key, "hsk_" + "0" * 16, signer.signing_secret)

    assert await send(client, wrong_secret, body) == UNAUTHORIZED
    assert await send(client, wrong_key_id, body) == UNAUTHORIZED
    assert await post(client, signed(signer, body), body + b" ") == UNAUTHORIZED
    assert await post(client, signer.headers("PUT", PATH, body), body) == UNAUTHORIZED
    assert await post(client, signer.headers("POST", "/v1/other", body), body) == UNAUTHORIZED
    assert await stored(factory, tenant, ["target"]) == []


async def test_secret_of_another_application_is_401(
    client: httpx.AsyncClient, factory: SessionFactory, box: SecretBox, tenant: Tenant
) -> None:
    sibling = await service.create_application(factory, tenant.org_id, "sibling")
    secret = await signing.issue_signing_secret(factory, box, tenant.org_id, sibling)
    signer = Signer(tenant.key.raw, secret.key_id, secret.raw)
    assert await send(client, signer, encode()) == UNAUTHORIZED


async def test_rotation_then_revocation(
    client: httpx.AsyncClient, factory: SessionFactory, box: SecretBox, tenant: Tenant
) -> None:
    old = signer_for(tenant)
    replacement = await signing.rotate_signing_secret(
        factory, box, tenant.org_id, tenant.secret.key_id
    )
    new = Signer(tenant.key.raw, replacement.key_id, replacement.raw)
    assert (await send(client, old, encode()))[0] == 202
    assert (await send(client, new, encode()))[0] == 202

    await signing.revoke_signing_secret(factory, tenant.org_id, tenant.secret.key_id)
    assert await send(client, old, encode()) == UNAUTHORIZED
    assert (await send(client, new, encode()))[0] == 202


async def test_revoked_and_expired_api_keys_are_401(
    client: httpx.AsyncClient, factory: SessionFactory, tenant: Tenant
) -> None:
    signer = signer_for(tenant)
    async with tenant_session(factory, tenant.org_id) as session:
        await session.execute(text("UPDATE api_keys SET expires_at = now() - interval '1 second'"))
    assert await send(client, signer, encode()) == UNAUTHORIZED

    async with tenant_session(factory, tenant.org_id) as session:
        await session.execute(
            text(
                "UPDATE api_keys SET expires_at = NULL, revoked_at = now()"
                ", revoked_by = 'cli:test (self-declared)'"
            )
        )
    assert await send(client, signer, encode()) == UNAUTHORIZED


async def test_api_key_without_write_scope_is_401(
    client: httpx.AsyncClient, factory: SessionFactory, tenant: Tenant
) -> None:
    key = await service.issue_api_key(factory, tenant.org_id, tenant.app_id, "read", ["other"])
    signer = Signer(key.raw, tenant.secret.key_id, tenant.secret.raw)
    assert await send(client, signer, encode()) == UNAUTHORIZED


@pytest.mark.parametrize("offset", [-301, -100_000, 302, 100_000])
async def test_timestamp_outside_tolerance_is_401(
    client: httpx.AsyncClient, tenant: Tenant, offset: int
) -> None:
    body = encode()
    headers = signed(signer_for(tenant), body, timestamp=int(time.time()) + offset)
    assert await post(client, headers, body) == UNAUTHORIZED


@pytest.mark.parametrize("offset", [-290, 290])
async def test_timestamp_inside_tolerance_is_accepted(
    client: httpx.AsyncClient, tenant: Tenant, offset: int
) -> None:
    body = encode()
    headers = signed(signer_for(tenant), body, timestamp=int(time.time()) + offset)
    assert (await post(client, headers, body))[0] == 202


async def test_request_that_goes_stale_during_checks_is_401(
    client: httpx.AsyncClient, tenant: Tenant, monkeypatch: pytest.MonkeyPatch
) -> None:
    claim, offset = auth._claim_nonce, [0.0]

    async def slow_claim(*args: Any) -> bool:
        offset[0] = 400
        return await claim(*args)

    # After the first freshness check, so only the second one can refuse.
    monkeypatch.setattr(auth, "_claim_nonce", slow_claim)
    monkeypatch.setattr(auth, "time", SimpleNamespace(time=lambda: time.time() + offset[0]))
    assert await send(client, signer_for(tenant), encode()) == UNAUTHORIZED


async def test_reused_nonce_is_401_and_remembered_for_the_whole_window(
    client: httpx.AsyncClient, redis_url: str, tenant: Tenant
) -> None:
    signer, nonce = signer_for(tenant), uuid4().hex
    body = encode()
    headers = signed(signer, body, nonce=nonce)
    assert (await post(client, headers, body))[0] == 202
    assert await post(client, headers, body) == UNAUTHORIZED
    # A different, correctly signed request cannot reuse it either.
    other = encode()
    assert await post(client, signed(signer, other, nonce=nonce), other) == UNAUTHORIZED

    redis = Redis.from_url(redis_url)
    try:
        assert await redis.ttl(f"hawkxdr:nonce:{tenant.app_id}:{nonce}") > 600
    finally:
        await redis.aclose()


async def test_nonces_are_per_application(
    client: httpx.AsyncClient, tenant: Tenant, other_tenant: Tenant
) -> None:
    nonce = uuid4().hex
    for owner in (tenant, other_tenant):
        body = encode()
        headers = signed(signer_for(owner), body, nonce=nonce)
        assert (await post(client, headers, body))[0] == 202


async def test_unsigned_request_does_not_consume_a_nonce(
    client: httpx.AsyncClient, tenant: Tenant
) -> None:
    signer, nonce, body = signer_for(tenant), uuid4().hex, encode()
    forged = Signer(signer.api_key, signer.key_id, "guess")
    assert await post(client, signed(forged, body, nonce=nonce), body) == UNAUTHORIZED
    assert (await post(client, signed(signer, body, nonce=nonce), body))[0] == 202


async def test_tenant_cannot_write_as_another_tenant(
    client: httpx.AsyncClient, factory: SessionFactory, tenant: Tenant, other_tenant: Tenant
) -> None:
    mine, theirs = signer_for(tenant), signer_for(other_tenant)
    body = encode(event("cross"))
    stolen_secret = Signer(mine.api_key, theirs.key_id, theirs.signing_secret)
    stolen_key = Signer(theirs.api_key, mine.key_id, mine.signing_secret)
    assert await send(client, stolen_secret, body) == UNAUTHORIZED
    assert await send(client, stolen_key, body) == UNAUTHORIZED
    # A forged organization ID inside the API key finds nothing.
    forged = mine.api_key.replace(tenant.org_id.hex, other_tenant.org_id.hex)
    forger = Signer(forged, mine.key_id, mine.signing_secret)
    assert await send(client, forger, body) == UNAUTHORIZED
    # Naming a tenant in the body is refused; identity comes from the credentials only.
    named = encode(event("cross", org_id=str(other_tenant.org_id)))
    assert (await send(client, mine, named))[0] == 422
    assert await stored(factory, other_tenant, ["cross"]) == []

    assert (await send(client, mine, body))[0] == 202
    assert await stored(factory, other_tenant, ["cross"]) == []
    assert [row.org_id for row in await stored(factory, tenant, ["cross"])] == [tenant.org_id]


async def test_rejection_reason_is_logged_but_not_returned(
    api_settings: ApiSettings, tenant: Tenant, capsys: pytest.CaptureFixture[str]
) -> None:
    body = encode()
    forged = Signer(tenant.key.raw, tenant.secret.key_id, "guess")
    async with client_for(api_settings) as client:
        assert await send(client, forged, body) == UNAUTHORIZED
    logs = capsys.readouterr().err
    reasons = [
        record["reason"]
        for record in map(json.loads, logs.splitlines())
        if record["event"] == "request_rejected"
    ]
    assert reasons == ["signature mismatch"]
    assert tenant.key.raw not in logs
    assert tenant.secret.raw not in logs


@pytest.mark.parametrize(
    ("field", "url"),
    [
        ("redis_url", "redis://127.0.0.1:1/0"),
        ("database_url", "postgresql+asyncpg://hawkxdr_app:unused@127.0.0.1:1/hawkxdr"),
    ],
    ids=["redis", "postgres"],
)
async def test_dependency_down_is_503_and_stores_nothing(
    api_settings: ApiSettings, factory: SessionFactory, tenant: Tenant, field: str, url: str
) -> None:
    broken = ApiSettings.model_validate({**api_settings.model_dump(), field: url})
    async with client_for(broken) as client:
        status, _ = await send(client, signer_for(tenant), encode(event("lost")))
    assert status == 503
    assert await stored(factory, tenant, ["lost"]) == []


async def test_wrong_server_master_key_is_503(api_settings: ApiSettings, tenant: Tenant) -> None:
    changed = ApiSettings.model_validate(
        {**api_settings.model_dump(), "hawkxdr_master_key": "f" * 64}
    )
    async with client_for(changed) as client:
        status, _ = await send(client, signer_for(tenant), encode())
    assert status == 503


async def test_missing_partition_is_503_and_retry_succeeds(
    api_settings: ApiSettings, postgres: Postgres, capsys: pytest.CaptureFixture[str]
) -> None:
    async with scratch_database(postgres) as database:
        owner_url = postgres.url("hawkxdr_owner", postgres.owner_password, database)
        app_url = postgres.url("hawkxdr_app", postgres.app_password, database)
        alembic(owner_url, "upgrade", "head")
        engine = create_engine(DatabaseSettings(database_url=app_url))
        factory = create_session_factory(engine)
        owner = create_async_engine(owner_url)
        try:
            tenant = await make_tenant(factory)
            async with owner.begin() as connection:
                partition = f"events_y{datetime.now(UTC):%Y}m{datetime.now(UTC):%m}"
                await connection.execute(text(f"DELETE FROM public.{partition}"))
                await connection.execute(text(f"DROP TABLE public.{partition}"))
            settings = ApiSettings.model_validate(
                {**api_settings.model_dump(), "database_url": app_url}
            )
            body = encode(event("later"))
            async with client_for(settings) as client:
                capsys.readouterr()
                status, reply = await send(client, signer_for(tenant), body)
                assert (status, reply) == (503, {"detail": "service unavailable"})
                assert "partition_missing" in capsys.readouterr().err

                await ensure_partitions(owner_url)
                # The failed attempt left no idempotency record behind.
                status, reply = await send(client, signer_for(tenant), body)
                assert (status, reply["results"][0]["status"]) == (202, "accepted")
        finally:
            await owner.dispose()
            await engine.dispose()


@pytest.mark.parametrize("streamed", [False, True], ids=["declared", "chunked"])
async def test_oversized_body_is_413(
    api_settings: ApiSettings, tenant: Tenant, streamed: bool
) -> None:
    small = api_settings.model_copy(update={"intake_max_body_bytes": 200})
    body = encode(event(attributes={"blob": "x" * 500}))

    async def chunks() -> AsyncIterator[bytes]:
        for start in range(0, len(body), 64):
            yield body[start : start + 64]

    async with client_for(small) as client:
        response = await client.post(
            PATH,
            content=chunks() if streamed else body,
            headers=signed(signer_for(tenant), body),
        )
    assert response.status_code == 413


async def test_batch_over_limit_is_422(api_settings: ApiSettings, tenant: Tenant) -> None:
    small = api_settings.model_copy(update={"intake_max_batch_events": 2})
    async with client_for(small) as client:
        assert (await send(client, signer_for(tenant), encode(event(), event())))[0] == 202
        status, _ = await send(client, signer_for(tenant), encode(event(), event(), event()))
    assert status == 422


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        b"[]",
        b"{}",
        b'{"events": []}',
        encode(event(type="auth.logout")),
        encode(event(occurred_at="2026-01-01T00:00:00")),
        encode(event(occurred_at=1_700_000_000)),
        encode(event(event_id="x" * 201)),
        encode(event(actor={"type": "robot", "id": "r"})),
        encode(event(unexpected=1)),
        encode(event(attributes=["not", "an", "object"])),
        encode(event(attributes={"big": "x" * 17_000})),
        encode(event(attributes={"nul": "a\x00b"})),
        encode(event(session_id="a\x00b")),
        encode(event(attributes={"nan": float("nan")})),
        encode(event(attributes={"deep": json.loads("[" * 40 + "]" * 40)})),
        b'{"events": [{"event_id": "\\ud800"}]}',
    ],
)
async def test_invalid_batch_is_422_without_echoing_input(
    client: httpx.AsyncClient, tenant: Tenant, body: bytes
) -> None:
    status, reply = await send(client, signer_for(tenant), body)
    assert status == 422
    assert all(set(issue) == {"loc", "msg", "type"} for issue in reply["detail"])


async def test_schema_is_not_revealed_to_unauthenticated_callers(
    client: httpx.AsyncClient,
) -> None:
    assert await post(client, {}, b"not json") == UNAUTHORIZED


async def test_openapi_describes_the_endpoint(client: httpx.AsyncClient) -> None:
    schema = (await client.get("/openapi.json")).json()
    operation = schema["paths"][PATH]["post"]
    headers = {p["name"]: p["required"] for p in operation["parameters"] if p["in"] == "header"}
    assert headers == {
        "X-HawkXDR-Key-Id": True,
        "X-HawkXDR-Timestamp": True,
        "X-HawkXDR-Nonce": True,
        "X-HawkXDR-Signature": True,
    }
    assert operation["security"] == [{"ApiKey": []}]
    assert set(operation["responses"]) == {"202", "401", "413", "422", "429", "503"}
    body = operation["requestBody"]["content"]["application/json"]["schema"]
    assert "$ref" not in json.dumps(body)
    item = body["properties"]["events"]["items"]
    assert "ai.tool_call" in item["properties"]["type"]["enum"]


async def test_old_events_are_accepted_and_partitioned_by_receipt(
    client: httpx.AsyncClient, factory: SessionFactory, tenant: Tenant
) -> None:
    long_ago = (datetime.now(UTC) - timedelta(days=4000)).isoformat()
    status, _ = await send(client, signer_for(tenant), encode(event("old", occurred_at=long_ago)))
    assert status == 202
    (row,) = await stored(factory, tenant, ["old"])
    assert datetime.now(UTC) - row.received_at < timedelta(minutes=5)
