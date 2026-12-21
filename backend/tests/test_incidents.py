"""Correlation of events and guard decisions into incidents."""

import asyncio
import json
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from redis.asyncio import Redis
from sqlalchemy import select, text
from testcontainers.core.container import DockerContainer

from hawkxdr.core import tracing
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import (
    CorrelationSignal,
    Event,
    GuardDecisionRecord,
    IncidentEvidence,
    IncidentItem,
    IncidentRecord,
    OutboxMessage,
)
from hawkxdr.core.db.session import tenant_session
from hawkxdr.event_bus import Envelope
from hawkxdr.event_bus.topics import INCIDENTS_TOPIC
from hawkxdr.incidents import service as incidents
from hawkxdr.incidents.base import Status
from hawkxdr.incidents.engine import Correlator, item_from_event
from hawkxdr.incidents.rules import load_rules
from hawkxdr.tenants import service
from hawkxdr.tenants.service import TenantError
from hawkxdr.workers import HandlerRegistry
from hawkxdr.workers.processing import PermanentError, process
from hawkxdr_sdk import HawkXDRClient, Signer
from tests.conftest import BACKEND, Postgres, Tenant, client_for, make_tenant
from tests.pipeline import Pipeline, empty_outbox, eventually, processed
from tests.test_event_bus import cli

MARKER = "secret-that-must-never-be-kept-5d1e8b"
PROVIDER_KEY_RULE = "leaked_secret.provider_key"
SECRET_TAGS = ["atlas:AML.T0055", "owasp-agentic:ASI03", "owasp-llm:LLM02"]
INJECTION_TAGS = ["atlas:AML.T0051", "owasp-llm:LLM01"]


async def failed_login(
    factory: SessionFactory,
    tenant: Tenant,
    actor: str = "alice",
    *,
    source: str | None = None,
    after: timedelta | None = None,
    app_id: UUID | None = None,
    attributes: dict[str, Any] | None = None,
) -> Envelope:
    """Store a failed login as intake would, ``after`` now, and return its message."""
    values: dict[str, Any] = {}
    if after is not None:
        values["received_at"] = datetime.now(UTC) + after
    event = Event(
        org_id=tenant.org_id,
        app_id=app_id or tenant.app_id,
        event_id=uuid4().hex,
        type="auth.login_failed",
        payload={
            "actor": {"type": "user", "id": actor},
            "source": source,
            "attributes": attributes or {},
        },
        **values,
    )
    async with tenant_session(factory, tenant.org_id) as session:
        session.add(event)
        await session.flush()
        await session.refresh(event)
        return Envelope(
            message_id=uuid4(),
            org_id=tenant.org_id,
            app_id=event.app_id,
            event_row_id=event.id,
            received_at=event.received_at,
            type=event.type,
        )


async def guard_decision(
    factory: SessionFactory,
    tenant: Tenant,
    *,
    rule: str = "prompt_injection.instruction_override",
    tags: Sequence[str] = INJECTION_TAGS,
    actor: str | None = "mallory",
    session_id: str | None = None,
    decided: str = "block",
    **flags: bool,
) -> Envelope:
    """Store a guard decision and return its message."""
    record = GuardDecisionRecord(
        org_id=tenant.org_id,
        app_id=tenant.app_id,
        stage="input",
        action=decided,
        decided_action=decided,
        engine_error=flags.get("engine_error", False),
        dry_run=flags.get("dry_run", False),
        bypassed=flags.get("bypassed", False),
        matches=[{"rule_id": rule, "severity": "high", "reason": "r", "tags": list(tags)}],
        content_sha256="0" * 64,
        content_length=1,
        actor_id=actor,
        session_id=session_id,
    )
    async with tenant_session(factory, tenant.org_id) as session:
        session.add(record)
        await session.flush()
        await session.refresh(record)
        return Envelope(
            message_id=uuid4(),
            org_id=tenant.org_id,
            app_id=tenant.app_id,
            event_row_id=record.id,
            received_at=record.created_at,
            type="guard.decision",
        )


async def run(factory: SessionFactory, *envelopes: Envelope) -> None:
    for envelope in envelopes:
        assert await process(factory, HandlerRegistry(), Correlator(), envelope)


async def fail_logins(
    factory: SessionFactory, tenant: Tenant, count: int, actor: str = "alice", **options: Any
) -> None:
    for _ in range(count):
        await run(factory, await failed_login(factory, tenant, actor, **options))


async def found(factory: SessionFactory, tenant: Tenant) -> list[IncidentRecord]:
    """Return the tenant's incidents, oldest first, without ``make_tenant``'s placeholder."""
    async with tenant_session(factory, tenant.org_id) as session:
        records = await session.scalars(
            select(IncidentRecord)
            .where(IncidentRecord.rule_id != "seed")
            .order_by(IncidentRecord.first_seen)
        )
        return list(records)


async def items_of(factory: SessionFactory, tenant: Tenant, incident_id: UUID) -> int:
    async with tenant_session(factory, tenant.org_id) as session:
        rows = await session.scalars(
            select(IncidentItem.item_id).where(IncidentItem.incident_id == incident_id)
        )
        return len(rows.all())


async def announced(factory: SessionFactory, tenant: Tenant) -> list[str]:
    """Types of the incident messages in the outbox."""
    async with tenant_session(factory, tenant.org_id) as session:
        rows = await session.scalars(
            select(OutboxMessage)
            .where(OutboxMessage.topic == INCIDENTS_TOPIC)
            .order_by(OutboxMessage.created_at)
        )
        return [row.payload["type"] for row in rows]


async def test_the_fifth_failed_login_opens_one_incident(
    factory: SessionFactory, tenant: Tenant
) -> None:
    await fail_logins(factory, tenant, 4)
    assert await found(factory, tenant) == []
    assert await announced(factory, tenant) == []

    await fail_logins(factory, tenant, 1)
    [incident] = await found(factory, tenant)
    assert (incident.rule_id, incident.severity, incident.status, incident.item_count) == (
        "brute_force_login",
        "high",
        "open",
        5,
    )
    assert incident.correlation_key == "actor:alice"
    assert incident.tags == []
    assert "alice" not in incident.title

    await fail_logins(factory, tenant, 1)
    [incident] = await found(factory, tenant)
    assert incident.item_count == await items_of(factory, tenant, incident.id) == 6
    assert await announced(factory, tenant) == ["incident.opened"]


async def test_a_redelivered_message_changes_nothing(
    factory: SessionFactory, tenant: Tenant
) -> None:
    envelopes = [await failed_login(factory, tenant) for _ in range(6)]

    async def redeliver(envelope: Envelope) -> None:
        assert not await process(factory, HandlerRegistry(), Correlator(), envelope)
        # Even without the processing record, the engine counts an item once.
        async with tenant_session(factory, tenant.org_id) as session:
            event = await session.scalar(select(Event).where(Event.id == envelope.event_row_id))
            assert event is not None
            await Correlator().correlate(session, item_from_event(event))

    for envelope in envelopes[:4]:
        await run(factory, envelope)
        await redeliver(envelope)
    assert await found(factory, tenant) == []

    await run(factory, *envelopes[4:])
    for envelope in envelopes:
        await redeliver(envelope)
    [incident] = await found(factory, tenant)
    assert incident.item_count == 6
    assert await announced(factory, tenant) == ["incident.opened"]


async def test_the_second_worker_waits_for_the_first(
    factory: SessionFactory, tenant: Tenant
) -> None:
    """Both see 4 earlier failures; only the lock stops them opening one each."""
    await fail_logins(factory, tenant, 4)
    fifth = await failed_login(factory, tenant)
    sixth = await failed_login(factory, tenant)

    async with tenant_session(factory, tenant.org_id) as session:
        event = await session.scalar(select(Event).where(Event.id == fifth.event_row_id))
        assert event is not None
        await Correlator().correlate(session, item_from_event(event))
        other = asyncio.create_task(process(factory, HandlerRegistry(), Correlator(), sixth))
        done, _ = await asyncio.wait({other}, timeout=0.5)
        assert not done
    assert await other

    [incident] = await found(factory, tenant)
    assert incident.item_count == 6
    assert await announced(factory, tenant) == ["incident.opened"]


async def test_concurrent_crossings_make_one_incident(
    factory: SessionFactory, tenant: Tenant
) -> None:
    for round_number in range(5):
        actor = f"actor-{round_number}"
        envelopes = [await failed_login(factory, tenant, actor) for _ in range(8)]
        await asyncio.gather(*(run(factory, envelope) for envelope in envelopes))
    records = await found(factory, tenant)
    assert [record.item_count for record in records] == [8] * 5
    assert len({record.correlation_key for record in records}) == 5
    assert await announced(factory, tenant) == ["incident.opened"] * 5


async def test_two_running_workers_make_one_incident(
    postgres: Postgres,
    redis_url: str,
    tmp_path: Path,
    factory: SessionFactory,
    tenant: Tenant,
) -> None:
    await empty_outbox(postgres)
    pipeline = Pipeline(postgres, redis_url, f"test:{uuid4().hex}", tmp_path / "heartbeat")
    signer = Signer(tenant.key.raw, tenant.secret.key_id, tenant.secret.raw)
    async with client_for(pipeline.api()) as api:
        transport = api._transport  # the SDK client talks to the app in this process
        async with HawkXDRClient("http://test", signer, transport=transport) as client:
            results = await client.send_events(
                [
                    {
                        "event_id": uuid4().hex,
                        "type": "auth.login_failed",
                        "occurred_at": datetime.now(UTC).isoformat(),
                        "actor": {"type": "user", "id": "bob"},
                        "source": "203.0.113.7",
                    }
                    for _ in range(5)
                ]
            )
    assert [result.status for result in results] == ["accepted"] * 5
    async with tenant_session(factory, tenant.org_id) as session:
        ids = list(await session.scalars(select(Event.id).where(Event.type == "auth.login_failed")))

    async def done() -> bool:
        return len(await processed(factory, tenant, ids)) == len(ids) == 5

    async with (
        pipeline.running_relay(),
        pipeline.running_worker(),
        pipeline.running_worker(),
    ):
        await eventually(done)
    [incident] = await found(factory, tenant)
    assert (incident.item_count, incident.correlation_key) == (5, "actor:bob")


async def test_tenants_and_applications_never_correlate(
    factory: SessionFactory, tenant: Tenant, other_tenant: Tenant
) -> None:
    second_app = await service.create_application(factory, tenant.org_id, "second")
    await fail_logins(factory, tenant, 4)
    await fail_logins(factory, other_tenant, 4)
    await fail_logins(factory, tenant, 4, app_id=second_app)
    assert await found(factory, tenant) == []
    assert await found(factory, other_tenant) == []

    await fail_logins(factory, tenant, 1)
    [incident] = await found(factory, tenant)
    assert (incident.app_id, incident.item_count) == (tenant.app_id, 5)
    assert await found(factory, other_tenant) == []
    listed = await incidents.list_incidents(factory, other_tenant.org_id)
    assert [record["rule_id"] for record in listed] == ["seed"]
    with pytest.raises(TenantError, match="not found"):
        await incidents.show(factory, other_tenant.org_id, incident.id)
    with pytest.raises(TenantError, match="not found"):
        await incidents.transition(
            factory, other_tenant.org_id, incident.id, Status.RESOLVED, "eve"
        )


async def test_slow_failures_do_not_open(factory: SessionFactory, tenant: Tenant) -> None:
    for minutes in (0, 2, 4, 6, 8, 10):
        await fail_logins(factory, tenant, 1, after=timedelta(minutes=minutes))
    assert await found(factory, tenant) == []


async def test_a_new_incident_opens_after_a_quiet_window(
    factory: SessionFactory, tenant: Tenant
) -> None:
    await fail_logins(factory, tenant, 5)
    # Within five minutes of the last one, so the attack goes on.
    await fail_logins(factory, tenant, 1, after=timedelta(minutes=4))
    await fail_logins(factory, tenant, 1, after=timedelta(minutes=8))
    assert [record.item_count for record in await found(factory, tenant)] == [7]

    await fail_logins(factory, tenant, 4, after=timedelta(minutes=30))
    [first] = await found(factory, tenant)
    assert not first.active
    await fail_logins(factory, tenant, 1, after=timedelta(minutes=30))
    first, second = await found(factory, tenant)
    assert (first.item_count, second.item_count, second.active) == (7, 5, True)


async def test_old_items_do_not_follow_a_resolved_incident(
    factory: SessionFactory, tenant: Tenant
) -> None:
    await fail_logins(factory, tenant, 5)
    late = [await failed_login(factory, tenant) for _ in range(5)]
    [first] = await found(factory, tenant)
    await incidents.transition(factory, tenant.org_id, first.id, Status.RESOLVED, "dana")

    await run(factory, *late)
    [first] = await found(factory, tenant)
    assert (first.status, first.item_count) == ("resolved", 5)

    await fail_logins(factory, tenant, 5)
    first, second = await found(factory, tenant)
    assert (first.status, second.status, second.item_count) == ("resolved", "open", 5)


async def test_one_source_trying_many_accounts(factory: SessionFactory, tenant: Tenant) -> None:
    for number in range(5):
        await fail_logins(factory, tenant, 1, f"user-{number}", source="198.51.100.9")
    [incident] = await found(factory, tenant)
    assert (incident.correlation_key, incident.item_count) == ("source:198.51.100.9", 5)


async def test_one_account_from_one_source_is_one_incident(
    factory: SessionFactory, tenant: Tenant
) -> None:
    await fail_logins(factory, tenant, 10, source="198.51.100.9")
    [incident] = await found(factory, tenant)
    assert (incident.correlation_key, incident.item_count) == ("actor:alice", 10)


async def test_a_long_run_escalates_once(factory: SessionFactory, tenant: Tenant) -> None:
    await fail_logins(factory, tenant, 19)
    assert [record.severity for record in await found(factory, tenant)] == ["high"]
    await fail_logins(factory, tenant, 3)
    [incident] = await found(factory, tenant)
    assert (incident.severity, incident.item_count) == ("critical", 22)
    assert await announced(factory, tenant) == ["incident.opened", "incident.escalated"]


async def test_transitions_record_who_and_when(factory: SessionFactory, tenant: Tenant) -> None:
    await fail_logins(factory, tenant, 5)
    [incident] = await found(factory, tenant)

    async def move(target: Status, actor: str = "dana") -> None:
        await incidents.transition(factory, tenant.org_id, incident.id, target, actor)

    with pytest.raises(TenantError, match="actor"):
        await move(Status.ACKNOWLEDGED, "  ")
    with pytest.raises(TenantError, match="cannot move"):
        await move(Status.OPEN)
    await move(Status.ACKNOWLEDGED)
    with pytest.raises(TenantError, match="cannot move"):
        await move(Status.ACKNOWLEDGED)
    # Acknowledged incidents still collect items.
    await fail_logins(factory, tenant, 1)
    await move(Status.RESOLVED, "eli")
    for target in Status:
        with pytest.raises(TenantError, match="cannot move"):
            await move(target)

    shown = await incidents.show(factory, tenant.org_id, incident.id)
    assert (shown["status"], shown["acknowledged_by"], shown["resolved_by"]) == (
        "resolved",
        "dana",
        "eli",
    )
    assert shown["acknowledged_at"] <= shown["resolved_at"]
    assert (shown["item_count"], len(shown["items"])) == (6, 6)


async def test_a_critical_match_opens_at_once(factory: SessionFactory, tenant: Tenant) -> None:
    await run(
        factory,
        await guard_decision(
            factory, tenant, rule=PROVIDER_KEY_RULE, tags=SECRET_TAGS, dry_run=True
        ),
    )
    [incident] = await found(factory, tenant)
    assert (incident.rule_id, incident.severity, incident.item_count) == (
        "critical_single_match",
        "critical",
        1,
    )
    assert incident.title == f"Critical guard match: {PROVIDER_KEY_RULE}"
    assert incident.tags == SECRET_TAGS

    again = await guard_decision(factory, tenant, rule=PROVIDER_KEY_RULE, tags=SECRET_TAGS)
    await run(factory, again)
    assert [record.item_count for record in await found(factory, tenant)] == [2]


async def test_repeated_blocks_open_at_the_fifth(factory: SessionFactory, tenant: Tenant) -> None:
    ignored: list[dict[str, Any]] = [
        {"decided": "alert"},
        {"dry_run": True},
        {"engine_error": True},
        {"bypassed": True},
    ]
    for options in ignored:
        await run(factory, await guard_decision(factory, tenant, **options))
    for _ in range(4):
        await run(factory, await guard_decision(factory, tenant))
    assert await found(factory, tenant) == []

    await run(factory, await guard_decision(factory, tenant, tags=["atlas:AML.T0054"]))
    [incident] = await found(factory, tenant)
    assert (incident.rule_id, incident.severity, incident.item_count) == (
        "repeated_guard_blocks",
        "medium",
        5,
    )
    assert incident.tags == sorted({*INJECTION_TAGS, "atlas:AML.T0054"})


def test_rule_tags_and_critical_rules_are_in_the_registry() -> None:
    registry = (BACKEND.parent / "policies" / "guard" / "tags.rego").read_text()
    from hawkxdr.incidents.rules.critical_single_match import CRITICAL_RULES

    assert all(f'"{rule_id}"' in registry for rule_id in CRITICAL_RULES)
    assert {rule.rule_id for rule in load_rules()} == {
        "brute_force_login",
        "critical_single_match",
        "mcp_rug_pull",
        "password_spraying",
        "repeated_gateway_denials",
        "repeated_guard_blocks",
    }


async def test_workers_accept_incident_messages(factory: SessionFactory, tenant: Tenant) -> None:
    await fail_logins(factory, tenant, 5)
    [incident] = await found(factory, tenant)

    def message(kind: str, incident_id: UUID) -> Envelope:
        return Envelope(
            message_id=uuid4(),
            org_id=tenant.org_id,
            app_id=tenant.app_id,
            event_row_id=incident_id,
            received_at=datetime.now(UTC),
            type=kind,
        )

    opened = message("incident.opened", incident.id)
    escalated = message("incident.escalated", incident.id)
    await run(factory, opened, escalated)
    assert not await process(factory, HandlerRegistry(), Correlator(), opened)
    with pytest.raises(PermanentError, match="incident not found"):
        await process(factory, HandlerRegistry(), Correlator(), message("incident.opened", uuid4()))


async def test_cli_lists_shows_acknowledges_and_resolves(
    monkeypatch: pytest.MonkeyPatch,
    postgres: Postgres,
    redis_url: str,
    tmp_path: Path,
    factory: SessionFactory,
    tenant: Tenant,
) -> None:
    monkeypatch.setenv("DATABASE_URL", postgres.app_url)
    pipeline = Pipeline(postgres, redis_url, f"test:{uuid4().hex}", tmp_path / "heartbeat")
    await fail_logins(factory, tenant, 5)
    [incident] = await found(factory, tenant)
    org = ("--org-id", str(tenant.org_id))
    one = (*org, "--incident-id", str(incident.id))

    listed = await cli(pipeline, "incidents-list", *org, "--status", "open")
    ids = {
        record["id"]
        for record in map(json.loads, listed.stdout.splitlines())
        if record["rule_id"] != "seed"
    }
    assert ids == {str(incident.id)}
    shown = await cli(pipeline, "incidents-show", *one)
    assert len(json.loads(shown.stdout)["items"]) == 5
    assert (await cli(pipeline, "incidents-ack", *one, "--actor", "dana")).exit_code == 0
    assert (await cli(pipeline, "incidents-resolve", *one, "--actor", "dana")).exit_code == 0
    refused = await cli(pipeline, "incidents-ack", *one, "--actor", "dana")
    assert refused.exit_code == 1
    assert "cannot move an incident from resolved" in refused.output


async def test_content_is_in_no_incident_row_message_span_or_log(
    postgres: Postgres,
    redis_url: str,
    opa: tuple[str, DockerContainer],
    tmp_path: Path,
    factory: SessionFactory,
    capsys: pytest.CaptureFixture[str],
) -> None:
    await empty_outbox(postgres)
    tenant = await make_tenant(factory)
    await empty_outbox(postgres)
    key = await service.issue_api_key(
        factory, tenant.org_id, tenant.app_id, "both", ["events:write", "guard:check"]
    )
    signer = Signer(key.raw, tenant.secret.key_id, tenant.secret.raw)
    pipeline = Pipeline(
        postgres, redis_url, f"test:{uuid4().hex}", tmp_path / "heartbeat", opa_url=opa[0]
    )
    exporter = InMemorySpanExporter()
    tracing.shutdown()
    tracing.configure("test", exporter=exporter)
    try:
        async with (
            client_for(pipeline.api(opa_timeout_seconds=5.0)) as api,
            HawkXDRClient("http://test", signer, transport=api._transport) as client,
        ):
            await client.send_events(
                [
                    {
                        "event_id": uuid4().hex,
                        "type": "auth.login_failed",
                        "occurred_at": datetime.now(UTC).isoformat(),
                        "actor": {"type": "user", "id": "carol"},
                        "attributes": {"password": MARKER},
                    }
                    for _ in range(5)
                ]
            )
            answer = await client.guard.check(
                "output", f"{MARKER} sk-ant-api03-{'Ab3' * 32}", actor_id="carol"
            )
        assert not answer.allowed

        async def done() -> bool:
            return len(await found(factory, tenant)) == 2

        async with pipeline.running_relay(), pipeline.running_worker():
            await eventually(done)

            async def published() -> bool:
                async with tenant_session(factory, tenant.org_id) as session:
                    waiting = await session.scalar(
                        text("SELECT count(*) FROM outbox WHERE published_at IS NULL")
                    )
                return bool(waiting == 0)

            await eventually(published)
        spans = [span.to_json() for span in exporter.get_finished_spans()]
    finally:
        tracing.shutdown()

    async with tenant_session(factory, tenant.org_id) as session:
        rows = [
            row
            for table in (
                IncidentRecord,
                IncidentItem,
                IncidentEvidence,
                CorrelationSignal,
                OutboxMessage,
            )
            for row in await session.scalars(
                text(f"SELECT row_to_json(t)::text FROM {table.__tablename__} t")
            )
        ]
    redis = Redis.from_url(redis_url)
    try:
        messages = str(await redis.xrange(pipeline.stream))
    finally:
        await redis.aclose()
    output = capsys.readouterr()
    logs = output.out + output.err

    # Something was there to search, so an empty haystack cannot pass.
    assert any('"incidents.correlate"' in span for span in spans)
    assert "incident.opened" in messages
    assert len(rows) >= 10
    for place in (*rows, messages, *spans, logs):
        assert MARKER not in place
