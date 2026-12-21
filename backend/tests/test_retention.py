"""Stage 6d: pruning and retention, on real Postgres as the real retention role.

Rows are made old by giving them old timestamps. Every scenario runs in its own organization,
and only scratch databases are ever pruned across all organizations.
"""

import asyncio
import json
import subprocess
import time
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, create_async_engine
from testcontainers.core.container import DockerContainer
from testcontainers.core.wait_strategies import LogMessageWaitStrategy
from typer.testing import CliRunner

from hawkxdr.approvals import records
from hawkxdr.approvals.operators import VerifiedOperator
from hawkxdr.audit import verify
from hawkxdr.core import actors
from hawkxdr.core.db.engine import SessionFactory, create_engine, create_session_factory
from hawkxdr.core.db.models import (
    AgentToken,
    AlertDelivery,
    Approval,
    ApprovalRecord,
    AuditChain,
    CorrelationSignal,
    Event,
    EventKey,
    EventProcessing,
    GuardDecisionRecord,
    IncidentEvidence,
    IncidentItem,
    IncidentRecord,
    Investigation,
    InvestigationClaim,
    McpGatewayEvent,
    McpToolChange,
    Operator,
    OperatorToken,
)
from hawkxdr.core.db.session import tenant_session
from hawkxdr.core.settings import (
    RETENTION_MIN_EVENT_DAYS,
    RETENTION_MIN_INCIDENT_DAYS,
    RETENTION_MIN_TOKEN_DAYS,
    RETENTION_MIN_TOOL_CHANGE_DAYS,
    ApiSettings,
    DatabaseSettings,
    RetentionSettings,
)
from hawkxdr.investigator.actions import Target, TargetKind
from hawkxdr.investigator.schema import Action
from hawkxdr.retention import engine, rules
from hawkxdr.tenants.cli import app as admin_app
from tests.conftest import (
    DATABASE,
    INIT_SCRIPT,
    Postgres,
    Tenant,
    alembic,
    client_for,
    make_tenant,
    restored_logging,
    scratch_database,
    wait_until_ready,
)
from tests.test_approvals import approve, make_investigation, make_operator
from tests.test_executor import case_key
from tests.test_guard import send as guard_check
from tests.test_guard import with_guard_key
from tests.test_intake import encode, event, send, signer_for
from tests.test_investigator import make_incident

ACTOR = actors.cli_actor("tester")
SRC = Path(__file__).resolve().parents[1] / "src" / "hawkxdr"
PERIODS: dict[str, int | None] = {
    "events": 30,
    "event_keys": 60,
    "incidents": 90,
    "tokens": 30,
    "tool_changes": 180,
}
OPTIONS = engine.Options(periods=PERIODS, batch_size=100, lock_timeout_ms=200)
OLD = 400
"""Older than every period in ``PERIODS``."""
NEVER_PRUNED = (ApprovalRecord, AuditChain, Approval, Operator)


def ago(days: float) -> datetime:
    return datetime.now(UTC) - timedelta(days=days)


@pytest.fixture(autouse=True)
async def old_partitions(postgres: Postgres) -> None:
    await make_partitions(postgres.url("hawkxdr_owner", postgres.owner_password))


async def make_partitions(owner_url: str) -> None:
    """Create the monthly partitions the old rows of these tests fall in, as the owner."""
    owner = create_async_engine(owner_url)
    try:
        async with owner.begin() as connection:
            for days in (OLD, 45, 10, 3):
                month = ago(days).date()
                await connection.execute(
                    text("SELECT public.create_events_partition(:m)"), {"m": month}
                )
                await connection.execute(
                    text("SELECT public.create_monthly_partition('guard_decisions', :m)"),
                    {"m": month},
                )
    finally:
        await owner.dispose()


@asynccontextmanager
async def role_factory(url: str) -> AsyncIterator[SessionFactory]:
    database = create_async_engine(url)
    try:
        yield create_session_factory(database)
    finally:
        await database.dispose()


@pytest.fixture
async def retention(postgres: Postgres) -> AsyncIterator[SessionFactory]:
    async with role_factory(postgres.retention_url) as factory:
        yield factory


@pytest.fixture
async def tenant(factory: SessionFactory) -> Tenant:
    return await make_tenant(factory)


async def run_apply(
    retention: SessionFactory, tenant: Tenant, options: engine.Options = OPTIONS, **kwargs: Any
) -> engine.OrgReport:
    now = await engine.database_now(retention)
    return await engine.apply(retention, tenant.org_id, options, now, ACTOR, **kwargs)


async def run_plan(
    retention: SessionFactory, tenant: Tenant, options: engine.Options = OPTIONS
) -> engine.OrgReport:
    now = await engine.database_now(retention)
    return await engine.plan(retention, tenant.org_id, options, now)


# --- seeding old rows ------------------------------------------------------------------------


@dataclass
class Seeder:
    """Store rows of one organization with the timestamps a test wants."""

    factory: SessionFactory
    tenant: Tenant

    async def add(self, *rows: Any) -> None:
        async with tenant_session(self.factory, self.tenant.org_id) as session:
            for row in rows:
                session.add(row)
                await session.flush()

    async def event(self, age: float, *, processed: bool = True) -> "Raw":
        row_id, event_id = uuid4(), uuid4().hex
        common = {"org_id": self.tenant.org_id, "app_id": self.tenant.app_id}
        await self.add(
            Event(
                id=row_id,
                received_at=ago(age),
                event_id=event_id,
                type="t",
                payload={},
                **common,
            ),
            EventKey(event_id=event_id, received_at=ago(age), **common),
        )
        if processed:
            await self.processed(row_id, age)
        return Raw(Event, row_id, "event", event_id)

    async def decision(self, age: float, *, processed: bool = True) -> "Raw":
        row_id = uuid4()
        await self.add(
            GuardDecisionRecord(
                id=row_id,
                created_at=ago(age),
                org_id=self.tenant.org_id,
                app_id=self.tenant.app_id,
                stage="input",
                action="allow",
                decided_action="allow",
                engine_error=False,
                matches=[],
                content_sha256="0" * 64,
                content_length=0,
            )
        )
        if processed:
            await self.processed(row_id, age)
        return Raw(GuardDecisionRecord, row_id, "guard_decision")

    async def denial(
        self, age: float, *, token_id: UUID | None = None, tool: str = "tool"
    ) -> "Raw":
        row_id = uuid4()
        await self.add(
            McpGatewayEvent(
                id=row_id,
                created_at=ago(age),
                org_id=self.tenant.org_id,
                app_id=self.tenant.app_id,
                token_id=token_id or uuid4(),
                server="server",
                tool=tool,
                reason="blocked",
            )
        )
        await self.processed(row_id, age)
        return Raw(McpGatewayEvent, row_id, "gateway_denial")

    async def processed(self, row_id: UUID, age: float) -> None:
        await self.add(
            EventProcessing(org_id=self.tenant.org_id, event_row_id=row_id, processed_at=ago(age))
        )

    async def signal(self, age: float) -> UUID:
        item_id = uuid4()
        await self.add(
            CorrelationSignal(
                org_id=self.tenant.org_id,
                app_id=self.tenant.app_id,
                rule_id="r",
                correlation_key="actor:a",
                item_id=item_id,
                item_type="event",
                label="x",
                seen_at=ago(age),
                severity="low",
            )
        )
        return item_id

    async def incident(
        self,
        *items: "Raw",
        resolved: float | None = OLD,
        decided: bool = False,
        key: str | None = None,
    ) -> UUID:
        """Store an incident resolved ``resolved`` days ago (``None``: open), with children."""
        org = self.tenant.org_id
        incident_id = uuid4()
        await self.add(
            IncidentRecord(
                id=incident_id,
                org_id=org,
                app_id=self.tenant.app_id,
                rule_id=f"r-{incident_id.hex}",
                correlation_key=key or f"actor:{incident_id.hex}",
                title="t",
                severity="low",
                status="open" if resolved is None else "resolved",
                active=False,
                first_seen=ago(OLD),
                last_seen=ago(OLD),
                resolved_at=None if resolved is None else ago(resolved),
                resolved_by=None if resolved is None else "cli",
                item_count=len(items),
            )
        )
        children: list[Any] = []
        for item in items:
            common = {"incident_id": incident_id, "item_id": item.id, "org_id": org}
            children.append(
                IncidentItem(
                    rule_id=f"r-{incident_id.hex}",
                    item_type=item.item_type,
                    label="x",
                    seen_at=ago(OLD),
                    **common,
                )
            )
            children.append(
                IncidentEvidence(
                    item_type=item.item_type,
                    status="masked",
                    untrusted_fields={},
                    mask_counts={},
                    **common,
                )
            )
        investigation_id = uuid4()
        children += [
            Investigation(
                id=investigation_id,
                org_id=org,
                incident_id=incident_id,
                prompt_version="v",
                prompt_sha256="0" * 64,
                model_name="m",
                model_version="1",
                incident_severity="low",
                incident_item_count=1,
                recommended_action="escalate_to_human",
                status="rejected",
                result_code="r",
                input_tokens=0,
                output_tokens=0,
            ),
            InvestigationClaim(
                org_id=org,
                incident_id=incident_id,
                prompt_version="v",
                incident_severity="low",
                lease_until=ago(OLD),
            ),
            AlertDelivery(
                org_id=org,
                destination_id=uuid4(),
                incident_id=incident_id,
                severity="low",
                kind="opened",
                next_attempt_at=ago(OLD),
            ),
        ]
        await self.add(*children)
        if decided:
            operator, _ = await make_operator(self.factory, self.tenant)
            await deny(self.factory, self.tenant, operator, incident_id, investigation_id)
        return incident_id

    async def agent_token(self, expired: float) -> UUID:
        token_id = uuid4()
        await self.add(
            AgentToken(
                id=token_id,
                org_id=self.tenant.org_id,
                app_id=self.tenant.app_id,
                token_prefix="t",
                token_hash=uuid4().hex + uuid4().hex,
                tools=["a__b"],
                created_at=ago(expired + 1),
                expires_at=ago(expired),
                created_by="test",
            )
        )
        return token_id

    async def operator_token(self, expired: float) -> UUID:
        operator, _ = await make_operator(self.factory, self.tenant)
        token_id = uuid4()
        await self.add(
            OperatorToken(
                id=token_id,
                org_id=self.tenant.org_id,
                operator_id=operator.operator_id,
                token_prefix="t",
                token_hash=uuid4().hex + uuid4().hex,
                created_at=ago(expired + 1),
                expires_at=ago(expired),
                created_by="test",
            )
        )
        return token_id

    async def tool_change(self, age: float, tool_id: UUID, tool_name: str = "other") -> UUID:
        change_id = uuid4()
        await self.add(
            McpToolChange(
                id=change_id,
                org_id=self.tenant.org_id,
                server_id=uuid4(),
                tool_id=tool_id,
                tool_name=tool_name,
                kind="changed",
                actor="seed",
                created_at=ago(age),
            )
        )
        return change_id


@dataclass(frozen=True)
class Raw:
    """A raw row an incident can refer to."""

    model: type[Any]
    id: UUID
    item_type: str
    event_id: str = ""


async def deny(
    factory: SessionFactory,
    tenant: Tenant,
    operator: VerifiedOperator,
    incident_id: UUID,
    investigation_id: UUID,
) -> None:
    async with tenant_session(factory, tenant.org_id) as session:
        await records.append(
            session,
            kind="denied",
            operator=operator,
            investigation_id=investigation_id,
            incident_id=incident_id,
            action="enable_guard_block_mode",
            investigation_hash="0" * 64,
        )


async def exists(factory: SessionFactory, tenant: Tenant, model: type[Any], **match: Any) -> bool:
    async with tenant_session(factory, tenant.org_id) as session:
        query = select(model).filter_by(**match).limit(1)
        return await session.scalar(query) is not None


async def there(factory: SessionFactory, tenant: Tenant, raw: Raw) -> bool:
    return await exists(factory, tenant, raw.model, id=raw.id)


async def row_counts(factory: SessionFactory, tenant: Tenant) -> dict[str, int]:
    """Count the organization's rows in every table retention can reach, as the runtime role."""
    names = (
        *(table.name for table in rules.TABLES),
        *rules.INCIDENT_CHILDREN,
        "incidents",
        "approvals",
        "approval_records",
        "executions",
        "audit_chain",
    )
    async with tenant_session(factory, tenant.org_id) as session:
        return {
            name: int(await session.scalar(text(f"SELECT count(*) FROM {name}")) or 0)
            for name in names
        }


@dataclass
class Scene:
    """One organization with a row for every reason to go or to stay."""

    gone: dict[str, Raw]
    stays: dict[str, Raw]
    incidents_gone: list[UUID]
    incidents_stay: list[UUID]


async def build_scene(seed: Seeder) -> Scene:
    gone = {
        "event": await seed.event(OLD),
        "event_45_days": await seed.event(45),
        "decision": await seed.decision(OLD),
        "denial": await seed.denial(OLD),
    }
    stays = {
        "event_new": await seed.event(3),
        "event_unprocessed": await seed.event(OLD, processed=False),
        "event_open": await seed.event(OLD),
        "event_decided": await seed.event(OLD),
        "event_recent_incident": await seed.event(OLD),
        "decision_unprocessed": await seed.decision(OLD, processed=False),
        "decision_open": await seed.decision(OLD),
        "denial_open": await seed.denial(OLD),
    }
    with_event = await seed.event(OLD)
    gone["event_in_released_incident"] = with_event
    released = await seed.incident(with_event)
    held = [
        await seed.incident(
            stays["event_open"], stays["decision_open"], stays["denial_open"], resolved=None
        ),
        await seed.incident(stays["event_decided"], decided=True),
        await seed.incident(stays["event_recent_incident"], resolved=10),
    ]
    return Scene(gone, stays, [released], held)


# --- what goes and what stays ----------------------------------------------------------------


async def test_old_unheld_rows_go_and_new_and_held_rows_stay(
    factory: SessionFactory, retention: SessionFactory, tenant: Tenant
) -> None:
    seed = Seeder(factory, tenant)
    scene = await build_scene(seed)
    old_signal, new_signal = await seed.signal(OLD), await seed.signal(3)

    report = await run_apply(retention, tenant)

    assert report.interrupted == []
    for name, raw in scene.gone.items():
        assert not await there(factory, tenant, raw), name
        assert not await exists(factory, tenant, EventProcessing, event_row_id=raw.id), name
    for name, raw in scene.stays.items():
        assert await there(factory, tenant, raw), name
    for incident_id in scene.incidents_gone:
        assert not await exists(factory, tenant, IncidentRecord, id=incident_id)
        for child in (IncidentItem, IncidentEvidence, Investigation, AlertDelivery):
            assert not await exists(factory, tenant, child, incident_id=incident_id), child
        assert not await exists(factory, tenant, InvestigationClaim, incident_id=incident_id)
    for incident_id in scene.incidents_stay:
        assert await exists(factory, tenant, IncidentRecord, id=incident_id)
        for child in (IncidentItem, IncidentEvidence, Investigation, AlertDelivery):
            assert await exists(factory, tenant, child, incident_id=incident_id), child
    assert not await exists(factory, tenant, CorrelationSignal, item_id=old_signal)
    assert await exists(factory, tenant, CorrelationSignal, item_id=new_signal)

    # A key goes only once its event has, and only once it is older than the key period.
    async def key(raw: Raw) -> bool:
        return await exists(factory, tenant, EventKey, event_id=raw.event_id)

    assert not await key(scene.gone["event"])
    assert await key(scene.gone["event_45_days"])
    assert await key(scene.stays["event_unprocessed"])
    assert await key(scene.stays["event_open"])


async def test_the_dry_run_changes_nothing_and_reports_what_apply_then_does(
    factory: SessionFactory, retention: SessionFactory, tenant: Tenant
) -> None:
    seed = Seeder(factory, tenant)
    await build_scene(seed)
    await seed.signal(OLD)
    await seed.agent_token(OLD)
    await seed.operator_token(OLD)
    await seed.tool_change(OLD, uuid4())
    before = await row_counts(factory, tenant)

    plan = await run_plan(retention, tenant)

    assert await row_counts(factory, tenant) == before
    assert plan.held["events"] == {"incident": 3, "unprocessed": 1}
    assert plan.held["guard_decisions"] == {"incident": 1, "unprocessed": 1}
    assert plan.held["mcp_gateway_events"] == {"incident": 1}
    assert plan.held["incidents"]["approval"] == 1
    # The seeded incident of the tenant and the open one here.
    assert plan.held["incidents"]["unresolved"] == 1

    report = await run_apply(retention, tenant)

    expected = {name: count for name, count in plan.eligible.items() if count}
    assert report.deleted == expected
    after = await row_counts(factory, tenant)
    for name, count in before.items():
        assert after[name] == count - expected.get(name, 0), name
    # A second run has nothing left to do.
    assert (await run_apply(retention, tenant)).deleted == {}


async def test_no_period_means_nothing_is_ever_deleted(
    factory: SessionFactory, retention: SessionFactory, tenant: Tenant
) -> None:
    seed = Seeder(factory, tenant)
    await build_scene(seed)
    before = await row_counts(factory, tenant)
    unset = engine.Options(periods=dict.fromkeys(PERIODS))

    assert (await run_plan(retention, tenant, unset)).eligible == {}
    assert (await run_apply(retention, tenant, unset)).deleted == {}

    assert await row_counts(factory, tenant) == before


async def test_without_an_incident_period_every_referenced_row_stays(
    factory: SessionFactory, retention: SessionFactory, tenant: Tenant
) -> None:
    seed = Seeder(factory, tenant)
    scene = await build_scene(seed)
    events_only = replace(OPTIONS, periods=PERIODS | {"incidents": None})

    await run_apply(retention, tenant, events_only)

    assert await there(factory, tenant, scene.gone["event_in_released_incident"])
    assert await exists(factory, tenant, IncidentRecord, id=scene.incidents_gone[0])
    assert not await there(factory, tenant, scene.gone["event"])


async def test_approvals_records_and_the_audit_chain_are_never_pruned(
    factory: SessionFactory, retention: SessionFactory, postgres: Postgres, tenant: Tenant
) -> None:
    approver, _ = await make_operator(factory, tenant)
    case = await case_key(factory, tenant, approver)
    async with tenant_session(factory, tenant.org_id) as session:
        investigation = await session.get(Investigation, case.investigation_id)
        assert investigation is not None
        incident_id = investigation.incident_id
        await session.execute(
            update(IncidentRecord)
            .where(IncidentRecord.id == incident_id)
            .values(status="resolved", resolved_at=ago(OLD), resolved_by="cli")
        )
    before = await row_counts(factory, tenant)

    await run_apply(retention, tenant)

    after = await row_counts(factory, tenant)
    for name in ("approvals", "approval_records", "executions", "audit_chain", "incidents"):
        assert after[name] == before[name], name
    assert await exists(factory, tenant, Investigation, id=case.investigation_id)
    assert await exists(factory, tenant, IncidentEvidence, incident_id=incident_id)
    async with role_factory(postgres.audit_url) as audit:
        assert (await verify.verify(audit, [tenant.org_id])).ok


async def test_tokens_are_held_by_approvals_denials_and_incidents(
    factory: SessionFactory, retention: SessionFactory, tenant: Tenant
) -> None:
    seed = Seeder(factory, tenant)
    free = await seed.agent_token(OLD)
    recent = await seed.agent_token(10)
    targeted = await seed.agent_token(OLD)
    in_snapshot = await seed.agent_token(OLD)
    in_denial = await seed.agent_token(OLD)
    in_old_denial = await seed.agent_token(OLD)
    in_key = await seed.agent_token(OLD)
    await seed.incident(await seed.denial(OLD, token_id=in_denial), resolved=None)
    await seed.denial(OLD, token_id=in_old_denial)
    await seed.incident(resolved=None, key=f"token:{in_key}")
    approver, _ = await make_operator(factory, tenant)
    incident_id, _ = await make_incident(factory, tenant)
    for kind, target_id, snapshot in (
        ("agent_token", targeted, {}),
        ("app_tokens", tenant.app_id, {"token_ids": [str(in_snapshot)]}),
    ):
        investigation_id = await make_investigation(
            factory,
            tenant,
            incident_id,
            Action.REVOKE_AGENT_TOKENS,
            Target(TargetKind.AGENT_TOKEN, target_id),
            prompt_version=uuid4().hex,
        )
        await seed.add(
            Approval(
                org_id=tenant.org_id,
                investigation_id=investigation_id,
                incident_id=incident_id,
                action="revoke_agent_tokens",
                target_kind=kind,
                target_id=target_id,
                snapshot=snapshot,
                snapshot_sha256="0" * 64,
                token_prefix="p",
                token_hash=uuid4().hex + uuid4().hex,
                operator_id=approver.operator_id,
                issued_at=ago(OLD + 1),
                expires_at=ago(OLD),
                state="revoked",
            )
        )
    old_operator, new_operator = await seed.operator_token(OLD), await seed.operator_token(10)

    plan = await run_plan(retention, tenant)
    await run_apply(retention, tenant)

    assert plan.held["agent_tokens"] == {"approval": 2, "gateway_denial": 1, "incident": 1}

    async def token(token_id: UUID) -> bool:
        return await exists(factory, tenant, AgentToken, id=token_id)

    assert not await token(free)
    # Its only denial is pruned in the same run, so nothing needs it.
    assert not await token(in_old_denial)
    for name, token_id in (
        ("recent", recent),
        ("targeted", targeted),
        ("in_snapshot", in_snapshot),
        ("in_denial", in_denial),
        ("in_key", in_key),
    ):
        assert await token(token_id), name
    assert not await exists(factory, tenant, OperatorToken, id=old_operator)
    assert await exists(factory, tenant, OperatorToken, id=new_operator)


async def test_tool_history_is_held_by_approvals_and_kept_incidents(
    factory: SessionFactory, retention: SessionFactory, tenant: Tenant
) -> None:
    seed = Seeder(factory, tenant)
    approved_tool = uuid4()
    free = await seed.tool_change(OLD, uuid4())
    recent = await seed.tool_change(100, uuid4())
    approved = await seed.tool_change(OLD, approved_tool)
    named = await seed.tool_change(OLD, uuid4(), "pulled")
    await seed.incident(await seed.denial(OLD, tool="pulled"), resolved=None)
    approver, _ = await make_operator(factory, tenant)
    incident_id, _ = await make_incident(factory, tenant)
    investigation_id = await make_investigation(
        factory,
        tenant,
        incident_id,
        Action.BLOCK_MCP_TOOL,
        Target(TargetKind.MCP_TOOL, approved_tool),
    )
    await seed.add(
        Approval(
            org_id=tenant.org_id,
            investigation_id=investigation_id,
            incident_id=incident_id,
            action="block_mcp_tool",
            target_kind="mcp_tool",
            target_id=approved_tool,
            snapshot={},
            snapshot_sha256="0" * 64,
            token_prefix="p",
            token_hash=uuid4().hex + uuid4().hex,
            operator_id=approver.operator_id,
            issued_at=ago(OLD + 1),
            expires_at=ago(OLD),
            state="revoked",
        )
    )

    await run_apply(retention, tenant)

    async def change(change_id: UUID) -> bool:
        return await exists(factory, tenant, McpToolChange, id=change_id)

    assert not await change(free)
    assert await change(recent)
    assert await change(approved)
    assert await change(named)


async def test_another_organization_is_never_touched(
    factory: SessionFactory, retention: SessionFactory, tenant: Tenant
) -> None:
    other = await make_tenant(factory)
    await build_scene(Seeder(factory, other))
    await build_scene(Seeder(factory, tenant))
    before = await row_counts(factory, other)

    await run_apply(retention, tenant)

    assert await row_counts(factory, other) == before


# --- the database holds the role whatever the code asks --------------------------------------


@asynccontextmanager
async def as_role(factory: SessionFactory, org_id: UUID) -> AsyncIterator[AsyncSession]:
    async with tenant_session(factory, org_id) as session:
        yield session


async def test_a_delete_with_no_condition_removes_only_what_may_go(
    factory: SessionFactory, retention: SessionFactory, tenant: Tenant
) -> None:
    """What a stolen password could do: ask for everything."""
    seed = Seeder(factory, tenant)
    scene = await build_scene(seed)
    free_token, new_token = await seed.agent_token(OLD), await seed.agent_token(3)
    new_change = await seed.tool_change(80, uuid4())
    new_signal = await seed.signal(3)
    order = (
        *rules.INCIDENT_CHILDREN,
        "incidents",
        *(table.name for table in rules.TABLES),
    )

    for name in order:
        async with as_role(retention, tenant.org_id) as session:
            await session.execute(text(f"DELETE FROM {name}"))

    for name, raw in scene.stays.items():
        assert await there(factory, tenant, raw), name
    for name, raw in scene.gone.items():
        assert not await there(factory, tenant, raw), name
    for incident_id in scene.incidents_stay:
        assert await exists(factory, tenant, IncidentRecord, id=incident_id)
        assert await exists(factory, tenant, IncidentEvidence, incident_id=incident_id)
        assert await exists(factory, tenant, Investigation, incident_id=incident_id)
    assert not await exists(factory, tenant, AgentToken, id=free_token)
    assert await exists(factory, tenant, AgentToken, id=new_token)
    assert await exists(factory, tenant, McpToolChange, id=new_change)
    assert await exists(factory, tenant, CorrelationSignal, item_id=new_signal)


@pytest.mark.parametrize(
    "statement",
    [
        "DELETE FROM approval_records",
        "DELETE FROM audit_chain",
        "DELETE FROM approvals",
        "DELETE FROM executions",
        "DELETE FROM operators",
        "DELETE FROM organizations",
        "DELETE FROM outbox",
        "TRUNCATE events",
        "SELECT payload FROM events",
        "SELECT * FROM agent_tokens",
        "SELECT token_hash FROM operator_tokens",
        "SELECT untrusted_fields FROM incident_evidence",
        "SELECT name FROM organizations",
        "INSERT INTO event_keys (org_id, app_id, event_id) VALUES "
        "(gen_random_uuid(), gen_random_uuid(), 'x')",
        "UPDATE events SET payload = '{}'",
        "UPDATE incidents SET status = 'resolved'",
        "SELECT * FROM retention_log",
        "UPDATE retention_log SET actor = actor",
        "DELETE FROM retention_log",
        "ALTER TABLE events DISABLE ROW LEVEL SECURITY",
        "SET ROLE hawkxdr_app",
    ],
)
async def test_the_retention_role_has_no_other_power(
    retention: SessionFactory, tenant: Tenant, statement: str
) -> None:
    with pytest.raises(DBAPIError, match=r"(?i)permission|denied|must be"):
        async with as_role(retention, tenant.org_id) as session:
            await session.execute(text(statement))


@pytest.mark.parametrize("name", sorted({*(t.name for t in rules.TABLES), "incidents"}))
async def test_the_lock_privilege_cannot_change_a_row(
    factory: SessionFactory, retention: SessionFactory, tenant: Tenant, name: str
) -> None:
    """``UPDATE`` is granted on one column so rows can be locked; the policy refuses writes."""
    seed = Seeder(factory, tenant)
    await build_scene(seed)
    await seed.signal(3)
    await seed.agent_token(3)
    await seed.operator_token(3)
    await seed.tool_change(3, uuid4())
    async with role_factory_column(retention, tenant, name) as (session, column):
        # A constant, so that only the new row is judged: reading the old value needs SELECT.
        value = "now()" if column == "updated_at" else f"'{tenant.org_id}'"
        with pytest.raises(DBAPIError, match="row-level security"):
            await session.execute(text(f"UPDATE {name} SET {column} = {value}"))


@asynccontextmanager
async def role_factory_column(
    retention: SessionFactory, tenant: Tenant, name: str
) -> AsyncIterator[tuple[AsyncSession, str]]:
    """Yield a retention session and the column it may lock ``name``'s rows through."""
    session = retention()
    try:
        await session.begin()
        await session.execute(
            text("SELECT set_config('app.current_org_id', :org, true)"),
            {"org": str(tenant.org_id)},
        )
        column = await session.scalar(
            text(
                "SELECT a.attname FROM pg_attribute a WHERE a.attrelid = CAST(:t AS regclass) "
                "AND a.attnum > 0 AND NOT a.attisdropped "
                "AND has_column_privilege(a.attrelid, a.attnum, 'UPDATE') LIMIT 1"
            ),
            {"t": name},
        )
        yield session, str(column)
    finally:
        await session.rollback()
        await session.close()


async def test_the_runtime_role_has_nothing_on_the_log_and_cannot_delete_pruned_tables(
    factory: SessionFactory, tenant: Tenant
) -> None:
    for statement in (
        "SELECT * FROM retention_log",
        "INSERT INTO retention_log (org_id) VALUES (gen_random_uuid())",
        "DELETE FROM retention_log",
        "DELETE FROM events",
        "DELETE FROM event_keys",
        "DELETE FROM event_processing",
        "DELETE FROM guard_decisions",
    ):
        with pytest.raises(DBAPIError, match="permission denied"):
            async with tenant_session(factory, tenant.org_id) as session:
                await session.execute(text(statement))


async def test_no_foreign_key_deletes_anything_by_itself(engine: AsyncEngine) -> None:
    async with engine.connect() as connection:
        cascading = await connection.scalars(
            text(
                "SELECT conname FROM pg_constraint WHERE contype = 'f' "
                "AND connamespace = 'public'::regnamespace AND confdeltype NOT IN ('a', 'r')"
            )
        )
        assert cascading.all() == []


# --- live traffic is never blocked -----------------------------------------------------------


@asynccontextmanager
async def holding(url: str, org_id: UUID, *statements: str) -> AsyncIterator[None]:
    """Run ``statements`` in a transaction and keep it open: live work holding its locks."""
    database = create_async_engine(url)
    try:
        async with database.connect() as connection, connection.begin() as transaction:
            await connection.execute(
                text("SELECT set_config('app.current_org_id', :org, true)"), {"org": str(org_id)}
            )
            for statement in statements:
                await connection.execute(text(statement))
            yield
            await transaction.rollback()
    finally:
        await database.dispose()


async def test_rows_locked_by_live_work_are_skipped_not_waited_for(
    factory: SessionFactory, retention: SessionFactory, postgres: Postgres, tenant: Tenant
) -> None:
    seed = Seeder(factory, tenant)
    busy_event, free_event = await seed.event(OLD), await seed.event(OLD)
    busy_token, free_token = await seed.agent_token(OLD), await seed.agent_token(OLD)
    busy_incident, free_incident = await seed.incident(), await seed.incident()
    busy_child = await seed.incident()
    # A long lock timeout: if the prune waited for any of these, this test would show it.
    patient = replace(OPTIONS, lock_timeout_ms=20_000)

    async with holding(
        postgres.app_url,
        tenant.org_id,
        f"SELECT id FROM events WHERE id = '{busy_event.id}' FOR UPDATE",
        f"SELECT id FROM agent_tokens WHERE id = '{busy_token}' FOR NO KEY UPDATE",
        f"SELECT id FROM incidents WHERE id = '{busy_incident}' FOR UPDATE",
        f"SELECT id FROM alert_deliveries WHERE incident_id = '{busy_child}' FOR UPDATE",
    ):
        started = time.monotonic()
        report = await run_apply(retention, tenant, patient)
        assert time.monotonic() - started < 10

    assert report.interrupted == []
    assert report.skipped_incidents == 2
    assert await there(factory, tenant, busy_event)
    assert not await there(factory, tenant, free_event)
    assert await exists(factory, tenant, AgentToken, id=busy_token)
    assert not await exists(factory, tenant, AgentToken, id=free_token)
    assert not await exists(factory, tenant, IncidentRecord, id=free_incident)
    for incident_id in (busy_incident, busy_child):
        # Left whole, not half deleted.
        assert await exists(factory, tenant, IncidentRecord, id=incident_id)
        assert await exists(factory, tenant, Investigation, incident_id=incident_id)
        assert await exists(factory, tenant, AlertDelivery, incident_id=incident_id)

    # The next run takes what was skipped.
    await run_apply(retention, tenant)
    assert not await there(factory, tenant, busy_event)
    assert not await exists(factory, tenant, IncidentRecord, id=busy_incident)


async def test_a_locked_table_ends_the_batch_at_the_lock_timeout(
    factory: SessionFactory, retention: SessionFactory, postgres: Postgres, tenant: Tenant
) -> None:
    seed = Seeder(factory, tenant)
    old_event, old_token = await seed.event(OLD), await seed.agent_token(OLD)
    owner = postgres.url("hawkxdr_owner", postgres.owner_password)

    async with holding(owner, tenant.org_id, "LOCK TABLE event_keys IN EXCLUSIVE MODE"):
        started = time.monotonic()
        report = await run_apply(retention, tenant)
        assert time.monotonic() - started < 10

    assert report.interrupted == ["event_keys"]
    assert not await there(factory, tenant, old_event)
    assert await exists(factory, tenant, EventKey, event_id=old_event.event_id)
    assert not await exists(factory, tenant, AgentToken, id=old_token)


async def test_every_retention_transaction_has_both_timeouts(
    retention: SessionFactory, tenant: Tenant
) -> None:
    options = replace(OPTIONS, lock_timeout_ms=750, statement_timeout_ms=4000)
    async with engine.scoped(retention, tenant.org_id, options) as session:
        assert await session.scalar(text("SHOW lock_timeout")) == "750ms"
        assert await session.scalar(text("SHOW statement_timeout")) == "4s"
    with pytest.raises(DBAPIError, match="statement timeout"):
        async with engine.scoped(
            retention, tenant.org_id, replace(options, statement_timeout_ms=100)
        ) as session:
            await session.execute(text("SELECT pg_sleep(2)"))


async def test_ingest_the_guard_and_approvals_go_on_while_a_batch_is_open(
    factory: SessionFactory,
    retention: SessionFactory,
    api_settings: ApiSettings,
    tenant: Tenant,
) -> None:
    """With every batch's deletes not yet committed, live traffic runs to completion."""
    seed = Seeder(factory, tenant)
    await build_scene(seed)
    await seed.signal(OLD)
    await seed.agent_token(OLD)
    await seed.operator_token(OLD)
    await seed.tool_change(OLD, uuid4())
    approver, _ = await make_operator(factory, tenant)
    guarded = await with_guard_key(factory, tenant)
    await _block_mode_alert_only(factory, tenant)
    during: list[str] = []

    async with client_for(api_settings) as client:

        async def live(table: str, batch: AsyncSession) -> None:
            assert batch.in_transaction()
            # How blocking shows, not a latency budget: a write blocked by the open batch
            # cannot finish until this function returns, so it runs into any bound.
            async with asyncio.timeout(30):
                status, _body = await send(client, signer_for(tenant), encode(event()))
                assert status == 202, table
                status, _result = await guard_check(client, guarded)
                assert status == 200, table
                incident_id, _ = await make_incident(factory, tenant)
                investigation_id = await make_investigation(
                    factory,
                    tenant,
                    incident_id,
                    Action.ENABLE_GUARD_BLOCK_MODE,
                    Target(TargetKind.ORG, tenant.org_id),
                )
                await approve(factory, approver, investigation_id)
            during.append(table)

        report = await run_apply(retention, tenant, before_commit=live)

    assert report.interrupted == []
    assert set(during) >= {
        "incidents",
        "events",
        "guard_decisions",
        "mcp_gateway_events",
        "correlation_signals",
        "event_processing",
        "event_keys",
        "agent_tokens",
        "operator_tokens",
        "mcp_tool_changes",
    }


async def _block_mode_alert_only(factory: SessionFactory, tenant: Tenant) -> None:
    async with tenant_session(factory, tenant.org_id) as session:
        await session.execute(text("UPDATE tenant_guard_settings SET enforcement = 'alert_only'"))


async def test_a_decision_made_after_the_candidates_were_listed_keeps_the_incident(
    factory: SessionFactory, retention: SessionFactory, tenant: Tenant
) -> None:
    seed = Seeder(factory, tenant)
    first, second = await seed.incident(resolved=OLD + 1), await seed.incident()
    approver, _ = await make_operator(factory, tenant)
    async with tenant_session(factory, tenant.org_id) as session:
        investigation_id = await session.scalar(
            select(Investigation.id).where(Investigation.incident_id == second)
        )
    assert investigation_id is not None

    async def decide(_: str, __: AsyncSession) -> None:
        # The first batch (of one) holds the older incident; the second is not yet taken.
        if not await exists(factory, tenant, ApprovalRecord, incident_id=second):
            await deny(factory, tenant, approver, second, investigation_id)

    one_at_a_time = replace(OPTIONS, batch_size=1)
    await run_apply(retention, tenant, one_at_a_time, before_commit=decide)

    assert not await exists(factory, tenant, IncidentRecord, id=first)
    assert await exists(factory, tenant, IncidentRecord, id=second)


# --- the log, and runs that stop half way ----------------------------------------------------


async def log_rows(postgres: Postgres, org_id: UUID) -> list[dict[str, Any]]:
    """Read ``retention_log`` as a database administrator, the only reader there is."""
    admin = create_async_engine(postgres.superuser_url)
    try:
        async with admin.connect() as connection:
            rows = await connection.execute(
                text("SELECT * FROM retention_log WHERE org_id = :org ORDER BY created_at, id"),
                {"org": org_id},
            )
            return [dict(row._mapping) for row in rows]
    finally:
        await admin.dispose()


async def test_every_batch_is_logged_and_a_stopped_run_can_be_repeated(
    factory: SessionFactory, retention: SessionFactory, postgres: Postgres, tenant: Tenant
) -> None:
    seed = Seeder(factory, tenant)
    events = [await seed.event(OLD) for _ in range(5)]
    one_at_a_time = replace(OPTIONS, batch_size=1)
    batches = 0

    async def stop_at_third(table: str, _: AsyncSession) -> None:
        nonlocal batches
        batches += 1
        if batches == 3:
            raise KeyboardInterrupt

    as_of = await engine.database_now(retention)
    with pytest.raises(KeyboardInterrupt):
        await engine.apply(
            retention, tenant.org_id, one_at_a_time, as_of, ACTOR, before_commit=stop_at_third
        )
    left = [raw for raw in events if await there(factory, tenant, raw)]
    rows = await log_rows(postgres, tenant.org_id)
    # Two batches committed with their rows; the third rolled back with its row.
    assert len(left) == 3
    assert [row["counts"] for row in rows] == [{"events": 1}, {"events": 1}]

    await engine.apply(retention, tenant.org_id, one_at_a_time, as_of, ACTOR)

    assert not [raw for raw in events if await there(factory, tenant, raw)]
    rows = await log_rows(postgres, tenant.org_id)
    assert sum(row["counts"].get("events", 0) for row in rows) == 5
    for row in rows:
        assert row["actor"] == "cli:tester (self-declared)"
        assert row["as_of"] == as_of
        assert row["settings"] == one_at_a_time.as_record()
        assert row["settings"]["periods_days"] == PERIODS


async def test_the_database_refuses_an_actor_that_is_not_self_declared(
    retention: SessionFactory, tenant: Tenant
) -> None:
    now = await engine.database_now(retention)
    for actor in ("root", f"operator:root ({uuid4()})", actors.UNKNOWN_REVOKER):
        with pytest.raises(DBAPIError, match="ck_retention_log_actor"):
            await engine.apply(retention, tenant.org_id, OPTIONS, now, actor)


# --- the command -----------------------------------------------------------------------------

runner = CliRunner()


def environment(monkeypatch: pytest.MonkeyPatch, url: str, **periods: str) -> None:
    """Set the command's own environment: no master key, no runtime database URL."""
    monkeypatch.delenv("HAWKXDR_MASTER_KEY", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("RETENTION_DATABASE_URL", url)
    values = {"EVENT_DAYS": "30", "INCIDENT_DAYS": "90"} | periods
    for name in (
        "EVENT_DAYS",
        "EVENT_KEY_DAYS",
        "INCIDENT_DAYS",
        "TOKEN_DAYS",
        "TOOL_CHANGE_DAYS",
    ):
        monkeypatch.setenv(f"RETENTION_{name}", values.get(name, ""))


async def _old_event_tenant(app_url: str) -> tuple[Tenant, Raw]:
    database = create_engine(DatabaseSettings(database_url=app_url))
    try:
        factory = create_session_factory(database)
        tenant = await make_tenant(factory)
        return tenant, await Seeder(factory, tenant).event(OLD)
    finally:
        await database.dispose()


async def _still_there(app_url: str, tenant: Tenant, raw: Raw) -> bool:
    database = create_engine(DatabaseSettings(database_url=app_url))
    try:
        return await there(create_session_factory(database), tenant, raw)
    finally:
        await database.dispose()


def invoke(*args: str) -> Any:
    """Run the command, then put logging back: the same test goes on to use the database."""
    with restored_logging():
        return runner.invoke(admin_app, ["retention-run", *args])


def test_the_command_is_a_dry_run_until_told_and_then_takes_the_dry_runs_time(
    postgres: Postgres, monkeypatch: pytest.MonkeyPatch
) -> None:
    tenant, raw = asyncio.run(_old_event_tenant(postgres.app_url))
    environment(monkeypatch, postgres.retention_url)
    org = str(tenant.org_id)

    dry = invoke("--org-id", org)
    assert dry.exit_code == 0, dry.output
    plan = json.loads(dry.stdout)
    assert plan["mode"] == "dry_run"
    assert plan["organizations"][0]["eligible"]["events"] == 1
    assert plan["kept_for_ever"] == ["tokens", "tool_changes"]
    assert asyncio.run(_still_there(postgres.app_url, tenant, raw))

    # One organization needs no --yes-all.
    done = invoke("--org-id", org, "--apply", "--as-of", plan["as_of"], "--actor", "sam")
    assert done.exit_code == 0, done.output
    result = json.loads(done.stdout)
    assert result["mode"] == "apply"
    assert result["complete"] is True
    assert result["as_of"] == plan["as_of"]
    assert result["organizations"][0]["deleted"]["events"] == 1
    assert not asyncio.run(_still_there(postgres.app_url, tenant, raw))
    assert asyncio.run(log_rows(postgres, tenant.org_id))[0]["actor"] == ("cli:sam (self-declared)")


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ([], "exactly one of --org-id and --all"),
        (["--all", "--org-id", str(uuid4())], "exactly one of --org-id and --all"),
        (["--all", "--apply", "--actor", "sam"], "--apply needs --as-of"),
        (["--all", "--apply", "--as-of", "2026-01-01T00:00:00+00:00"], "--apply needs --as-of"),
        (
            ["--all", "--apply", "--as-of", "2026-01-01T00:00:00+00:00", "--actor", "sam"],
            "add --yes-all",
        ),
        (["--all", "--as-of", "yesterday"], "--as-of must be a time"),
        (["--all", "--as-of", "2026-01-01T00:00:00"], "offset from UTC"),
        (["--all", "--actor", "a\nb"], "actor must be"),
        (["--org-id", str(uuid4())], "organization not found"),
    ],
)
def test_the_command_refuses(
    postgres: Postgres, monkeypatch: pytest.MonkeyPatch, args: list[str], message: str
) -> None:
    tenant, raw = asyncio.run(_old_event_tenant(postgres.app_url))
    environment(monkeypatch, postgres.retention_url)

    result = invoke(*args)

    assert result.exit_code == 2, result.output
    assert message in result.output
    assert asyncio.run(_still_there(postgres.app_url, tenant, raw))


@pytest.mark.parametrize("scope", ["one", "all"])
def test_apply_refuses_a_time_in_the_future(
    postgres: Postgres, monkeypatch: pytest.MonkeyPatch, scope: str
) -> None:
    tenant, raw = asyncio.run(_old_event_tenant(postgres.app_url))
    environment(monkeypatch, postgres.retention_url)
    target = ["--org-id", str(tenant.org_id)] if scope == "one" else ["--all", "--yes-all"]
    later = (datetime.now(UTC) + timedelta(minutes=5)).isoformat()

    result = invoke(*target, "--apply", "--as-of", later, "--actor", "sam")

    assert result.exit_code == 2, result.output
    assert "--as-of is in the future" in result.output
    assert asyncio.run(_still_there(postgres.app_url, tenant, raw))


async def test_all_with_yes_all_prunes_every_organization(
    postgres: Postgres, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with scratch_database(postgres) as database:
        owner = postgres.url("hawkxdr_owner", postgres.owner_password, database)
        app = postgres.url("hawkxdr_app", postgres.app_password, database)
        role = postgres.url("hawkxdr_retention", postgres.retention_password, database)
        await asyncio.to_thread(alembic, owner, "upgrade", "head")
        await make_partitions(owner)
        seeded = [await _old_event_tenant(app), await _old_event_tenant(app)]
        environment(monkeypatch, role)
        now = datetime.now(UTC) - timedelta(seconds=1)
        args = ["--all", "--apply", "--as-of", now.isoformat(), "--actor", "sam"]

        refused = await asyncio.to_thread(invoke, *args)
        assert refused.exit_code == 2
        for tenant, raw in seeded:
            assert await _still_there(app, tenant, raw)

        done = await asyncio.to_thread(invoke, *args, "--yes-all")
        assert done.exit_code == 0, done.output
        assert len(json.loads(done.stdout)["organizations"]) == 2
        for tenant, raw in seeded:
            assert not await _still_there(app, tenant, raw)


@pytest.mark.parametrize(
    ("periods", "name"),
    [
        ({"EVENT_DAYS": "6"}, "RETENTION_EVENT_DAYS"),
        ({"INCIDENT_DAYS": "29"}, "RETENTION_INCIDENT_DAYS"),
        ({"TOKEN_DAYS": "0"}, "RETENTION_TOKEN_DAYS"),
        ({"TOOL_CHANGE_DAYS": "89"}, "RETENTION_TOOL_CHANGE_DAYS"),
        ({"EVENT_KEY_DAYS": "20"}, "RETENTION_EVENT_KEY_DAYS"),
        ({"EVENT_DAYS": "", "EVENT_KEY_DAYS": "90"}, "RETENTION_EVENT_KEY_DAYS"),
    ],
)
def test_periods_below_the_minimum_are_refused_without_printing_the_url(
    monkeypatch: pytest.MonkeyPatch, periods: dict[str, str], name: str
) -> None:
    secret = uuid4().hex
    environment(monkeypatch, f"postgresql+asyncpg://u:{secret}@127.0.0.1:1/x", **periods)

    result = invoke("--all")

    assert result.exit_code == 2
    assert name in result.output
    assert secret not in result.output


def test_an_unreachable_database_is_reported_without_its_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = uuid4().hex
    environment(monkeypatch, f"postgresql+asyncpg://u:{secret}@127.0.0.1:1/x")

    result = invoke("--all")

    assert result.exit_code == 2
    assert secret not in result.output


def test_the_database_minimums_are_the_settings_minimums() -> None:
    source = (SRC.parents[1] / "migrations" / "versions" / "0018_retention.py").read_text()
    for name, value in (
        ("MIN_EVENT_DAYS", RETENTION_MIN_EVENT_DAYS),
        ("MIN_INCIDENT_DAYS", RETENTION_MIN_INCIDENT_DAYS),
        ("MIN_TOKEN_DAYS", RETENTION_MIN_TOKEN_DAYS),
        ("MIN_TOOL_CHANGE_DAYS", RETENTION_MIN_TOOL_CHANGE_DAYS),
    ):
        assert f"\n{name} = {value}\n" in source
    assert f'CLI_PATTERN = r"{actors.CLI_PATTERN}"' in source


def test_retention_reads_no_master_key_and_no_runtime_url() -> None:
    fields = set(RetentionSettings.model_fields)
    assert "database_url" not in fields
    assert not {name for name in fields if "master" in name}
    for path in (SRC / "retention").glob("*.py"):
        source = path.read_text()
        assert "CryptoSettings" not in source, path
        assert "master_key" not in source, path


# --- the migration and the role --------------------------------------------------------------

SNAPSHOT = """
SELECT 'table ' || c.relname || ' ' || coalesce(c.relacl::text, '') FROM pg_class c
  WHERE c.relnamespace = 'public'::regnamespace AND c.relkind IN ('r', 'p', 'S', 'v')
UNION ALL
SELECT 'column ' || c.relname || '.' || a.attname || ' ' || a.attacl::text
  FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
  WHERE c.relnamespace = 'public'::regnamespace AND a.attacl IS NOT NULL
    AND a.attacl::text <> '{}'
UNION ALL
SELECT 'policy ' || tablename || ' ' || policyname || ' ' || permissive || ' ' || cmd || ' '
  || roles::text || ' ' || coalesce(qual, '') || ' ' || coalesce(with_check, '')
  FROM pg_policies WHERE schemaname = 'public'
UNION ALL
SELECT 'index ' || indexdef FROM pg_indexes WHERE schemaname = 'public'
UNION ALL
SELECT 'schema ' || coalesce(nspacl::text, '') FROM pg_namespace WHERE nspname = 'public'
ORDER BY 1
"""


async def _snapshot(owner_url: str) -> list[str]:
    database = create_async_engine(owner_url)
    try:
        async with database.connect() as connection:
            return [str(row) for row in await connection.scalars(text(SNAPSHOT))]
    finally:
        await database.dispose()


async def test_downgrade_restores_every_grant_policy_and_index(postgres: Postgres) -> None:
    async with scratch_database(postgres) as database:
        owner = postgres.url("hawkxdr_owner", postgres.owner_password, database)
        await asyncio.to_thread(alembic, owner, "upgrade", "0017")
        before = await _snapshot(owner)
        await asyncio.to_thread(alembic, owner, "upgrade", "0018")
        upgraded = await _snapshot(owner)
        await asyncio.to_thread(alembic, owner, "downgrade", "0017")
        assert await _snapshot(owner) == before
        await asyncio.to_thread(alembic, owner, "upgrade", "0018")
        assert await _snapshot(owner) == upgraded
    assert upgraded != before


def _docker_exec(
    container: DockerContainer, *command: str, stdin: str = "", env: str = ""
) -> subprocess.CompletedProcess[str]:
    identifier = container.get_wrapped_container().id
    extra = ["-e", env] if env else []
    return subprocess.run(
        ["docker", "exec", "-i", *extra, identifier, *command],  # noqa: S607
        input=stdin,
        check=False,
        capture_output=True,
        text=True,
        timeout=60,
    )


def _login(container: DockerContainer, password: str) -> bool:
    """Log in over TCP from the container's own address, where the server asks for it."""
    result = _docker_exec(
        container,
        "sh",
        "-c",
        f'psql -h "$(hostname -i)" -U hawkxdr_retention -d {DATABASE} -w -c "SELECT 1"',
        env=f"PGPASSWORD={password}",
    )
    return result.returncode == 0


FIRST, SECOND, THIRD = uuid4().hex, uuid4().hex, uuid4().hex
"""Throwaway passwords, made for each run so that none is written down."""


@pytest.fixture(scope="module")
def bare_postgres() -> Iterator[DockerContainer]:
    """Postgres with the roles made by the script, and no migration."""
    names = ("OWNER", "APP", "RELAY", "AUDIT")
    container = (
        DockerContainer("postgres:16")
        .with_env("POSTGRES_PASSWORD", uuid4().hex)
        .with_env("POSTGRES_DB", DATABASE)
        .with_env("HAWKXDR_RETENTION_PASSWORD", FIRST)
        .with_volume_mapping(str(INIT_SCRIPT), "/docker-entrypoint-initdb.d/init-roles.sh", "ro")
        .waiting_for(LogMessageWaitStrategy("database system is ready to accept connections"))
    )
    for name in names:
        container.with_env(f"HAWKXDR_{name}_PASSWORD", uuid4().hex)
    with container:

        def ready() -> None:
            # Listening on TCP: the temporary server used during init does not.
            found = _docker_exec(container, "pg_isready", "-h", "127.0.0.1")
            assert found.returncode == 0

        wait_until_ready(ready)
        yield container


def test_make_roles_adds_the_role_to_an_existing_volume_and_keeps_old_passwords(
    bare_postgres: DockerContainer,
) -> None:
    psql = ("psql", "-U", "postgres", "-d", DATABASE, "-v", "ON_ERROR_STOP=1", "-qtAX", "-c")
    roles = "SELECT rolsuper, rolbypassrls, rolcreaterole FROM pg_roles "
    roles += "WHERE rolname = 'hawkxdr_retention'"
    # A volume from before 6d: the role is not there.
    _docker_exec(bare_postgres, *psql, "DROP OWNED BY hawkxdr_retention")
    dropped = _docker_exec(bare_postgres, *psql, "DROP ROLE hawkxdr_retention")
    assert dropped.returncode == 0, dropped.stderr
    script = ("sh", "/docker-entrypoint-initdb.d/init-roles.sh")

    made = _docker_exec(bare_postgres, *script)

    assert made.returncode == 0, made.stderr
    assert _docker_exec(bare_postgres, *psql, roles).stdout.strip() == "f|f|f"
    assert _login(bare_postgres, FIRST)
    # A second run with another value changes nothing.
    again = _docker_exec(bare_postgres, *script, env=f"HAWKXDR_RETENTION_PASSWORD={SECOND}")
    assert again.returncode == 0, again.stderr
    assert _login(bare_postgres, FIRST)
    assert not _login(bare_postgres, SECOND)
    assert FIRST not in made.stdout + made.stderr + again.stdout + again.stderr


def test_the_documented_reset_command_changes_an_existing_roles_password(
    bare_postgres: DockerContainer,
) -> None:
    documented = "psql -U postgres -d hawkxdr -c '\\password hawkxdr_retention'"
    assert documented in (SRC.parents[2] / "docs" / "RETENTION.md").read_text()

    reset = _docker_exec(
        bare_postgres,
        "psql",
        "-U",
        "postgres",
        "-d",
        DATABASE,
        "-c",
        "\\password hawkxdr_retention",
        stdin=f"{THIRD}\n{THIRD}\n",
    )

    assert reset.returncode == 0, reset.stderr
    assert _login(bare_postgres, THIRD)
    assert not _login(bare_postgres, FIRST)
