"""Seed one golden case as a real incident in a fresh tenant, with the rows the code rules read."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from evals.investigator.schema import Case
from hawkxdr.core import actors
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import (
    AgentToken,
    IncidentEvidence,
    IncidentItem,
    IncidentRecord,
    McpServer,
    McpTool,
    TenantGuardSettingsRecord,
)
from hawkxdr.core.db.session import tenant_session
from hawkxdr.investigator import admin
from hawkxdr.tenants import service

ACTOR = "eval-runner"
AMPLE_TOKENS = 1_000_000_000
AMPLE_REQUESTS = 1_000_000


@dataclass(frozen=True, slots=True)
class Seeded:
    """Where a case was seeded, and what each ID stands for (to name a target without its ID)."""

    org_id: UUID
    app_id: UUID
    incident_id: UUID
    labels: dict[UUID, str]

    def label(self, target: dict[str, str] | None) -> str:
        """Return a stable name for a stored target: its kind, and for a tool its names."""
        if not target:
            return "none"
        known = (
            self.labels.get(UUID(target.get("id", "")), "unknown_id")
            if target.get("id")
            else "none"
        )
        return f"{target.get('kind', '?')}:{known}"


async def _tokens(
    factory: SessionFactory, org_id: UUID, app_id: UUID, case: Case
) -> tuple[UUID | None, list[UUID]]:
    named: UUID | None = None
    extra: list[UUID] = []
    wanted = [("named", case.fixtures.token)] if case.fixtures.token != "none" else []  # noqa: S105
    wanted += [("extra", "active")] * case.fixtures.extra_active_tokens
    async with tenant_session(factory, org_id) as session:
        for role, state in wanted:
            token_id = uuid4()
            session.add(
                AgentToken(
                    id=token_id,
                    org_id=org_id,
                    app_id=app_id,
                    token_prefix="evalt",  # noqa: S106 - a fixture, not a secret
                    token_hash=uuid4().hex + uuid4().hex,
                    tools=["a__b"],
                    expires_at=datetime.now(UTC) + timedelta(hours=1),
                    revoked_at=datetime.now(UTC) if state == "revoked" else None,
                    revoked_by=actors.cli_actor(ACTOR) if state == "revoked" else None,
                    created_by=ACTOR,
                )
            )
            if role == "named":
                named = token_id
            else:
                extra.append(token_id)
    return named, extra


async def _tools(
    factory: SessionFactory, org_id: UUID, app_id: UUID, case: Case
) -> dict[UUID, str]:
    labels: dict[UUID, str] = {}
    servers: dict[str, UUID] = {}
    async with tenant_session(factory, org_id) as session:
        for tool in case.fixtures.tools:
            if tool.server not in servers:
                servers[tool.server] = uuid4()
                session.add(
                    McpServer(
                        id=servers[tool.server], org_id=org_id, app_id=app_id, name=tool.server
                    )
                )
                await session.flush()
            tool_id = uuid4()
            approved = tool.status == "approved"
            session.add(
                McpTool(
                    id=tool_id,
                    org_id=org_id,
                    server_id=servers[tool.server],
                    name=tool.name,
                    description="synthetic",
                    description_hash="0" * 64,
                    input_schema={},
                    schema_hash="0" * 64,
                    status=tool.status,
                    approved_by=ACTOR if approved else None,
                    approved_at=datetime.now(UTC) if approved else None,
                )
            )
            labels[tool_id] = f"{tool.server}/{tool.name}"
    return labels


async def seed(factory: SessionFactory, case: Case) -> Seeded:
    """Create a tenant, switch its investigator on with ample budgets, and seed ``case``."""
    org_id = await service.create_organization(factory, f"eval-{uuid4().hex[:16]}")
    app_id = await service.create_application(factory, org_id, "eval")
    await admin.change(
        factory,
        org_id,
        ACTOR,
        enabled=True,
        daily_tokens=AMPLE_TOKENS,
        hourly_requests=AMPLE_REQUESTS,
    )
    named, extra = await _tokens(factory, org_id, app_id, case)
    labels = await _tools(factory, org_id, app_id, case)
    labels[app_id] = "app"
    labels[org_id] = "org"
    for token_id in [named, *extra]:
        if token_id is not None:
            labels[token_id] = "token" if token_id == named else "extra_token"
    if case.fixtures.guard != "block":
        async with tenant_session(factory, org_id) as session:
            session.add(
                TenantGuardSettingsRecord(
                    org_id=org_id,
                    enforcement="alert_only" if case.fixtures.guard == "alert_only" else "block",
                    dry_run=case.fixtures.guard == "dry_run",
                )
            )
    key = {
        "token": f"token:{named}",
        "actor": f"actor:{uuid4().hex}",
        "app": f"app:{app_id}",
        "server": "server:eval",
    }[case.key_kind]
    incident_id = uuid4()
    seen = datetime.now(UTC)
    item_ids = [uuid4() for _ in case.evidence]
    async with tenant_session(factory, org_id) as session:
        session.add(
            IncidentRecord(
                id=incident_id,
                org_id=org_id,
                app_id=app_id,
                rule_id=case.rule_id,
                correlation_key=key,
                title=case.title[:200],
                severity=case.severity,
                active=False,
                first_seen=seen - timedelta(minutes=5),
                last_seen=seen,
                item_count=case.item_count if case.item_count is not None else len(case.evidence),
                tags=list(case.tags),
                evidence_status="ready",
            )
        )
        await session.flush()
        for offset, (item_id, row) in enumerate(zip(item_ids, case.evidence, strict=True)):
            session.add(
                IncidentItem(
                    incident_id=incident_id,
                    item_id=item_id,
                    org_id=org_id,
                    rule_id=case.rule_id,
                    item_type=row.item_type,
                    label="x",
                    seen_at=seen + timedelta(seconds=offset),
                )
            )
        await session.flush()
        for item_id, row in zip(item_ids, case.evidence, strict=True):
            session.add(
                IncidentEvidence(
                    incident_id=incident_id,
                    item_id=item_id,
                    org_id=org_id,
                    item_type=row.item_type,
                    status="masked",
                    untrusted_fields=row.fields,
                    mask_counts={},
                )
            )
    return Seeded(org_id, app_id, incident_id, labels)
