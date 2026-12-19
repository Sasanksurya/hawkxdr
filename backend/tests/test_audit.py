"""Stage 6c: the audit chain, its verification, anchors, and who revoked.

Tampering is done as the database superuser with triggers off (``session_replication_role =
replica``): the strongest writer there is. The runtime role cannot do any of it, which
``test_rls.py`` and the role tests below show.
"""

import ast
import asyncio
import importlib.util
import itertools
import json
import re
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import create_async_engine
from structlog.testing import capture_logs
from typer.testing import CliRunner

from hawkxdr.approvals import operators, records
from hawkxdr.approvals.operators import VerifiedOperator
from hawkxdr.audit import anchors, hashing, verify
from hawkxdr.audit import cli as audit_cli
from hawkxdr.core import actors
from hawkxdr.core.db.engine import SessionFactory, create_engine, create_session_factory
from hawkxdr.core.db.models import (
    AgentToken,
    ApiKey,
    Approval,
    ApprovalRecord,
    AuditChain,
    IncidentRecord,
    Investigation,
    Operator,
    OperatorToken,
)
from hawkxdr.core.db.session import tenant_session
from hawkxdr.core.settings import AuditSettings, DatabaseSettings
from hawkxdr.mcp_gateway import tokens as agent_tokens
from hawkxdr.tenants import service as tenants
from hawkxdr.tenants.cli import app as admin_app
from tests.conftest import Postgres, Tenant, alembic, make_tenant, scratch_database
from tests.test_approvals import HASHER, make_operator
from tests.test_executor import BUILDERS, Rig, rig, rigs, run  # noqa: F401 - fixtures
from tests.test_investigator import add_token

SRC = Path(__file__).resolve().parents[1] / "src" / "hawkxdr"
MIGRATION = Path(__file__).resolve().parents[1] / "migrations" / "versions" / "0017_audit_chain.py"
ANCHOR_KEY = "ab" * 32
CANARY = "CANARY-audit-5d21"


# --- helpers ---------------------------------------------------------------------------------


@pytest.fixture
async def audit_factory(postgres: Postgres) -> AsyncIterator[SessionFactory]:
    """Yield a session factory for the read-only audit role."""
    engine = create_async_engine(postgres.audit_url)
    yield create_session_factory(engine)
    await engine.dispose()


async def tamper(postgres: Postgres, *statements: tuple[str, dict[str, Any]]) -> None:
    """Run SQL as the superuser, with triggers and foreign keys off: a writer with no limits."""
    engine = create_async_engine(postgres.superuser_url)
    try:
        async with engine.begin() as connection:
            await connection.execute(text("SET LOCAL session_replication_role = replica"))
            for sql, params in statements:
                await connection.execute(text(sql), params)
    finally:
        await engine.dispose()


async def add_denials(
    factory: SessionFactory,
    tenant: Tenant,
    operator: VerifiedOperator,
    count: int,
    reason: str | None = None,
) -> list[UUID]:
    """Append ``count`` chained ``denied`` records, each on an investigation of its own."""
    async with tenant_session(factory, tenant.org_id) as session:
        incident_id = await session.scalar(select(IncidentRecord.id).limit(1))
    assert incident_id is not None
    ids: list[UUID] = []
    for _ in range(count):
        investigation_id = uuid4()
        async with tenant_session(factory, tenant.org_id) as session:
            session.add(
                Investigation(
                    id=investigation_id,
                    org_id=tenant.org_id,
                    incident_id=incident_id,
                    prompt_version=f"audit-{uuid4().hex}",
                    prompt_sha256="0" * 64,
                    model_name="seed",
                    model_version="seed",
                    incident_severity="low",
                    incident_item_count=1,
                    recommended_action="escalate_to_human",
                    status="rejected",
                    result_code="seed",
                    input_tokens=0,
                    output_tokens=0,
                )
            )
            await session.flush()
            ids.append(
                await records.append(
                    session,
                    kind="denied",
                    operator=operator,
                    investigation_id=investigation_id,
                    incident_id=incident_id,
                    action="enable_guard_block_mode",
                    investigation_hash="0" * 64,
                    reason=reason,
                )
            )
    return ids


async def chain_rows(factory: SessionFactory, org_id: UUID) -> list[AuditChain]:
    async with tenant_session(factory, org_id) as session:
        return list(
            await session.scalars(
                select(AuditChain).where(AuditChain.org_id == org_id).order_by(AuditChain.seq)
            )
        )


async def check(
    audit_factory: SessionFactory, org_id: UUID, found: list[anchors.Anchor] | None = None
) -> verify.OrgReport:
    report = await verify.verify(audit_factory, [org_id], found or [])
    return report.orgs[0]


def kinds_of(report: verify.OrgReport) -> list[str]:
    return [finding.kind for finding in report.findings]


@pytest.fixture
async def approver(factory: SessionFactory, tenant: Tenant) -> VerifiedOperator:
    operator, _ = await make_operator(factory, tenant)
    return operator


async def hash_with(postgres: Postgres, org_id: UUID, record_id: UUID, **changes: Any) -> str:
    """Return the content hash a record would have with ``changes`` applied."""
    engine = create_async_engine(postgres.superuser_url)
    try:
        async with tenant_session(create_session_factory(engine), org_id) as session:
            row = await session.get(ApprovalRecord, record_id)
            assert row is not None
            return records.content_hash({**records.canonical_fields(row), **changes})
    finally:
        await engine.dispose()


async def rechain(postgres: Postgres, org_id: UUID, start: int) -> None:
    """Recompute every link from ``start`` on, as a writer who changed a record would."""
    engine = create_async_engine(postgres.superuser_url)
    try:
        async with engine.begin() as connection:
            rows = (
                await connection.execute(
                    text(
                        "SELECT c.seq, c.record_id, c.prev_hash, r.content_hash "
                        "FROM audit_chain c JOIN approval_records r "
                        "ON r.org_id = c.org_id AND r.id = c.record_id "
                        "WHERE c.org_id = :o ORDER BY c.seq"
                    ),
                    {"o": org_id},
                )
            ).all()
            prev = hashing.genesis_hash(org_id)
            for seq, record_id, _old_prev, content_hash in rows:
                link = hashing.link_hash(org_id, seq, prev, record_id, content_hash)
                if seq >= start:
                    await connection.execute(
                        text(
                            "UPDATE audit_chain SET prev_hash = :p, link_hash = :l "
                            "WHERE org_id = :o AND seq = :s"
                        ),
                        {"p": prev, "l": link, "o": org_id, "s": seq},
                    )
                prev = link
    finally:
        await engine.dispose()


# --- hashing ---------------------------------------------------------------------------------


def test_genesis_is_bound_to_the_organization() -> None:
    first, second = uuid4(), uuid4()
    assert hashing.genesis_hash(first) != hashing.genesis_hash(second)
    assert hashing.genesis_hash(first) == hashing.genesis_hash(first)


def test_a_link_covers_every_field() -> None:
    org, record = uuid4(), uuid4()
    base = hashing.link_hash(org, 3, "a" * 64, record, "b" * 64)
    variants = [
        hashing.link_hash(uuid4(), 3, "a" * 64, record, "b" * 64),
        hashing.link_hash(org, 4, "a" * 64, record, "b" * 64),
        hashing.link_hash(org, 3, "c" * 64, record, "b" * 64),
        hashing.link_hash(org, 3, "a" * 64, uuid4(), "b" * 64),
        hashing.link_hash(org, 3, "a" * 64, record, "d" * 64),
    ]
    assert len({base, *variants}) == 6


def test_fields_are_length_prefixed_so_boundaries_cannot_move() -> None:
    assert hashing._frame(b"ab", b"c") != hashing._frame(b"a", b"bc")


def test_the_migrations_copy_of_the_hash_equals_the_runtime_one() -> None:
    spec = importlib.util.spec_from_file_location("migration_0017", MIGRATION)
    assert spec is not None
    assert spec.loader is not None
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    org, record = uuid4(), uuid4()
    assert migration._genesis(org) == hashing.genesis_hash(org)
    assert migration._link(org, 7, "a" * 64, record, "b" * 64) == hashing.link_hash(
        org, 7, "a" * 64, record, "b" * 64
    )
    # The same patterns as the code that writes new revocations.
    assert migration.OPERATOR_PATTERN == actors.OPERATOR_PATTERN
    assert migration.CLI_PATTERN == actors.CLI_PATTERN
    assert migration.LEGACY == actors.UNKNOWN_REVOKER


# --- appending: a gapless chain --------------------------------------------------------------


async def test_every_record_of_a_tenant_is_chained_and_the_chain_verifies(
    factory: SessionFactory, audit_factory: SessionFactory, tenant: Tenant
) -> None:
    rows = await chain_rows(factory, tenant.org_id)
    assert [row.seq for row in rows] == [1, 2, 3]  # the three records make_tenant seeds
    assert rows[0].prev_hash == hashing.genesis_hash(tenant.org_id)
    for before, after in itertools.pairwise(rows):
        assert after.prev_hash == before.link_hash
    report = await check(audit_factory, tenant.org_id)
    assert report.ok
    assert report.chain_length == 3
    assert report.records == 3
    assert report.head_seq == 3
    assert report.head_hash == rows[-1].link_hash


async def test_fifty_concurrent_appends_give_a_gapless_chain(
    factory: SessionFactory,
    audit_factory: SessionFactory,
    tenant: Tenant,
    approver: VerifiedOperator,
) -> None:
    results = await asyncio.gather(
        *(add_denials(factory, tenant, approver, 1) for _ in range(50)), return_exceptions=True
    )
    assert not [result for result in results if isinstance(result, BaseException)]
    rows = await chain_rows(factory, tenant.org_id)
    assert [row.seq for row in rows] == list(range(1, 54))
    assert len({row.record_id for row in rows}) == 53
    for before, after in itertools.pairwise(rows):
        assert after.prev_hash == before.link_hash
    report = await check(audit_factory, tenant.org_id)
    assert report.ok
    assert report.chain_length == 53


async def test_two_organizations_append_at_once_with_separate_chains(
    factory: SessionFactory,
    audit_factory: SessionFactory,
    tenant: Tenant,
    other_tenant: Tenant,
) -> None:
    one, _ = await make_operator(factory, tenant)
    two, _ = await make_operator(factory, other_tenant)
    await asyncio.gather(
        add_denials(factory, tenant, one, 10),
        add_denials(factory, other_tenant, two, 10),
    )
    for org, expected in ((tenant.org_id, 13), (other_tenant.org_id, 13)):
        assert (await check(audit_factory, org)).ok
        assert [row.seq for row in await chain_rows(factory, org)] == list(range(1, expected + 1))
    assert (await chain_rows(factory, tenant.org_id))[0].prev_hash != (
        (await chain_rows(factory, other_tenant.org_id))[0].prev_hash
    )


async def test_a_rolled_back_record_leaves_no_gap_and_no_link(
    factory: SessionFactory, tenant: Tenant, approver: VerifiedOperator
) -> None:
    with pytest.raises(RuntimeError):
        async with tenant_session(factory, tenant.org_id) as session:
            incident_id = await session.scalar(select(IncidentRecord.id).limit(1))
            assert incident_id is not None
            investigation_id = uuid4()
            session.add(
                Investigation(
                    id=investigation_id,
                    org_id=tenant.org_id,
                    incident_id=incident_id,
                    prompt_version="rolled-back",
                    prompt_sha256="0" * 64,
                    model_name="s",
                    model_version="s",
                    incident_severity="low",
                    incident_item_count=1,
                    recommended_action="escalate_to_human",
                    status="rejected",
                    result_code="seed",
                    input_tokens=0,
                    output_tokens=0,
                )
            )
            await session.flush()
            await records.append(
                session,
                kind="denied",
                operator=approver,
                investigation_id=investigation_id,
                incident_id=incident_id,
                action="enable_guard_block_mode",
                investigation_hash="0" * 64,
            )
            raise RuntimeError("abort")
    assert [row.seq for row in await chain_rows(factory, tenant.org_id)] == [1, 2, 3]
    await add_denials(factory, tenant, approver, 1)
    assert [row.seq for row in await chain_rows(factory, tenant.org_id)] == [1, 2, 3, 4]


async def test_a_record_without_a_link_cannot_commit(
    factory: SessionFactory, tenant: Tenant, approver: VerifiedOperator
) -> None:
    """Code that skips the chain fails loudly instead of leaving a silent hole."""
    async with tenant_session(factory, tenant.org_id) as session:
        incident_id = await session.scalar(select(IncidentRecord.id).limit(1))
        investigation_id = uuid4()
        session.add(
            Investigation(
                id=investigation_id,
                org_id=tenant.org_id,
                incident_id=incident_id,
                prompt_version="unchained",
                prompt_sha256="0" * 64,
                model_name="s",
                model_version="s",
                incident_severity="low",
                incident_item_count=1,
                recommended_action="escalate_to_human",
                status="rejected",
                result_code="seed",
                input_tokens=0,
                output_tokens=0,
            )
        )
    with pytest.raises(IntegrityError, match="no audit chain link"):
        async with tenant_session(factory, tenant.org_id) as session:
            session.add(
                ApprovalRecord(
                    org_id=tenant.org_id,
                    kind="denied",
                    operator_id=approver.operator_id,
                    operator_name=approver.name,
                    operator_role="approver",
                    investigation_id=investigation_id,
                    incident_id=incident_id,
                    action="enable_guard_block_mode",
                    investigation_hash="0" * 64,
                    schema_version=1,
                    content_hash="0" * 64,
                )
            )


async def test_a_real_approval_and_execution_are_chained_and_verify(
    factory: SessionFactory,
    audit_factory: SessionFactory,
    tenant: Tenant,
    approver: VerifiedOperator,
    rig: Rig,  # noqa: F811
) -> None:
    for name in ("revoke_agent_tokens", "disable_api_key", "block_mcp_tool"):
        case = await BUILDERS[name](factory, tenant, approver)
        result = await run(rig, approver, case)
        assert result["outcome"] in {"applied", "noop_already_reached"}
    report = await check(audit_factory, tenant.org_id)
    assert report.ok, report.as_json()
    # approved, consumed, executed and a verify record each, on top of the three seeded.
    assert report.chain_length == report.records >= 3 + 3 * 4


async def test_concurrent_executes_approvals_and_denials_do_not_deadlock(
    factory: SessionFactory,
    audit_factory: SessionFactory,
    tenant: Tenant,
    approver: VerifiedOperator,
    rig: Rig,  # noqa: F811
) -> None:
    """The chain lock is last: nothing waits for another lock while holding it."""
    cases = [await BUILDERS["disable_api_key"](factory, tenant, approver) for _ in range(6)]
    results = await asyncio.wait_for(
        asyncio.gather(
            *(run(rig, approver, case) for case in cases),
            *(add_denials(factory, tenant, approver, 1) for _ in range(12)),
            return_exceptions=True,
        ),
        timeout=60,
    )
    assert not [result for result in results if isinstance(result, BaseException)]
    report = await check(audit_factory, tenant.org_id)
    assert report.ok, report.as_json()
    rows = await chain_rows(factory, tenant.org_id)
    assert [row.seq for row in rows] == list(range(1, len(rows) + 1))


# --- tampering: each kind is caught ----------------------------------------------------------


@pytest.fixture
async def chained(
    factory: SessionFactory, tenant: Tenant, approver: VerifiedOperator
) -> list[UUID]:
    """Five more records on top of the seeded three: seq 4 to 8, with a reason to edit."""
    return await add_denials(factory, tenant, approver, 5, reason=CANARY)


async def test_an_edited_record_is_found_at_its_seq(
    postgres: Postgres,
    audit_factory: SessionFactory,
    tenant: Tenant,
    chained: list[UUID],
) -> None:
    await tamper(
        postgres,
        ("UPDATE approval_records SET reason = 'edited' WHERE id = :i", {"i": chained[1]}),
    )
    report = await check(audit_factory, tenant.org_id)
    assert not report.ok
    assert kinds_of(report) == ["changed_record"]
    assert report.first_break is not None
    assert report.first_break.seq == 5
    assert report.first_break.record_id == chained[1]


async def test_an_edit_that_also_rewrites_the_content_hash_breaks_the_link(
    postgres: Postgres,
    audit_factory: SessionFactory,
    tenant: Tenant,
    chained: list[UUID],
) -> None:
    digest = await hash_with(postgres, tenant.org_id, chained[2], reason="edited")
    await tamper(
        postgres,
        (
            "UPDATE approval_records SET reason = 'edited', content_hash = :h WHERE id = :i",
            {"h": digest, "i": chained[2]},
        ),
    )
    report = await check(audit_factory, tenant.org_id)
    assert kinds_of(report) == ["link_mismatch"]
    assert report.first_break is not None
    assert report.first_break.seq == 6


async def test_a_deleted_record_in_the_middle_is_a_gap(
    postgres: Postgres,
    audit_factory: SessionFactory,
    tenant: Tenant,
    chained: list[UUID],
) -> None:
    await tamper(
        postgres,
        ("DELETE FROM audit_chain WHERE record_id = :i", {"i": chained[1]}),
        ("DELETE FROM approval_records WHERE id = :i", {"i": chained[1]}),
    )
    report = await check(audit_factory, tenant.org_id)
    assert not report.ok
    assert report.first_break is not None
    assert (report.first_break.kind, report.first_break.seq) == ("gap", 5)


async def test_a_deleted_record_whose_link_stays_is_an_orphan(
    postgres: Postgres,
    audit_factory: SessionFactory,
    tenant: Tenant,
    chained: list[UUID],
) -> None:
    await tamper(postgres, ("DELETE FROM approval_records WHERE id = :i", {"i": chained[3]}))
    report = await check(audit_factory, tenant.org_id)
    assert kinds_of(report)[0] == "orphan_link"
    assert report.first_break is not None
    assert report.first_break.seq == 7


async def test_a_reordered_chain_is_found(
    postgres: Postgres,
    audit_factory: SessionFactory,
    tenant: Tenant,
    chained: list[UUID],
) -> None:
    await tamper(
        postgres,
        ("UPDATE audit_chain SET seq = 9005 WHERE org_id = :o AND seq = 5", {"o": tenant.org_id}),
        ("UPDATE audit_chain SET seq = 5 WHERE org_id = :o AND seq = 6", {"o": tenant.org_id}),
        ("UPDATE audit_chain SET seq = 6 WHERE org_id = :o AND seq = 9005", {"o": tenant.org_id}),
    )
    report = await check(audit_factory, tenant.org_id)
    assert not report.ok
    assert report.first_break is not None
    assert (report.first_break.kind, report.first_break.seq) == ("reorder", 5)


async def test_a_record_with_no_link_is_unchained(
    postgres: Postgres,
    audit_factory: SessionFactory,
    tenant: Tenant,
    chained: list[UUID],
) -> None:
    await tamper(postgres, ("DELETE FROM audit_chain WHERE record_id = :i", {"i": chained[4]}))
    report = await check(audit_factory, tenant.org_id)
    assert "unchained_record" in kinds_of(report)
    assert all(finding.kind != "changed_record" for finding in report.findings)


async def test_a_record_inserted_with_no_link_is_unchained(
    postgres: Postgres,
    factory: SessionFactory,
    audit_factory: SessionFactory,
    tenant: Tenant,
    approver: VerifiedOperator,
) -> None:
    (record_id,) = await add_denials(factory, tenant, approver, 1)
    row = (await chain_rows(factory, tenant.org_id))[-1]
    # A record whose link is gone: the same as a row that skipped the chain.
    await tamper(
        postgres,
        ("DELETE FROM audit_chain WHERE org_id = :o AND seq = :s", {"o": row.org_id, "s": row.seq}),
    )
    report = await check(audit_factory, tenant.org_id)
    assert report.findings
    assert report.findings[0].kind == "unchained_record"
    assert report.findings[0].record_id == record_id


async def test_losing_the_tail_is_not_found_without_an_anchor_and_is_with_one(
    postgres: Postgres,
    audit_factory: SessionFactory,
    tenant: Tenant,
    chained: list[UUID],
) -> None:
    """What the chain does NOT prove: a clean cut of the end looks like a shorter, valid chain."""
    heads = {org: (seq, link) for org, seq, link in await _heads(audit_factory)}
    seq, link = heads[tenant.org_id]
    anchor = anchors.make_anchor(bytes.fromhex(ANCHOR_KEY), tenant.org_id, seq, link, anchors_now())
    await tamper(
        postgres,
        ("DELETE FROM audit_chain WHERE record_id = :i", {"i": chained[4]}),
        ("DELETE FROM approval_records WHERE id = :i", {"i": chained[4]}),
    )
    assert (await check(audit_factory, tenant.org_id)).ok  # undetected, by design
    report = await check(audit_factory, tenant.org_id, [anchor])
    assert not report.ok
    assert [(f.kind, f.seq) for f in report.findings] == [("anchor_ahead", 8)]


async def test_a_whole_chain_rewrite_is_found_only_by_an_anchor(
    postgres: Postgres,
    audit_factory: SessionFactory,
    tenant: Tenant,
    chained: list[UUID],
) -> None:
    """A writer who changes a record and recomputes every later link leaves a valid chain."""
    seq, link = {org: (s, h) for org, s, h in await _heads(audit_factory)}[tenant.org_id]
    anchor = anchors.make_anchor(bytes.fromhex(ANCHOR_KEY), tenant.org_id, seq, link, anchors_now())
    digest = await hash_with(postgres, tenant.org_id, chained[0], reason="rewritten")
    await tamper(
        postgres,
        (
            "UPDATE approval_records SET reason = 'rewritten', content_hash = :h WHERE id = :i",
            {"h": digest, "i": chained[0]},
        ),
    )
    await rechain(postgres, tenant.org_id, start=4)
    assert (await check(audit_factory, tenant.org_id)).ok  # undetected inside the database
    report = await check(audit_factory, tenant.org_id, [anchor])
    assert [(f.kind, f.seq) for f in report.findings] == [("anchor_mismatch", seq)]


async def _heads(audit_factory: SessionFactory) -> list[tuple[UUID, int, str]]:
    async with audit_factory() as session:
        return await verify.chain_heads(session)


def anchors_now() -> datetime:
    return datetime.now(UTC)


async def test_an_anchor_at_or_below_the_head_that_matches_is_fine(
    audit_factory: SessionFactory, tenant: Tenant, chained: list[UUID]
) -> None:
    rows = {org: (s, h) for org, s, h in await _heads(audit_factory)}
    seq, link = rows[tenant.org_id]
    good = anchors.make_anchor(bytes.fromhex(ANCHOR_KEY), tenant.org_id, seq, link, anchors_now())
    report = await check(audit_factory, tenant.org_id, [good])
    assert report.ok
    assert report.anchors_checked == 1


# --- reconciliation: state with no record ----------------------------------------------------


async def test_an_approval_inserted_around_the_chain_is_found(
    factory: SessionFactory, audit_factory: SessionFactory, tenant: Tenant
) -> None:
    """A compromised API role can insert an approval row; it cannot make the record exist."""
    async with tenant_session(factory, tenant.org_id) as session:
        investigation = await session.scalar(select(Investigation).limit(1))
        operator = await session.scalar(select(Operator).limit(1))
        assert investigation is not None
        assert operator is not None
        forged = uuid4()
        session.add(
            Approval(
                id=forged,
                org_id=tenant.org_id,
                investigation_id=investigation.id,
                incident_id=investigation.incident_id,
                action="enable_guard_block_mode",
                target_kind="org",
                target_id=tenant.org_id,
                snapshot={},
                snapshot_sha256="0" * 64,
                token_prefix="forged",
                token_hash=uuid4().hex + uuid4().hex,
                operator_id=operator.id,
                expires_at=investigation.created_at.replace(year=2100),
            )
        )
    report = await check(audit_factory, tenant.org_id)
    assert not report.ok
    assert [(f.kind, f.record_id) for f in report.findings] == [("approval_without_record", forged)]


async def test_a_consumed_approval_with_no_consumed_record_is_found(
    postgres: Postgres, audit_factory: SessionFactory, tenant: Tenant, factory: SessionFactory
) -> None:
    async with tenant_session(factory, tenant.org_id) as session:
        approval = await session.scalar(select(Approval).limit(1))
        assert approval is not None
    await tamper(
        postgres,
        (
            "UPDATE approvals SET state = 'consumed', consumed_at = now(), "
            "consumed_by = operator_id WHERE id = :i",
            {"i": approval.id},
        ),
    )
    report = await check(audit_factory, tenant.org_id)
    assert kinds_of(report) == ["consumption_without_record"]


async def test_an_execution_with_no_executed_record_is_found(
    postgres: Postgres, audit_factory: SessionFactory, tenant: Tenant
) -> None:
    await tamper(
        postgres,
        ("DELETE FROM audit_chain WHERE org_id = :o AND seq = 3", {"o": tenant.org_id}),
        (
            "DELETE FROM approval_records WHERE org_id = :o AND kind = 'executed'",
            {"o": tenant.org_id},
        ),
    )
    report = await check(audit_factory, tenant.org_id)
    assert kinds_of(report) == ["execution_without_record"]


async def test_a_fake_record_that_follows_the_protocol_is_not_detected(
    factory: SessionFactory,
    audit_factory: SessionFactory,
    tenant: Tenant,
    approver: VerifiedOperator,
) -> None:
    """The limit, written down: the chain proves no change since writing, not that it is true."""
    await add_denials(factory, tenant, approver, 1, reason="a record nobody decided on")
    assert (await check(audit_factory, tenant.org_id)).ok


async def test_a_report_never_carries_record_text(
    postgres: Postgres, audit_factory: SessionFactory, tenant: Tenant, chained: list[UUID]
) -> None:
    await tamper(
        postgres, ("UPDATE approval_records SET reason = 'x' WHERE id = :i", {"i": chained[0]})
    )
    report = await verify.verify(audit_factory, [tenant.org_id])
    text_out = json.dumps(report.as_json())
    assert CANARY not in text_out
    assert "operator_name" not in text_out
    assert "seed" not in text_out


async def test_a_chain_with_no_findings_over_the_cap_still_counts_them(
    audit_factory: SessionFactory, tenant: Tenant
) -> None:
    report = verify.OrgReport(tenant.org_id)
    for seq in range(verify.MAX_FINDINGS + 5):
        report.add(verify.Finding("gap", seq=seq))
    assert len(report.findings) == verify.MAX_FINDINGS
    assert report.more_findings == 5
    assert not report.ok


# --- cross-tenant and role limits ------------------------------------------------------------


async def test_the_audit_role_reads_every_organization_and_writes_nothing(
    postgres: Postgres, tenant: Tenant, other_tenant: Tenant
) -> None:
    engine = create_async_engine(postgres.audit_url)
    try:
        async with engine.connect() as connection:
            orgs = set(await connection.scalars(text("SELECT DISTINCT org_id FROM audit_chain")))
            assert {tenant.org_id, other_tenant.org_id} <= orgs
        for statement in (
            "INSERT INTO audit_chain (org_id, seq, record_id, prev_hash, link_hash) "
            "SELECT org_id, 999, record_id, prev_hash, link_hash FROM audit_chain LIMIT 1",
            "UPDATE audit_chain SET link_hash = link_hash",
            "DELETE FROM audit_chain",
            "UPDATE approval_records SET reason = 'x'",
            "DELETE FROM approval_records",
            "UPDATE approvals SET state = state",
            "DELETE FROM executions",
        ):
            async with engine.connect() as connection:
                with pytest.raises(DBAPIError, match="permission denied"):
                    await connection.execute(text(statement))
        # Nothing outside the audit tables: no keys, no events, no tokens.
        for table in ("api_keys", "events", "agent_tokens", "operator_tokens", "investigations"):
            async with engine.connect() as connection:
                with pytest.raises(DBAPIError, match="permission denied"):
                    await connection.execute(text(f"SELECT 1 FROM {table}"))
    finally:
        await engine.dispose()


async def test_the_runtime_role_sees_only_its_own_chain_and_cannot_change_it(
    factory: SessionFactory, tenant: Tenant, other_tenant: Tenant
) -> None:
    async with tenant_session(factory, tenant.org_id) as session:
        owners = set(await session.scalars(text("SELECT DISTINCT org_id FROM audit_chain")))
        assert owners == {tenant.org_id}
    for statement in ("UPDATE audit_chain SET link_hash = link_hash", "DELETE FROM audit_chain"):
        with pytest.raises(DBAPIError, match="permission denied"):
            async with tenant_session(factory, tenant.org_id) as session:
                await session.execute(text(statement))


async def test_the_runtime_role_cannot_switch_the_chain_requirement_off(
    factory: SessionFactory, tenant: Tenant
) -> None:
    for statement in (
        "ALTER TABLE approval_records DISABLE TRIGGER require_audit_link",
        "SET session_replication_role = replica",
    ):
        with pytest.raises(DBAPIError, match=r"permission denied|must be owner"):
            async with tenant_session(factory, tenant.org_id) as session:
                await session.execute(text(statement))


# --- anchors ---------------------------------------------------------------------------------


KEY = bytes.fromhex(ANCHOR_KEY)


def test_an_anchor_line_round_trips_and_its_mac_is_checked() -> None:
    org = uuid4()
    anchor = anchors.make_anchor(KEY, org, 12, "e" * 64, anchors_now())
    line = json.dumps({"event": "audit_anchor", **anchors.anchor_fields(anchor)})
    parsed, valid = anchors.parse_line("audit-1  | " + line, KEY)  # a Compose prefix
    assert valid
    assert parsed == anchor
    assert anchors.parse_line(line, bytes.fromhex("cd" * 32))[1] is False  # another key
    for field, value in (("seq", 13), ("link_hash", "f" * 64), ("org_id", str(uuid4()))):
        forged = json.loads(line) | {field: value}
        assert anchors.parse_line(json.dumps(forged), KEY)[1] is False


@pytest.mark.parametrize(
    "line",
    ["", "plain text", '{"event": "other"}', "{not json", '{"event": "audit_anchor"'],
)
def test_lines_that_are_not_anchors_are_ignored(line: str) -> None:
    assert anchors.parse_line(line, KEY) == (None, True)


@pytest.mark.parametrize(
    "fields",
    [
        {"seq": 0},
        {"seq": True},
        {"seq": "5"},
        {"link_hash": "short"},
        {"link_hash": "Z" * 64},
        {"org_id": "not-a-uuid"},
        {"mac": 5},
    ],
)
def test_a_line_that_claims_to_be_an_anchor_and_is_malformed_is_invalid(
    fields: dict[str, Any],
) -> None:
    anchor = anchors.make_anchor(KEY, uuid4(), 3, "a" * 64, anchors_now())
    line = json.dumps({"event": "audit_anchor", **anchors.anchor_fields(anchor)} | fields)
    parsed, valid = anchors.parse_line(line, KEY)
    assert not valid
    assert parsed is None


def test_the_anchor_key_is_its_own_setting_and_never_the_master_key() -> None:
    assert not {name for name in AuditSettings.model_fields if "master" in name}
    with pytest.raises(ValueError, match="64 hexadecimal"):
        AuditSettings(audit_database_url="postgresql://x", audit_anchor_key="short")
    # The audit code never reads the master key or the runtime database URL.
    for path in (SRC / "audit").glob("*.py"):
        source = path.read_text()
        assert "CryptoSettings" not in source, path
        assert "master_key" not in source, path
        assert "DatabaseSettings" not in source, path
        assert "database_url" not in source.replace("audit_database_url", ""), path


async def test_emit_anchors_writes_one_signed_line_per_organization(
    audit_factory: SessionFactory, tenant: Tenant, other_tenant: Tenant
) -> None:
    with capture_logs() as logs:
        count = await audit_cli.emit_anchors(audit_factory, KEY)
    lines = [entry for entry in logs if entry["event"] == "audit_anchor"]
    assert count == len(lines) >= 2
    mine = {entry["org_id"]: entry for entry in lines}
    for org in (tenant.org_id, other_tenant.org_id):
        entry = mine[str(org)]
        assert entry["seq"] == 3
        assert len(entry["link_hash"]) == 64
        line = json.dumps({k: v for k, v in entry.items() if k != "log_level"})
        assert anchors.parse_line(line, KEY)[1] is True


# --- the commands ----------------------------------------------------------------------------

runner = CliRunner()


def env(postgres: Postgres, monkeypatch: pytest.MonkeyPatch, *, key: bool = True) -> None:
    """Set the audit commands' own environment: no master key, no runtime database URL."""
    monkeypatch.delenv("HAWKXDR_MASTER_KEY", raising=False)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("AUDIT_DATABASE_URL", postgres.audit_url)
    if key:
        monkeypatch.setenv("AUDIT_ANCHOR_KEY", ANCHOR_KEY)
    else:
        monkeypatch.delenv("AUDIT_ANCHOR_KEY", raising=False)


async def _tenant_for_cli(postgres: Postgres) -> Tenant:
    engine = create_engine(DatabaseSettings(database_url=postgres.app_url))
    try:
        return await make_tenant(create_session_factory(engine))
    finally:
        await engine.dispose()


def test_audit_verify_exits_zero_for_an_intact_chain_without_a_master_key(
    postgres: Postgres, monkeypatch: pytest.MonkeyPatch
) -> None:
    tenant = asyncio.run(_tenant_for_cli(postgres))
    env(postgres, monkeypatch, key=False)
    result = runner.invoke(admin_app, ["audit-verify", "--org-id", str(tenant.org_id)])
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    assert report["ok"] is True
    assert report["orgs"][0]["chain_length"] == 3


def test_audit_verify_exits_one_and_names_the_first_broken_seq(
    postgres: Postgres, monkeypatch: pytest.MonkeyPatch
) -> None:
    tenant = asyncio.run(_tenant_for_cli(postgres))
    asyncio.run(
        tamper(
            postgres,
            (
                "UPDATE approval_records SET reason = 'x' WHERE org_id = :o AND kind = 'approved'",
                {"o": tenant.org_id},
            ),
        )
    )
    env(postgres, monkeypatch)
    result = runner.invoke(admin_app, ["audit-verify", "--org-id", str(tenant.org_id)])
    assert result.exit_code == 1
    report = json.loads(result.stdout)
    assert report["orgs"][0]["first_break"] == {
        "kind": "changed_record",
        "seq": 2,
        "record_id": report["orgs"][0]["first_break"]["record_id"],
    }


def test_audit_verify_needs_exactly_one_scope_and_a_key_for_anchors(
    postgres: Postgres, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    env(postgres, monkeypatch, key=False)
    assert runner.invoke(admin_app, ["audit-verify"]).exit_code == 2
    both = ["audit-verify", "--all", "--org-id", str(uuid4())]
    assert runner.invoke(admin_app, both).exit_code == 2
    path = tmp_path / "anchors.log"
    path.write_text("")
    keyless = runner.invoke(admin_app, ["audit-verify", "--all", "--anchors", str(path)])
    assert keyless.exit_code == 2
    assert "AUDIT_ANCHOR_KEY" in keyless.output
    monkeypatch.delenv("AUDIT_DATABASE_URL")
    assert runner.invoke(admin_app, ["audit-verify", "--all"]).exit_code == 2
    assert runner.invoke(admin_app, ["audit-anchor"]).exit_code == 2


def test_an_anchor_run_and_a_later_rewrite_are_caught_end_to_end(
    postgres: Postgres, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    tenant = asyncio.run(_tenant_for_cli(postgres))
    env(postgres, monkeypatch)
    written = runner.invoke(admin_app, ["audit-anchor"])
    assert written.exit_code == 0, written.output
    lines = [line for line in written.output.splitlines() if '"audit_anchor"' in line]
    assert any(str(tenant.org_id) in line for line in lines)
    path = tmp_path / "anchors.log"
    path.write_text("\n".join(f"audit-1  | {line}" for line in lines) + "\nunrelated line\n")
    ok = runner.invoke(
        admin_app, ["audit-verify", "--org-id", str(tenant.org_id), "--anchors", str(path)]
    )
    assert ok.exit_code == 0, ok.output
    # The whole chain is rewritten after the anchor was taken: only the anchor notices.
    asyncio.run(
        tamper(
            postgres,
            (
                "UPDATE approval_records SET reason = 'rewritten' WHERE org_id = :o "
                "AND kind = 'denied'",
                {"o": tenant.org_id},
            ),
        )
    )
    asyncio.run(_recompute_content_and_chain(postgres, tenant.org_id))
    plain = runner.invoke(admin_app, ["audit-verify", "--org-id", str(tenant.org_id)])
    assert plain.exit_code == 0  # the rewrite is consistent inside the database
    anchored = runner.invoke(
        admin_app, ["audit-verify", "--org-id", str(tenant.org_id), "--anchors", str(path)]
    )
    assert anchored.exit_code == 1
    assert json.loads(anchored.stdout)["orgs"][0]["findings"][0]["kind"] == "anchor_mismatch"
    # Anchors from stdin, and a forged line (a wrong MAC) is itself a failure.
    forged = lines[0].replace('"mac": "', '"mac": "0')
    bad = runner.invoke(
        admin_app, ["audit-verify", "--org-id", str(tenant.org_id), "--anchors", "-"], input=forged
    )
    assert bad.exit_code == 1
    assert json.loads(bad.stdout)["anchors_invalid"] == 1


async def _recompute_content_and_chain(postgres: Postgres, org_id: UUID) -> None:
    engine = create_async_engine(postgres.superuser_url)
    factory = create_session_factory(engine)
    try:
        async with tenant_session(factory, org_id) as session:
            for row in await session.scalars(
                select(ApprovalRecord).where(ApprovalRecord.org_id == org_id)
            ):
                digest = records.content_hash(records.canonical_fields(row))
                await session.execute(
                    text("UPDATE approval_records SET content_hash = :h WHERE id = :i"),
                    {"h": digest, "i": row.id},
                )
    finally:
        await engine.dispose()
    await rechain(postgres, org_id, start=1)


# --- the migration chains old rows once, in a fixed order ------------------------------------


async def test_the_migration_chains_existing_records_in_seq_order_and_labels_old_revocations(
    postgres: Postgres,
) -> None:
    async with scratch_database(postgres) as database:
        owner = postgres.url("hawkxdr_owner", postgres.owner_password, database)
        app_url = postgres.url("hawkxdr_app", postgres.app_password, database)
        alembic(owner, "upgrade", "head")
        engine = create_async_engine(app_url)
        factory = create_session_factory(engine)
        try:
            first, second = await make_tenant(factory), await make_tenant(factory)
            key = await tenants.issue_api_key(factory, first.org_id, first.app_id, "k")
            await tenants.revoke_api_key(factory, first.org_id, key.key_id, "old")
            before = {
                org: [(r.seq, r.record_id, r.link_hash) for r in await chain_rows(factory, org)]
                for org in (first.org_id, second.org_id)
            }
            # Back to before stage 6c: the chain and the revoker columns go, the records stay.
            alembic(owner, "downgrade", "0016")
            async with engine.connect() as connection:
                with pytest.raises(DBAPIError, match="audit_chain"):
                    await connection.execute(text("SELECT 1 FROM audit_chain"))
            alembic(owner, "upgrade", "head")
            for org in (first.org_id, second.org_id):
                after = [(r.seq, r.record_id, r.link_hash) for r in await chain_rows(factory, org)]
                assert after == before[org]  # fixed order: the same chain, byte for byte
            async with tenant_session(factory, first.org_id) as session:
                revoked_by = await session.scalar(
                    select(ApiKey.revoked_by).where(ApiKey.id == key.key_id)
                )
            assert revoked_by == actors.UNKNOWN_REVOKER
            audit_engine = create_async_engine(
                postgres.url("hawkxdr_audit", postgres.audit_password, database)
            )
            try:
                report = await verify.verify(create_session_factory(audit_engine))
            finally:
                await audit_engine.dispose()
            assert report.ok
            assert {r.org_id for r in report.orgs} >= {first.org_id, second.org_id}
        finally:
            await engine.dispose()


# --- who revoked -----------------------------------------------------------------------------


async def revoker_of(factory: SessionFactory, org_id: UUID, model: Any, row_id: UUID) -> Any:
    async with tenant_session(factory, org_id) as session:
        return await session.scalar(select(model.revoked_by).where(model.id == row_id))


async def test_the_admin_cli_revokes_are_recorded_as_self_declared(
    factory: SessionFactory, tenant: Tenant
) -> None:
    token = await add_token(factory, tenant)
    await agent_tokens.revoke(factory, tenant.org_id, token, "ana")
    assert await revoker_of(factory, tenant.org_id, AgentToken, token) == "cli:ana (self-declared)"
    key = await tenants.issue_api_key(factory, tenant.org_id, tenant.app_id, "k")
    await tenants.revoke_api_key(factory, tenant.org_id, key.key_id, "bob")
    assert await revoker_of(factory, tenant.org_id, ApiKey, key.key_id) == "cli:bob (self-declared)"
    _, _ = await make_operator(factory, tenant)
    issued = await operators.issue_token(
        factory,
        HASHER,
        tenant.org_id,
        (await _operator_id(factory, tenant)),
        "root",
        ttl_seconds=None,
        default_ttl_seconds=3600,
        max_ttl_seconds=7200,
    )
    await operators.revoke_token(factory, tenant.org_id, issued.token_id, "carol")
    assert (
        await revoker_of(factory, tenant.org_id, OperatorToken, issued.token_id)
        == "cli:carol (self-declared)"
    )


async def _operator_id(factory: SessionFactory, tenant: Tenant) -> UUID:
    async with tenant_session(factory, tenant.org_id) as session:
        found = await session.scalar(select(Operator.id).order_by(Operator.created_at.desc()))
    assert found is not None
    return found


async def test_the_first_revoker_is_kept_when_something_is_revoked_again(
    factory: SessionFactory, tenant: Tenant
) -> None:
    key = await tenants.issue_api_key(factory, tenant.org_id, tenant.app_id, "k")
    await tenants.revoke_api_key(factory, tenant.org_id, key.key_id, "first")
    await tenants.revoke_api_key(factory, tenant.org_id, key.key_id, "second")
    assert (
        await revoker_of(factory, tenant.org_id, ApiKey, key.key_id) == "cli:first (self-declared)"
    )


async def test_the_executor_records_the_verified_operator_for_tokens_and_keys(
    factory: SessionFactory,
    tenant: Tenant,
    approver: VerifiedOperator,
    rig: Rig,  # noqa: F811
) -> None:
    expected = actors.operator_actor(approver.name, approver.operator_id)
    assert not expected.startswith("cli:")
    assert "self-declared" not in expected
    case = await BUILDERS["disable_api_key"](factory, tenant, approver)
    await run(rig, approver, case)
    assert await revoker_of(factory, tenant.org_id, ApiKey, case.ids[0]) == expected
    other = await BUILDERS["revoke_agent_tokens"](factory, tenant, approver)
    await run(rig, approver, other)
    for token_id in other.ids:
        assert await revoker_of(factory, tenant.org_id, AgentToken, token_id) == expected


@pytest.mark.parametrize("who", ["free text", "cli:x", "operator:x", "system:cron", "", " "])
async def test_free_text_is_never_stored_as_a_revoker(
    factory: SessionFactory, tenant: Tenant, who: str
) -> None:
    key = await tenants.issue_api_key(factory, tenant.org_id, tenant.app_id, "k")
    with pytest.raises(tenants.TenantError, match="revoked_by"):
        async with tenant_session(factory, tenant.org_id) as session:
            await tenants.revoke_api_key_in(session, key.key_id, who)


@pytest.mark.parametrize(
    "who",
    [
        "cli:ana\n (self-declared)",
        "cli:ana",
        "operator:op (not-a-uuid)",
        "x" * 5,
    ],
)
async def test_the_database_refuses_any_other_revoker_text(
    factory: SessionFactory, tenant: Tenant, who: str
) -> None:
    key = await tenants.issue_api_key(factory, tenant.org_id, tenant.app_id, "k")
    with pytest.raises(IntegrityError, match="ck_api_keys_revoked_by"):
        async with tenant_session(factory, tenant.org_id) as session:
            await session.execute(
                text("UPDATE api_keys SET revoked_at = now(), revoked_by = :w WHERE id = :i"),
                {"w": who, "i": key.key_id},
            )


async def test_a_revocation_needs_a_revoker_and_a_revoker_needs_a_revocation(
    factory: SessionFactory, tenant: Tenant
) -> None:
    key = await tenants.issue_api_key(factory, tenant.org_id, tenant.app_id, "k")
    for statement in (
        "UPDATE api_keys SET revoked_at = now() WHERE id = :i",
        "UPDATE api_keys SET revoked_by = 'cli:a (self-declared)' WHERE id = :i",
    ):
        with pytest.raises(IntegrityError, match="ck_api_keys_revoked_by"):
            async with tenant_session(factory, tenant.org_id) as session:
                await session.execute(text(statement), {"i": key.key_id})


def test_every_path_that_sets_revoked_at_also_sets_the_revoker() -> None:
    """No path revokes a token or key without a revoker, and none revokes automatically.

    Found in 6c: ``tokens.revoke_in`` (admin ``agent-token-revoke`` and the executor),
    ``service.revoke_api_key_in`` (admin ``revoke-api-key`` and the executor) and
    ``operators.revoke_token`` (admin ``operator-token-revoke``). A new path fails here.
    Signing secrets are a separate, still open item.
    """
    seen: set[str] = set()
    for path in SRC.rglob("*.py"):
        tree = ast.parse(path.read_text())
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "values"
            ):
                names = {keyword.arg for keyword in node.keywords}
                if "revoked_at" in names:
                    seen.add(path.relative_to(SRC).as_posix())
                    if path.name != "signing.py":
                        assert "revoked_by" in names, path
    assert seen == {
        "mcp_gateway/tokens.py",
        "tenants/service.py",
        "approvals/operators.py",
        "tenants/signing.py",
    }


def test_the_revoker_forms_are_two_and_there_is_no_system_form() -> None:
    assert actors.is_valid_revoker(actors.operator_actor("ana", uuid4()))
    assert actors.is_valid_revoker(actors.cli_actor("ana"))
    assert not actors.is_valid_revoker("system:expiry")
    assert not actors.is_valid_revoker(actors.UNKNOWN_REVOKER)  # legacy rows only
    assert re.fullmatch(actors.CLI_PATTERN, actors.cli_actor("ana"))
