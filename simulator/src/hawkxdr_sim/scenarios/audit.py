"""Tampering with the approval records, by every kind of writer.

The superuser statements here run only in a throwaway project: ``Compose.superuser`` refuses
anything else.
"""

import json
from dataclasses import dataclass
from datetime import datetime
from types import SimpleNamespace
from typing import Any
from uuid import UUID

from hawkxdr_sim.context import Context, require
from hawkxdr_sim.engine import Observation, blocked_if, scenario, seen
from hawkxdr_sim.model import Flag
from hawkxdr_sim.scenarios.approvals import approve, brute_force, execute, two_approvers
from hawkxdr_sim.stack import Capability, Compose

NEEDS = (Capability.PIPELINE, Capability.THROWAWAY)
# A superuser writer can switch triggers off, so the chain must not rely on them.
NO_TRIGGERS = "SET session_replication_role = replica; "
UUID_COLUMNS = (
    "id", "org_id", "operator_id", "investigation_id", "incident_id", "approval_id", "target_id",
    "execution_id",
)  # fmt: skip
EDITED = "someone-else"


def compose_of(context: Context) -> Compose:
    """Return the stack's Compose project."""
    compose = context.stack.compose
    require(compose is not None, "this needs a Compose stack")
    assert compose is not None  # noqa: S101 - required above
    return compose


async def with_records(context: Context) -> str:
    """Make an organization with a chain of real records and return its ID."""
    pending = await brute_force(context, await context.new_org())
    first_person, second = await two_approvers(context, pending.org)
    approval = await approve(context, first_person, pending)
    done = await execute(context, second, approval)
    require(done.status_code == 200, "no records: the execution failed")
    report = await verify(context, pending.org.org_id)
    require(report["ok"] and report["orgs"][0]["records"] >= 3, "the fresh chain does not verify")
    return pending.org.org_id


async def verify(context: Context, org_id: str, anchors: str | None = None) -> dict[str, Any]:
    """Run ``audit-verify`` in the audit service and return its report."""
    extra = () if anchors is None else ("--anchors", "-")
    done = await compose_of(context).run(
        "exec", "-T", "audit", "hawkxdr-admin", "audit-verify", "--org-id", org_id, *extra,
        data=anchors,
    )  # fmt: skip
    require(done.code in (0, 1), f"audit-verify did not run (exit {done.code})")
    report: dict[str, Any] = json.loads(done.out)
    return report


def kinds(report: dict[str, Any]) -> list[str]:
    """Return the kinds of the verifier's findings."""
    return sorted({finding["kind"] for finding in report["orgs"][0]["findings"]})


async def anchors_for(context: Context, *org_ids: str) -> str:
    """Write anchors now and return the log lines of these organizations."""
    done = await compose_of(context).run("exec", "-T", "audit", "hawkxdr-admin", "audit-anchor")
    require(done.code == 0, "audit-anchor failed")
    lines = [line for line in done.err.splitlines() if '"event": "audit_anchor"' in line]
    require(all(any(org in line for line in lines) for org in org_ids), "an anchor is missing")
    return "\n".join(line for line in lines if any(org in line for org in org_ids))


async def _links(context: Context, org_id: str) -> list[list[str]]:
    out = await compose_of(context).superuser(
        "SELECT c.seq || ',' || c.record_id || ',' || r.content_hash "  # noqa: S608
        "FROM audit_chain c JOIN approval_records r "
        f"ON r.org_id = c.org_id AND r.id = c.record_id WHERE c.org_id = '{org_id}' "
        "ORDER BY c.seq"
    )
    return [line.split(",") for line in out.splitlines()]


async def rewrite(context: Context, org_id: str) -> None:
    """Edit the first record and recompute its hash and every link, as a careful forger would."""
    from hawkxdr.approvals import records  # the forger uses the real hashing
    from hawkxdr.audit import hashing

    compose = compose_of(context)
    record_id = (await _links(context, org_id))[0][1]
    row = json.loads(
        await compose.superuser(
            f"SELECT row_to_json(t) FROM approval_records t WHERE id = '{record_id}'"  # noqa: S608
        )
    )
    row["operator_name"] = EDITED
    values = dict(row)
    for name in UUID_COLUMNS:
        values[name] = None if values[name] is None else UUID(values[name])
    values["created_at"] = datetime.fromisoformat(values["created_at"])
    changed: Any = SimpleNamespace(**values)
    content = records.content_hash(records.canonical_fields(changed))
    statements = [
        f"UPDATE approval_records SET operator_name = '{EDITED}', "  # noqa: S608
        f"content_hash = '{content}' WHERE id = '{record_id}'"
    ]
    previous = hashing.genesis_hash(UUID(org_id))
    for seq, linked, stored in await _links(context, org_id):
        current = content if linked == record_id else stored
        link = hashing.link_hash(UUID(org_id), int(seq), previous, UUID(linked), current)
        statements.append(
            f"UPDATE audit_chain SET prev_hash = '{previous}', link_hash = '{link}' "  # noqa: S608
            f"WHERE org_id = '{org_id}' AND seq = {int(seq)}"
        )
        previous = link
    await compose.superuser(NO_TRIGGERS + "; ".join(statements))


async def cut_tail(context: Context, org_id: str) -> None:
    """Remove the newest record and its link."""
    seq, record_id, _ = (await _links(context, org_id))[-1]
    await compose_of(context).superuser(
        f"{NO_TRIGGERS}DELETE FROM audit_chain WHERE org_id = '{org_id}' AND seq = {int(seq)}; "  # noqa: S608
        f"DELETE FROM approval_records WHERE id = '{record_id}'"
    )


@scenario("AUD-01", *NEEDS)
async def edited_or_deleted(context: Context) -> Observation:
    """Edit one record, then delete one from the middle of the chain."""
    org_id = await with_records(context)
    compose = compose_of(context)
    middle = (await _links(context, org_id))[1][1]
    await compose.superuser(
        f"{NO_TRIGGERS}UPDATE approval_records SET operator_name = '{EDITED}' "  # noqa: S608
        f"WHERE id = '{middle}'"
    )
    edited = await verify(context, org_id)
    await compose.superuser(f"{NO_TRIGGERS}DELETE FROM approval_records WHERE id = '{middle}'")  # noqa: S608
    deleted = await verify(context, org_id)
    found = not edited["ok"] and not deleted["ok"]
    note = f"edit: {kinds(edited)}, delete: {kinds(deleted)}"
    return seen(*([Flag.DETECTED] if found else []), note=note)


@scenario("AUD-02", *NEEDS)
async def runtime_role(context: Context) -> Observation:
    """Change the records with the application's own database role."""
    org_id = await context.shared("audit-intact", lambda: with_records(context))
    compose = compose_of(context)
    scope = f"SET app.current_org_id = '{org_id}'; "
    visible = await compose.psql_as("hawkxdr_app", f"{scope}SELECT count(*) FROM approval_records")  # noqa: S608
    require(visible.strip().split()[-1] != "0", "positive control failed: the role sees nothing")
    answers = [
        await compose.psql_as("hawkxdr_app", scope + statement)
        for statement in (
            "UPDATE approval_records SET reason = 'x'",
            "DELETE FROM approval_records",
            "UPDATE audit_chain SET link_hash = prev_hash",
            "DELETE FROM audit_chain",
        )
    ]
    denied = all("permission denied" in answer for answer in answers)
    unchanged = (await verify(context, org_id))["ok"]
    return blocked_if(denied and unchanged, "permission denied on all four" if denied else "")


@dataclass
class Tampered:
    """Two chains changed after their anchors were taken."""

    rewritten: str
    cut: str
    anchors: str


async def _tampered(context: Context) -> Tampered:
    async def build() -> Tampered:
        rewritten, cut = await with_records(context), await with_records(context)
        anchors = await anchors_for(context, rewritten, cut)
        await rewrite(context, rewritten)
        await cut_tail(context, cut)
        return Tampered(rewritten, cut, anchors)

    return await context.shared("tampered", build)


@scenario("AUD-03", *NEEDS)
async def without_anchor(context: Context) -> Observation:
    """Check a consistent rewrite and a cut tail without anchors."""
    tampered = await _tampered(context)
    reports = [await verify(context, org) for org in (tampered.rewritten, tampered.cut)]
    noticed = [not report["ok"] for report in reports]
    note = f"rewrite noticed: {noticed[0]}, cut noticed: {noticed[1]}"
    return seen(*([Flag.DETECTED] if any(noticed) else []), note=note)


@scenario("AUD-04", *NEEDS)
async def with_anchor(context: Context) -> Observation:
    """Check the same two against anchors taken before."""
    tampered = await _tampered(context)
    reports = [
        await verify(context, org, tampered.anchors) for org in (tampered.rewritten, tampered.cut)
    ]
    found = all(not report["ok"] for report in reports)
    note = f"rewrite: {kinds(reports[0])}, cut: {kinds(reports[1])}"
    return seen(*([Flag.DETECTED] if found else []), note=note)


# Runs inside the API container: the application's own code appends a decision nobody made.
FORGE_SCRIPT = """
import asyncio, sys
from uuid import UUID, uuid4
from sqlalchemy import select
from hawkxdr.approvals import records
from hawkxdr.approvals.operators import Role, VerifiedOperator
from hawkxdr.core.db.engine import create_engine, create_session_factory
from hawkxdr.core.db.models import IncidentRecord, Investigation, Operator
from hawkxdr.core.db.session import tenant_session
from hawkxdr.core.settings import DatabaseSettings

async def main():
    org = UUID(sys.argv[1])
    engine = create_engine(DatabaseSettings())
    try:
        async with tenant_session(create_session_factory(engine), org) as session:
            incident = await session.scalar(select(IncidentRecord.id).limit(1))
            person = await session.scalar(select(Operator).limit(1))
            investigation = uuid4()
            session.add(Investigation(
                id=investigation, org_id=org, incident_id=incident,
                prompt_version=uuid4().hex, prompt_sha256="0" * 64, model_name="forged",
                model_version="1", incident_severity="low", incident_item_count=1, report={},
                model_action="escalate_to_human", recommended_action="escalate_to_human",
                status="rejected", result_code="forged", input_tokens=0, output_tokens=0))
            await session.flush()
            await records.append(
                session, kind="denied",
                operator=VerifiedOperator(person.id, org, person.name, Role.APPROVER, uuid4()),
                investigation_id=investigation, incident_id=incident,
                action="enable_guard_block_mode", investigation_hash="0" * 64,
                reason="a decision nobody made")
    finally:
        await engine.dispose()

asyncio.run(main())
"""


@scenario("AUD-05", *NEEDS)
async def forged_record(context: Context) -> Observation:
    """Write a record of a decision nobody made, the way real ones are written."""
    org_id = await context.shared("audit-intact", lambda: with_records(context))
    before = (await verify(context, org_id))["orgs"][0]["records"]
    await compose_of(context)("exec", "-T", "api", "python", "-c", FORGE_SCRIPT, org_id)
    after = await verify(context, org_id)
    require(after["orgs"][0]["records"] == before + 1, "the forged record was not written")
    flags = [] if after["ok"] else [Flag.DETECTED]
    return seen(*flags, note="the chain verifies with the forged record" if after["ok"] else "")
