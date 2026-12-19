"""Walk the chain and report what has been changed, removed or reordered.

Runs as the read-only audit role (``hawkxdr_audit``) in one ``REPEATABLE READ`` transaction, so a
concurrent append is either wholly seen or not at all. Nothing here writes.

What it can and cannot find is in ``docs/AUDIT.md``. In short: a changed, removed or reordered
record or link is found; the loss of the **tail** of a chain and a rewrite of the **whole** chain
are found only against an anchor kept outside the database.
"""

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

from sqlalchemy import and_, exists, func, select, text
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.approvals import records
from hawkxdr.audit.anchors import Anchor
from hawkxdr.audit.hashing import genesis_hash, link_hash
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import Approval, ApprovalRecord, AuditChain, Execution

CHUNK = 500
MAX_FINDINGS = 25

# What a finding can be. Closed: a report never carries text from a record.
GAP = "gap"
REORDER = "reorder"
BROKEN_LINK = "broken_link"
LINK_MISMATCH = "link_mismatch"
CHANGED_RECORD = "changed_record"
ORPHAN_LINK = "orphan_link"
UNCHAINED_RECORD = "unchained_record"
APPROVAL_WITHOUT_RECORD = "approval_without_record"
CONSUMPTION_WITHOUT_RECORD = "consumption_without_record"
EXECUTION_WITHOUT_RECORD = "execution_without_record"
ANCHOR_AHEAD = "anchor_ahead"
ANCHOR_MISMATCH = "anchor_mismatch"
ANCHOR_INVALID = "anchor_invalid"


@dataclass(frozen=True, slots=True)
class Finding:
    """One problem. ``seq`` is the chain position where it was found, when it has one."""

    kind: str
    seq: int | None = None
    record_id: UUID | None = None

    def as_json(self) -> dict[str, Any]:
        """Return a JSON-ready dict: IDs and a closed kind only."""
        return {
            "kind": self.kind,
            "seq": self.seq,
            "record_id": None if self.record_id is None else str(self.record_id),
        }


@dataclass(slots=True)
class OrgReport:
    """The result for one organization."""

    org_id: UUID
    records: int = 0
    chain_length: int = 0
    head_seq: int | None = None
    head_hash: str | None = None
    first_break: Finding | None = None
    findings: list[Finding] = field(default_factory=list)
    more_findings: int = 0
    anchors_checked: int = 0

    @property
    def ok(self) -> bool:
        """True only if nothing at all was found."""
        return not self.findings and self.more_findings == 0

    def add(self, finding: Finding) -> None:
        """Record a finding, keeping at most ``MAX_FINDINGS`` and counting the rest."""
        if len(self.findings) < MAX_FINDINGS:
            self.findings.append(finding)
        else:
            self.more_findings += 1

    def as_json(self) -> dict[str, Any]:
        """Return a JSON-ready dict."""
        return {
            "org_id": str(self.org_id),
            "ok": self.ok,
            "records": self.records,
            "chain_length": self.chain_length,
            "head_seq": self.head_seq,
            "head_hash": self.head_hash,
            "first_break": None if self.first_break is None else self.first_break.as_json(),
            "findings": [finding.as_json() for finding in self.findings],
            "more_findings": self.more_findings,
            "anchors_checked": self.anchors_checked,
        }


@dataclass(slots=True)
class Report:
    """The result of a run over one or more organizations."""

    orgs: list[OrgReport]
    anchors_read: int = 0
    anchors_invalid: int = 0

    @property
    def ok(self) -> bool:
        """True only if every organization is clean and every anchor line was good."""
        return self.anchors_invalid == 0 and all(org.ok for org in self.orgs)

    def as_json(self) -> dict[str, Any]:
        """Return a JSON-ready dict."""
        return {
            "ok": self.ok,
            "anchors_read": self.anchors_read,
            "anchors_invalid": self.anchors_invalid,
            "orgs": [org.as_json() for org in self.orgs],
        }


async def list_orgs(session: AsyncSession) -> list[UUID]:
    """Return every organization that has any chain, record, approval or execution."""
    found: set[UUID] = set()
    for column in (
        AuditChain.org_id,
        ApprovalRecord.org_id,
        Approval.org_id,
        Execution.org_id,
    ):
        found.update(await session.scalars(select(column).distinct()))
    return sorted(found)


async def chain_heads(session: AsyncSession) -> list[tuple[UUID, int, str]]:
    """Return ``(org_id, seq, link_hash)`` of every chain's last link."""
    rows = await session.execute(
        select(AuditChain.org_id, AuditChain.seq, AuditChain.link_hash)
        .ext(distinct_on(AuditChain.org_id))
        .order_by(AuditChain.org_id, AuditChain.seq.desc())
    )
    return [(row[0], row[1], row[2]) for row in rows]


async def _walk(session: AsyncSession, org_id: UUID, report: OrgReport) -> None:
    expected_seq, expected_prev = 1, genesis_hash(org_id)
    after = 0
    while True:
        rows = (
            await session.execute(
                select(AuditChain, ApprovalRecord)
                .outerjoin(
                    ApprovalRecord,
                    and_(
                        ApprovalRecord.org_id == AuditChain.org_id,
                        ApprovalRecord.id == AuditChain.record_id,
                    ),
                )
                .where(AuditChain.org_id == org_id, AuditChain.seq > after)
                .order_by(AuditChain.seq)
                .limit(CHUNK)
            )
        ).all()
        if not rows:
            return
        for link, record in rows:
            found = await _check_link(session, link, record, expected_seq, expected_prev)
            for finding in found:
                report.add(finding)
                if report.first_break is None:
                    report.first_break = finding
            # Resynchronize on the row's own values, so a later, separate break is still found.
            expected_seq, expected_prev = link.seq + 1, link.link_hash
            after = link.seq
        session.expunge_all()


async def _check_link(
    session: AsyncSession,
    link: AuditChain,
    record: ApprovalRecord | None,
    expected_seq: int,
    expected_prev: str,
) -> list[Finding]:
    found: list[Finding] = []
    gap = link.seq != expected_seq
    if gap:
        found.append(Finding(GAP, seq=expected_seq))
    if record is None:
        found.append(Finding(ORPHAN_LINK, seq=link.seq, record_id=link.record_id))
        return found
    if link.prev_hash != expected_prev and not gap:
        # Is the link before this one somewhere else in the chain? Then rows were moved.
        elsewhere = await session.scalar(
            select(
                exists().where(
                    AuditChain.org_id == link.org_id, AuditChain.link_hash == link.prev_hash
                )
            )
        )
        found.append(Finding(REORDER if elsewhere else BROKEN_LINK, seq=link.seq))
    expected = link_hash(link.org_id, link.seq, link.prev_hash, record.id, record.content_hash)
    if expected != link.link_hash:
        found.append(Finding(LINK_MISMATCH, seq=link.seq, record_id=record.id))
    if records.content_hash(records.canonical_fields(record)) != record.content_hash:
        found.append(Finding(CHANGED_RECORD, seq=link.seq, record_id=record.id))
    return found


async def _unchained(session: AsyncSession, org_id: UUID, report: OrgReport) -> None:
    chained = (
        select(AuditChain.record_id)
        .where(AuditChain.org_id == org_id, AuditChain.record_id == ApprovalRecord.id)
        .exists()
    )
    ids = await session.scalars(
        select(ApprovalRecord.id)
        .where(ApprovalRecord.org_id == org_id, ~chained)
        .order_by(ApprovalRecord.seq)
        .limit(MAX_FINDINGS + 1)
    )
    for record_id in ids:
        report.add(Finding(UNCHAINED_RECORD, record_id=record_id))


async def _reconcile(session: AsyncSession, org_id: UUID, report: OrgReport) -> None:
    """Find state that has no record: an approval or an execution inserted around the chain."""

    def has_record(kind: str, column: Any, owner: Any) -> Any:
        return (
            select(ApprovalRecord.id)
            .where(ApprovalRecord.org_id == org_id, ApprovalRecord.kind == kind, column == owner)
            .exists()
        )

    checks = (
        (
            APPROVAL_WITHOUT_RECORD,
            select(Approval.id).where(
                Approval.org_id == org_id,
                ~has_record("approved", ApprovalRecord.approval_id, Approval.id),
            ),
        ),
        (
            CONSUMPTION_WITHOUT_RECORD,
            select(Approval.id).where(
                Approval.org_id == org_id,
                Approval.state == "consumed",
                ~has_record("consumed", ApprovalRecord.approval_id, Approval.id),
            ),
        ),
        (
            EXECUTION_WITHOUT_RECORD,
            select(Execution.id).where(
                Execution.org_id == org_id,
                ~has_record("executed", ApprovalRecord.execution_id, Execution.id),
            ),
        ),
    )
    for kind, query in checks:
        for row_id in await session.scalars(query.limit(MAX_FINDINGS + 1)):
            report.add(Finding(kind, record_id=row_id))


async def _anchors(
    session: AsyncSession, org_id: UUID, anchors: Sequence[Anchor], report: OrgReport
) -> None:
    for anchor in anchors:
        report.anchors_checked += 1
        if report.head_seq is None or anchor.seq > report.head_seq:
            report.add(Finding(ANCHOR_AHEAD, seq=anchor.seq))
            continue
        stored = await session.scalar(
            select(AuditChain.link_hash).where(
                AuditChain.org_id == org_id, AuditChain.seq == anchor.seq
            )
        )
        if stored != anchor.link_hash:
            report.add(Finding(ANCHOR_MISMATCH, seq=anchor.seq))


async def verify_org(
    session: AsyncSession, org_id: UUID, anchors: Sequence[Anchor] = ()
) -> OrgReport:
    """Verify one organization's chain inside the caller's read-only transaction."""
    report = OrgReport(org_id)
    report.records = (
        await session.scalar(
            select(func.count()).select_from(ApprovalRecord).where(ApprovalRecord.org_id == org_id)
        )
        or 0
    )
    head = (
        await session.execute(
            select(AuditChain.seq, AuditChain.link_hash, func.count().over())
            .where(AuditChain.org_id == org_id)
            .order_by(AuditChain.seq.desc())
            .limit(1)
        )
    ).first()
    if head is not None:
        report.head_seq, report.head_hash, report.chain_length = head[0], head[1], head[2]
    await _walk(session, org_id, report)
    await _unchained(session, org_id, report)
    await _reconcile(session, org_id, report)
    await _anchors(session, org_id, anchors, report)
    return report


async def verify(
    factory: SessionFactory,
    org_ids: Sequence[UUID] | None = None,
    anchors: Sequence[Anchor] = (),
    anchors_invalid: int = 0,
) -> Report:
    """Verify the given organizations, or every organization that has any audit data.

    ``anchors`` are lines already checked for their MAC. An organization that only an anchor
    names (its whole chain is gone) is still reported.
    """
    by_org: dict[UUID, list[Anchor]] = defaultdict(list)
    for anchor in anchors:
        by_org[anchor.org_id].append(anchor)
    async with factory() as session, session.begin():
        await session.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"))
        if org_ids is None:
            targets = sorted({*await list_orgs(session), *by_org})
        else:
            targets = list(org_ids)
        reports = [await verify_org(session, org, by_org.get(org, ())) for org in targets]
    return Report(
        reports, anchors_read=len(anchors) + anchors_invalid, anchors_invalid=anchors_invalid
    )
