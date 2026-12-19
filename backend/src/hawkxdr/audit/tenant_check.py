"""The chain check one organization can run on itself, as the runtime role.

This is **not** the audit of ``hawkxdr-admin audit-verify``. It runs inside the process whose
writes it checks, under row-level security, and compares no anchors: a rewritten chain or a cut
tail passes. It finds accidental damage and clumsy tampering. It never uses the audit role or
the anchor key.
"""

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import func, select

from hawkxdr.audit import verify
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import ApprovalRecord, AuditChain
from hawkxdr.core.db.session import tenant_session

NOTICE = "self-check by the API, not an independent audit; no anchors checked"


async def check_own_chain(
    factory: SessionFactory, org_id: UUID, max_records: int
) -> dict[str, Any]:
    """Walk ``org_id``'s chain in one read-only snapshot, if it is at most ``max_records`` long.

    A longer chain is not walked in a request: the answer says so, and is not a pass.
    """
    async with tenant_session(factory, org_id, read_only_snapshot=True) as session:
        sizes = [
            await session.scalar(
                select(func.count()).select_from(table).where(table.org_id == org_id)
            )
            or 0
            for table in (ApprovalRecord, AuditChain)
        ]
        answer: dict[str, Any] = {
            "notice": NOTICE,
            "checked_at": datetime.now(UTC).isoformat(),
        }
        if max(sizes) > max_records:
            return answer | {"checked": False, "reason": "too_large", "max_records": max_records}
        report = (await verify.verify_org(session, org_id)).as_json()
    del report["anchors_checked"]
    return answer | {"checked": True} | report
