"""The one place approval records are written.

Records are append-only and immutable. Each carries a ``schema_version`` and a ``content_hash``:
SHA-256 over its canonical JSON (sorted keys, no spaces, the database time as ISO text). Stage
6c chains them by changing this function only: every record of this stage is written here, in
the transaction of the decision it records.

A record holds IDs, hashes, the operator as verified, and the operator's reason (untrusted
text). It never holds report text from a model.
"""

import hashlib
import json
from datetime import UTC, datetime
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.approvals.operators import VerifiedOperator
from hawkxdr.core.db.models import ApprovalRecord

SCHEMA_VERSION = 1
KINDS = ("approved", "denied", "consumed")


def content_hash(fields: dict[str, object]) -> str:
    """Return the hash of a record's canonical JSON (what 6c will chain)."""
    text = json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(text.encode()).hexdigest()


def canonical_fields(row: ApprovalRecord) -> dict[str, object]:
    """Return the fields that the record's hash covers."""
    return _fields(
        kind=row.kind,
        org_id=row.org_id,
        operator_id=row.operator_id,
        operator_name=row.operator_name,
        operator_role=row.operator_role,
        investigation_id=row.investigation_id,
        incident_id=row.incident_id,
        approval_id=row.approval_id,
        action=row.action,
        target_kind=row.target_kind,
        target_id=row.target_id,
        snapshot_sha256=row.snapshot_sha256,
        investigation_hash=row.investigation_hash,
        reason=row.reason,
        created_at=row.created_at,
        record_id=row.id,
    )


def _fields(*, created_at: datetime, record_id: UUID, **values: object) -> dict[str, object]:
    fields: dict[str, object] = {
        name: (str(value) if isinstance(value, UUID) else value) for name, value in values.items()
    }
    fields["id"] = str(record_id)
    fields["created_at"] = created_at.astimezone(UTC).isoformat()
    fields["schema_version"] = SCHEMA_VERSION
    return fields


async def append(
    session: AsyncSession,
    *,
    kind: str,
    operator: VerifiedOperator,
    investigation_id: UUID,
    incident_id: UUID,
    action: str,
    investigation_hash: str,
    approval_id: UUID | None = None,
    target_kind: str | None = None,
    target_id: UUID | None = None,
    snapshot_sha256: str | None = None,
    reason: str | None = None,
) -> UUID:
    """Add one record in the caller's transaction and return its ID."""
    if kind not in KINDS:
        raise ValueError("unknown record kind")
    record_id = uuid4()
    created_at = (await session.execute(select(func.now()))).scalar_one()
    fields = _fields(
        created_at=created_at,
        record_id=record_id,
        kind=kind,
        org_id=operator.org_id,
        operator_id=operator.operator_id,
        operator_name=operator.name,
        operator_role=operator.role.value,
        investigation_id=investigation_id,
        incident_id=incident_id,
        approval_id=approval_id,
        action=action,
        target_kind=target_kind,
        target_id=target_id,
        snapshot_sha256=snapshot_sha256,
        investigation_hash=investigation_hash,
        reason=reason,
    )
    session.add(
        ApprovalRecord(
            id=record_id,
            org_id=operator.org_id,
            kind=kind,
            operator_id=operator.operator_id,
            operator_name=operator.name,
            operator_role=operator.role.value,
            investigation_id=investigation_id,
            incident_id=incident_id,
            approval_id=approval_id,
            action=action,
            target_kind=target_kind,
            target_id=target_id,
            snapshot_sha256=snapshot_sha256,
            investigation_hash=investigation_hash,
            reason=reason,
            schema_version=SCHEMA_VERSION,
            content_hash=content_hash(fields),
            created_at=created_at,
        )
    )
    await session.flush()
    return record_id
