"""The one place approval records are written.

Records are append-only and immutable. Each carries a ``schema_version`` and a ``content_hash``:
SHA-256 over its canonical JSON (sorted keys, no spaces, the database time as ISO text). Every
record is written here, in the transaction of the decision it records, and chained in the same
transaction (stage 6c, ``audit.chain``): a record whose transaction rolls back leaves no link.

A record holds IDs, hashes, the operator as verified, and the operator's reason (untrusted
text). It never holds report text from a model.
"""

import hashlib
import json
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.approvals.operators import VerifiedOperator
from hawkxdr.audit.chain import append_link
from hawkxdr.core.db.models import ApprovalRecord

SCHEMA_VERSION = 1
# Records of an execution (stage 6b) carry more fields, so they are version 2. A version 1 record
# hashes exactly the fields it always did.
EXECUTION_SCHEMA_VERSION = 2
KINDS = ("approved", "denied", "consumed")
EXECUTION_KINDS = ("executed", "verify_passed", "verify_failed", "alert_sent", "alert_failed")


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
        execution_id=row.execution_id,
        outcome=row.outcome,
        detail=row.detail,
        schema_version=row.schema_version,
    )


def _fields(
    *,
    created_at: datetime,
    record_id: UUID,
    execution_id: UUID | None = None,
    outcome: str | None = None,
    detail: dict[str, Any] | None = None,
    schema_version: int = SCHEMA_VERSION,
    **values: object,
) -> dict[str, object]:
    fields: dict[str, object] = {
        name: (str(value) if isinstance(value, UUID) else value) for name, value in values.items()
    }
    fields["id"] = str(record_id)
    fields["created_at"] = created_at.astimezone(UTC).isoformat()
    fields["schema_version"] = schema_version
    # Only when set, so a version 1 record hashes the fields it always did.
    if execution_id is not None:
        fields["execution_id"] = str(execution_id)
    if outcome is not None:
        fields["outcome"] = outcome
    if detail is not None:
        fields["detail"] = detail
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
    execution_id: UUID | None = None,
    outcome: str | None = None,
    detail: dict[str, Any] | None = None,
) -> UUID:
    """Add one record in the caller's transaction and return its ID.

    The record is also added to the organization's hash chain, in the same transaction, under the
    organization's chain lock (taken last: after any incident or approval row lock).

    ``execution_id``, ``outcome`` and ``detail`` are for the kinds of an execution only. ``detail``
    holds closed codes, numbers and IDs: never text from a model or an operator.
    """
    if kind not in KINDS and kind not in EXECUTION_KINDS:
        raise ValueError("unknown record kind")
    if (kind in EXECUTION_KINDS) != (execution_id is not None):
        raise ValueError("an execution record needs an execution, and no other kind has one")
    version = EXECUTION_SCHEMA_VERSION if kind in EXECUTION_KINDS else SCHEMA_VERSION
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
        execution_id=execution_id,
        outcome=outcome,
        detail=detail,
        schema_version=version,
    )
    digest = content_hash(fields)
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
            execution_id=execution_id,
            outcome=outcome,
            detail=detail,
            schema_version=version,
            content_hash=digest,
            created_at=created_at,
        )
    )
    await session.flush()
    await append_link(session, operator.org_id, record_id, digest)
    return record_id
