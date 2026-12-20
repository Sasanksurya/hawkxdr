"""What the console reads. Every query runs in the caller's tenant session; nothing is written.

No view returns an event payload, a token or its hash or prefix, a snapshot, a destination or
a model's input. Evidence is the masked rows as stored. Reports, reasons, names and labels are
untrusted text that the reader must show as text.
"""

from typing import Any
from uuid import UUID

from sqlalchemy import func, select

from hawkxdr.approvals.errors import ApprovalRefused
from hawkxdr.approvals.operators import VerifiedOperator
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import (
    Approval,
    ApprovalRecord,
    Execution,
    IncidentEvidence,
    IncidentItem,
    IncidentRecord,
    Investigation,
    OperatorToken,
)
from hawkxdr.core.db.session import tenant_session
from hawkxdr.core.pagination import MAX_PAGE_SIZE, Cursor, after, split_page
from hawkxdr.incidents import service as incidents
from hawkxdr.investigator import actions
from hawkxdr.investigator.context import load_facts

DECISION_KINDS = ("approved", "denied")
_VERDICTS = ("verify_passed", "verify_failed")
_ALERTS = ("alert_sent", "alert_failed")


async def me(
    factory: SessionFactory, operator: VerifiedOperator, *, require_different_operator: bool
) -> dict[str, Any]:
    """Return who the token proves and how long it has left, and the one execution rule.

    ``require_different_operator`` lets the console know, before it approves, that it could not
    execute what it approved. The expiry is by the database clock.
    """
    async with tenant_session(factory, operator.org_id) as session:
        found = (
            await session.execute(
                select(
                    OperatorToken.expires_at,
                    func.extract("epoch", OperatorToken.expires_at - func.clock_timestamp()),
                ).where(OperatorToken.id == operator.token_id)
            )
        ).one()
    return {
        "operator_id": str(operator.operator_id),
        "org_id": str(operator.org_id),
        "name": operator.name,
        "role": operator.role.value,
        "token_expires_at": found[0].isoformat(),
        "token_expires_in_seconds": max(int(found[1]), 0),
        "execute_requires_different_operator": require_different_operator,
    }


async def incident_detail(
    factory: SessionFactory, org_id: UUID, incident_id: UUID
) -> dict[str, Any]:
    """Return one incident, its first items with masked evidence, and its investigations.

    ``actions_available_now`` is computed at this moment by the investigator's own code. It is
    not what a model was offered when it investigated: that is not stored.
    """
    async with tenant_session(factory, org_id) as session:
        incident = await session.get(IncidentRecord, incident_id)
        if incident is None:
            raise ApprovalRefused("not_found")
        items = list(
            await session.scalars(
                select(IncidentItem)
                .where(IncidentItem.incident_id == incident_id)
                .order_by(IncidentItem.seen_at, IncidentItem.item_id)
                .limit(MAX_PAGE_SIZE + 1)
            )
        )
        truncated = len(items) > MAX_PAGE_SIZE
        items = items[:MAX_PAGE_SIZE]
        evidence = {
            row.item_id: row
            for row in await session.scalars(
                select(IncidentEvidence).where(
                    IncidentEvidence.incident_id == incident_id,
                    IncidentEvidence.item_id.in_([item.item_id for item in items]),
                )
            )
        }
        found = list(
            await session.scalars(
                select(Investigation)
                .where(Investigation.incident_id == incident_id)
                .order_by(Investigation.created_at.desc(), Investigation.id)
                .limit(MAX_PAGE_SIZE)
            )
        )
        result = incidents.record_view(incident) | {
            "evidence_notice": incidents.EVIDENCE_NOTICE,
            "items_truncated": truncated,
            "items": [
                {
                    "item_id": str(item.item_id),
                    "item_type": item.item_type,
                    "label": item.label,
                    "seen_at": item.seen_at.isoformat(),
                }
                for item in items
            ],
            "evidence": [
                {
                    "item_id": str(row.item_id),
                    "status": row.status,
                    "masked": row.mask_counts,
                    "untrusted_fields": row.untrusted_fields,
                }
                for item in items
                if (row := evidence.get(item.item_id)) is not None
            ],
            "investigations": [
                {
                    "investigation_id": str(row.id),
                    "recommended_action": row.recommended_action,
                    "model_action": row.model_action,
                    "status": row.status,
                    "result_code": row.result_code,
                    "incident_severity": row.incident_severity,
                    "prompt_version": row.prompt_version,
                    "model_name": row.model_name,
                    "created_at": row.created_at.isoformat(),
                }
                for row in found
            ],
        }
    facts = await load_facts(factory, org_id, incident_id)
    result["actions_available_now"] = [
        action.value for action in await actions.available(factory, facts)
    ]
    return result


async def page_decisions(
    factory: SessionFactory, org_id: UUID, *, limit: int, cursor: Cursor | None
) -> tuple[list[dict[str, Any]], str | None]:
    """Return approvals and denials, newest first, and the next page's cursor."""
    query = (
        select(
            ApprovalRecord,
            Approval.state,
            Approval.expires_at,
            Approval.consumed_at,
            Approval.expires_at > func.clock_timestamp(),
        )
        .outerjoin(Approval, Approval.id == ApprovalRecord.approval_id)
        .where(ApprovalRecord.org_id == org_id, ApprovalRecord.kind.in_(DECISION_KINDS))
    )
    if cursor is not None:
        query = query.where(after(ApprovalRecord.created_at, ApprovalRecord.id, cursor))
    query = query.order_by(ApprovalRecord.created_at.desc(), ApprovalRecord.id).limit(limit + 1)
    async with tenant_session(factory, org_id) as session:
        rows = list((await session.execute(query)).all())
        page, following = split_page(rows, limit, lambda row: Cursor(row[0].created_at, row[0].id))
        result = []
        for record, state, expires_at, consumed_at, unexpired in page:
            if state == "active" and not unexpired:
                state = "expired"
            result.append(
                {
                    "record_id": str(record.id),
                    "decision": record.kind,
                    "investigation_id": str(record.investigation_id),
                    "incident_id": str(record.incident_id),
                    "approval_id": None if record.approval_id is None else str(record.approval_id),
                    "action": record.action,
                    "target": None
                    if record.target_id is None
                    else {"kind": record.target_kind, "id": str(record.target_id)},
                    "operator": record.operator_name,
                    "operator_role": record.operator_role,
                    "reason": record.reason,
                    "at": record.created_at.isoformat(),
                    "approval_state": state,
                    "expires_at": None if expires_at is None else expires_at.isoformat(),
                    "consumed_at": None if consumed_at is None else consumed_at.isoformat(),
                }
            )
    return result, following


async def page_executions(
    factory: SessionFactory, org_id: UUID, *, limit: int, cursor: Cursor | None
) -> tuple[list[dict[str, Any]], str | None]:
    """Return executions with their verify and alert state, newest first. Strictly read-only."""
    query = select(Execution).where(Execution.org_id == org_id)
    if cursor is not None:
        query = query.where(after(Execution.created_at, Execution.id, cursor))
    query = query.order_by(Execution.created_at.desc(), Execution.id).limit(limit + 1)
    async with tenant_session(factory, org_id) as session:
        rows = list(await session.scalars(query))
        page, following = split_page(rows, limit, lambda row: Cursor(row.created_at, row.id))
        records: dict[tuple[UUID, str], str] = {}
        if page:
            found = await session.execute(
                select(ApprovalRecord.execution_id, ApprovalRecord.kind).where(
                    ApprovalRecord.execution_id.in_([row.id for row in page]),
                    ApprovalRecord.kind.in_(_VERDICTS + _ALERTS),
                )
            )
            for execution_id, kind in found:
                if execution_id is None:
                    continue
                group = "verify" if kind in _VERDICTS else "alert"
                records[(execution_id, group)] = kind
        result = []
        for row in page:
            verify = records.get((row.id, "verify"), "pending")
            alert = records.get((row.id, "alert")) or (
                "pending" if verify == "verify_failed" else "not_needed"
            )
            result.append(
                {
                    "execution_id": str(row.id),
                    "approval_id": str(row.approval_id),
                    "investigation_id": str(row.investigation_id),
                    "incident_id": str(row.incident_id),
                    "action": row.action,
                    "target": {"kind": row.target_kind, "id": str(row.target_id)},
                    "outcome": row.outcome,
                    "verify_state": verify,
                    "alert_state": alert,
                    "executed_at": row.created_at.isoformat(),
                }
            )
    return result, following
