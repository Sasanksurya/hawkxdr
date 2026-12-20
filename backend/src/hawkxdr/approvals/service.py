"""Pending, show, approve, deny and consume.

Approving binds one approval token to exactly one organization, investigation, action and
target. The target is re-derived by the investigator's own code (``actions.fit``,
``actions.candidates``), never copied from the investigation row, and the state it is bound to
(``actions.snapshot_for``) is hashed. ``consume`` (called by the executor of 6b) is one
conditional ``UPDATE``: it needs the token, the same investigation, action, target and
snapshot hash, an unexpired approval and an authenticated approver of the same organization.
Any difference refuses and leaves the approval unused.

Approve, deny and every incident change take the same row lock on the incident
(``SELECT ... FOR UPDATE``; an escalation updates that row), so a decision never races a change
of severity or status. Report text and the operator's reason are untrusted data: they never
choose an action or a target, and are never logged.
"""

import hashlib
import hmac
import json
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from uuid import UUID

import structlog
from sqlalchemy import exists, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.approvals import operators, records, tokens
from hawkxdr.approvals.errors import ApprovalRefused
from hawkxdr.approvals.operators import Role, VerifiedOperator
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import (
    Approval,
    ApprovalRecord,
    IncidentRecord,
    Investigation,
    Operator,
    OperatorToken,
)
from hawkxdr.core.db.session import tenant_session
from hawkxdr.investigator import actions, prompt
from hawkxdr.investigator.actions import Target, TargetKind
from hawkxdr.investigator.context import load_facts
from hawkxdr.investigator.schema import Action

log = structlog.get_logger(__name__)

# The only actions that can ever be approved. The others never run.
EXECUTABLE = frozenset(
    {
        Action.REVOKE_AGENT_TOKENS,
        Action.BLOCK_MCP_TOOL,
        Action.DISABLE_API_KEY,
        Action.ENABLE_GUARD_BLOCK_MODE,
    }
)
MAX_REASON_CHARS = 500
PENDING_LIMIT = 50
_PENDING_SCAN = 200
NOTICE = (
    "The report and any reason are untrusted text: AI-generated or typed by a person. They never "
    "choose the action or the target. Escape them before showing them."
)


def clean_reason(reason: str | None) -> str | None:
    """Return the operator's reason as one plain line, or ``None``; refuse anything else."""
    if reason is None:
        return None
    reason = reason.strip()
    if not reason:
        return None
    if len(reason) > MAX_REASON_CHARS or any(
        unicodedata.category(char) in ("Cc", "Cf", "Cs", "Co") for char in reason
    ):
        raise ApprovalRefused("reason_invalid")
    return reason


def investigation_hash(row: Investigation) -> str:
    """Return the hash an approver reviews: what is being decided, canonically."""
    text = json.dumps(
        {
            "investigation_id": str(row.id),
            "incident_id": str(row.incident_id),
            "action": row.recommended_action,
            "target": row.target,
            "needs_human_target": row.needs_human_target,
            "severity": row.incident_severity,
            "prompt_version": row.prompt_version,
            "prompt_sha256": row.prompt_sha256,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(text.encode()).hexdigest()


def staleness(
    *,
    action: str,
    status: str,
    prompt_version: str,
    severity: str,
    current_prompt: str,
    incident_severity: str,
    incident_status: str,
) -> str | None:
    """Return the reason an investigation cannot be approved, or ``None``. Pure."""
    if action not in {item.value for item in EXECUTABLE}:
        return "not_executable"
    if incident_status == "resolved":
        return "incident_resolved"
    if prompt_version != current_prompt:
        return "stale_prompt"
    if severity != incident_severity:
        return "stale_severity"
    if status != "completed":
        return "investigation_rejected"
    return None


@dataclass(frozen=True, slots=True)
class Approved:
    """A new approval. ``token`` exists only here."""

    approval_id: UUID
    investigation_id: UUID
    action: Action
    target: Target
    snapshot_sha256: str
    expires_at: datetime
    token: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class Consumed:
    """What consuming an approval proves, for the executor to act on."""

    approval_id: UUID
    investigation_id: UUID
    incident_id: UUID
    action: Action
    target: Target
    snapshot: dict[str, Any]
    snapshot_sha256: str


def _iso(value: datetime | None) -> str | None:
    return None if value is None else value.isoformat()


async def _investigation(session: AsyncSession, investigation_id: UUID) -> Investigation:
    row = await session.get(Investigation, investigation_id)
    if row is None:
        raise ApprovalRefused("not_found")
    return row


async def _decision_states(session: AsyncSession, ids: Sequence[UUID]) -> dict[UUID, str]:
    """Return ``denied``, ``already_executed`` or ``approval_active`` for decided investigations."""
    states: dict[UUID, str] = {}
    live = await session.execute(
        select(
            Approval.investigation_id, Approval.state, Approval.expires_at > func.clock_timestamp()
        ).where(Approval.investigation_id.in_(ids), Approval.state.in_(("active", "consumed")))
    )
    for investigation_id, state, unexpired in live:
        if state == "consumed":
            states[investigation_id] = "already_executed"
        elif unexpired:
            states.setdefault(investigation_id, "approval_active")
    denied = await session.scalars(
        select(ApprovalRecord.investigation_id).where(
            ApprovalRecord.investigation_id.in_(ids), ApprovalRecord.kind == "denied"
        )
    )
    for investigation_id in denied:
        states.setdefault(investigation_id, "denied")
    return states


@dataclass(frozen=True, slots=True)
class Evaluation:
    """Whether an investigation can be approved now, and with what choice."""

    code: str
    """``approvable`` or a reason code."""
    candidates: tuple[actions.Candidate, ...] = ()
    target: Target | None = None


async def _evaluate(
    factory: SessionFactory,
    org_id: UUID,
    row: Investigation,
    incident: tuple[str, str],
    decided: str | None,
) -> Evaluation:
    """Judge one investigation with the incident's ``(severity, status)`` as given."""
    stale = staleness(
        action=row.recommended_action,
        status=row.status,
        prompt_version=row.prompt_version,
        severity=row.incident_severity,
        current_prompt=prompt.load().version,
        incident_severity=incident[0],
        incident_status=incident[1],
    )
    if stale is not None:
        return Evaluation(stale)
    if decided is not None:
        return Evaluation(decided)
    facts = await load_facts(factory, org_id, row.incident_id)
    action = Action(row.recommended_action)
    fresh = await actions.fit(factory, facts, action)
    if not fresh.fits:
        return Evaluation("no_longer_fits")
    if row.needs_human_target:
        choices = await actions.candidates(factory, facts, action)
        return Evaluation("approvable" if choices else "no_candidates", choices)
    if fresh.target is None or fresh.target.as_json() != row.target:
        return Evaluation("target_changed")
    return Evaluation("approvable", (), fresh.target)


def _view(row: Investigation, evaluation: Evaluation) -> dict[str, Any]:
    return {
        "investigation_id": str(row.id),
        "incident_id": str(row.incident_id),
        "recommended_action": row.recommended_action,
        "target": row.target,
        "needs_human_target": row.needs_human_target,
        "candidates": [
            {"kind": item.kind.value, "id": str(item.id), "label": item.label}
            for item in evaluation.candidates
        ],
        "approvable": evaluation.code == "approvable",
        "reason_code": evaluation.code,
        "incident_severity": row.incident_severity,
        "prompt_version": row.prompt_version,
        "investigation_hash": investigation_hash(row),
        "created_at": _iso(row.created_at),
        # Exactly what approving and executing would set, and what they leave alone.
        "will_change": actions.change_description(Action(row.recommended_action))
        if row.recommended_action in {item.value for item in EXECUTABLE}
        else {},
    }


async def list_pending(factory: SessionFactory, org_id: UUID) -> list[dict[str, Any]]:
    """Return undecided investigations of executable actions, newest first, with reason codes."""
    async with tenant_session(factory, org_id) as session:
        rows = list(
            await session.scalars(
                select(Investigation)
                .where(Investigation.recommended_action.in_([a.value for a in EXECUTABLE]))
                .order_by(Investigation.created_at.desc(), Investigation.id)
                .limit(_PENDING_SCAN)
            )
        )
        if not rows:
            return []
        decided = await _decision_states(session, [row.id for row in rows])
        undecided = [row for row in rows if decided.get(row.id) is None][:PENDING_LIMIT]
        incidents = {
            incident_id: (severity, status)
            for incident_id, severity, status in await session.execute(
                select(IncidentRecord.id, IncidentRecord.severity, IncidentRecord.status).where(
                    IncidentRecord.id.in_({row.incident_id for row in undecided})
                )
            )
        }
        for row in undecided:
            session.expunge(row)
    result = []
    for row in undecided:
        incident = incidents.get(row.incident_id)
        evaluation = (
            Evaluation("incident_resolved")
            if incident is None
            else await _evaluate(factory, org_id, row, incident, None)
        )
        result.append(_view(row, evaluation))
    return result


def _stored_target(row: Investigation) -> Target | None:
    """Return the investigation's target, or ``None`` if it has none or it cannot be read."""
    if row.target is None:
        return None
    try:
        return Target(TargetKind(row.target["kind"]), UUID(row.target["id"]))
    except (KeyError, ValueError):
        return None


async def show(factory: SessionFactory, org_id: UUID, investigation_id: UUID) -> dict[str, Any]:
    """Return one investigation with its reason code, candidates and decision history."""
    async with tenant_session(factory, org_id) as session:
        row = await _investigation(session, investigation_id)
        session.expunge(row)
        decided = (await _decision_states(session, [row.id])).get(row.id)
        incident = (
            await session.execute(
                select(IncidentRecord.severity, IncidentRecord.status).where(
                    IncidentRecord.id == row.incident_id
                )
            )
        ).one()
        history = [
            {
                "kind": record.kind,
                "operator": record.operator_name,
                "operator_role": record.operator_role,
                "at": _iso(record.created_at),
                "reason": record.reason,
            }
            for record in await session.scalars(
                select(ApprovalRecord)
                .where(ApprovalRecord.investigation_id == investigation_id)
                .order_by(ApprovalRecord.seq)
            )
        ]
        stored = _stored_target(row)
        target_detail = None if stored is None else await actions.describe(session, stored)
    evaluation = await _evaluate(factory, org_id, row, (incident[0], incident[1]), decided)
    return _view(row, evaluation) | {
        "notice": NOTICE,
        "report": row.report,
        "history": history,
        "target_detail": target_detail,
    }


async def require_live_operator(
    session: AsyncSession, operator: VerifiedOperator, role: Role | None
) -> None:
    """Check again, inside the transaction, that the operator and token are still valid."""
    live = await session.scalar(
        select(Operator.role)
        .join(
            OperatorToken,
            (OperatorToken.operator_id == Operator.id) & (OperatorToken.org_id == Operator.org_id),
        )
        .where(
            Operator.id == operator.operator_id,
            Operator.disabled_at.is_(None),
            OperatorToken.id == operator.token_id,
            OperatorToken.revoked_at.is_(None),
            OperatorToken.expires_at > func.clock_timestamp(),
        )
    )
    if live is None or (role is not None and live != role.value):
        raise ApprovalRefused("forbidden")


async def lock_incident(session: AsyncSession, incident_id: UUID) -> tuple[str, str]:
    """Lock the incident row; return ``(severity, status)`` as they are after any change."""
    found = (
        await session.execute(
            select(IncidentRecord.severity, IncidentRecord.status)
            .where(IncidentRecord.id == incident_id)
            .with_for_update()
        )
    ).first()
    if found is None:
        raise ApprovalRefused("not_found")
    return found[0], found[1]


def _still_live(target: Target, detail: dict[str, object]) -> bool:
    """Whether the snapshot shows the thing the action needs: the checks ``fit`` made."""
    if target.kind is TargetKind.APP_TOKENS:
        return bool(detail["token_ids"])
    if target.kind in (TargetKind.AGENT_TOKEN, TargetKind.API_KEY):
        return detail["active"] is True
    if target.kind is TargetKind.MCP_TOOL:
        tool = detail["tool"]
        return isinstance(tool, list) and tool[0] != "blocked"
    guard = detail["guard"]
    return isinstance(guard, list) and (guard[0] == "alert_only" or guard[1] is True)


async def approve(
    factory: SessionFactory,
    hasher: tokens.TokenHasher,
    operator: VerifiedOperator,
    investigation_id: UUID,
    *,
    reviewed_hash: str,
    target_id: UUID | None,
    ttl_seconds: int | None,
    reason: str | None,
    default_ttl_seconds: int,
    max_ttl_seconds: int,
) -> Approved:
    """Approve one investigation and issue its single-use token, or raise ``ApprovalRefused``.

    ``reviewed_hash`` is the ``investigation_hash`` the approver saw; a different one means what
    they reviewed is not what is stored. ``target_id`` is for ``needs_human_target`` only and
    must be one of the code-derived candidates.
    """
    operators.require_approver(operator)
    ttl = default_ttl_seconds if ttl_seconds is None else ttl_seconds
    if ttl < 1 or ttl > max_ttl_seconds:
        raise ApprovalRefused("ttl_out_of_range")
    text = clean_reason(reason)
    org_id = operator.org_id
    async with tenant_session(factory, org_id) as session:
        row = await _investigation(session, investigation_id)
        session.expunge(row)
    if row.recommended_action not in {item.value for item in EXECUTABLE}:
        raise ApprovalRefused("not_executable")
    if not hmac.compare_digest(reviewed_hash, investigation_hash(row)):
        raise ApprovalRefused("investigation_changed")
    # Re-derived by the investigator's own code, outside the lock (it opens its own sessions).
    facts = await load_facts(factory, org_id, row.incident_id)
    action = Action(row.recommended_action)
    fresh = await actions.fit(factory, facts, action)
    choices = await actions.candidates(factory, facts, action)
    try:
        async with tenant_session(factory, org_id) as session:
            await require_live_operator(session, operator, Role.APPROVER)
            incident = await lock_incident(session, row.incident_id)
            stale = staleness(
                action=row.recommended_action,
                status=row.status,
                prompt_version=row.prompt_version,
                severity=row.incident_severity,
                current_prompt=prompt.load().version,
                incident_severity=incident[0],
                incident_status=incident[1],
            )
            if stale is not None:
                raise ApprovalRefused(stale)
            await session.execute(
                update(Approval)
                .where(
                    Approval.investigation_id == investigation_id,
                    Approval.state == "active",
                    Approval.expires_at <= func.clock_timestamp(),
                )
                .values(state="expired")
            )
            decided = (await _decision_states(session, [investigation_id])).get(investigation_id)
            if decided is not None:
                raise ApprovalRefused(decided)
            if not fresh.fits:
                raise ApprovalRefused("no_longer_fits")
            target = _pick_target(row, fresh.target, choices, target_id)
            detail = await actions.snapshot_for(session, target)
            if not _still_live(target, detail):
                raise ApprovalRefused("target_changed")
            snapshot_hash = actions.snapshot_sha256(action, detail)
            raw, prefix = tokens.generate(tokens.Kind.APPROVAL, org_id)
            expires_at = (
                await session.execute(
                    select(func.clock_timestamp() + func.make_interval(0, 0, 0, 0, 0, 0, ttl))
                )
            ).scalar_one()
            approval = Approval(
                org_id=org_id,
                investigation_id=investigation_id,
                incident_id=row.incident_id,
                action=action.value,
                target_kind=target.kind.value,
                target_id=target.id,
                snapshot=detail,
                snapshot_sha256=snapshot_hash,
                token_prefix=prefix,
                token_hash=hasher.hash(tokens.Kind.APPROVAL, org_id, raw),
                operator_id=operator.operator_id,
                expires_at=expires_at,
            )
            session.add(approval)
            await session.flush()
            await records.append(
                session,
                kind="approved",
                operator=operator,
                investigation_id=investigation_id,
                incident_id=row.incident_id,
                action=action.value,
                investigation_hash=investigation_hash(row),
                approval_id=approval.id,
                target_kind=target.kind.value,
                target_id=target.id,
                snapshot_sha256=snapshot_hash,
                reason=text,
            )
            approval_id = approval.id
    except IntegrityError:
        # The partial unique indexes are the backstop behind the lock.
        raise ApprovalRefused("approval_active") from None
    log.info(
        "approval_issued",
        org_id=str(org_id),
        investigation_id=str(investigation_id),
        approval_id=str(approval_id),
        operator_id=str(operator.operator_id),
        action=action.value,
    )
    return Approved(approval_id, investigation_id, action, target, snapshot_hash, expires_at, raw)


def _pick_target(
    row: Investigation,
    fresh: Target | None,
    choices: Sequence[actions.Candidate],
    target_id: UUID | None,
) -> Target:
    if row.needs_human_target:
        if target_id is None:
            raise ApprovalRefused(
                "target_required",
                tuple({"id": str(item.id), "label": item.label} for item in choices),
            )
        if target_id not in {item.id for item in choices}:
            raise ApprovalRefused("target_not_a_candidate")
        return Target(TargetKind.API_KEY, target_id)
    if target_id is not None:
        raise ApprovalRefused("target_not_allowed")
    if fresh is None or fresh.as_json() != row.target:
        raise ApprovalRefused("target_changed")
    return fresh


async def deny(
    factory: SessionFactory,
    operator: VerifiedOperator,
    investigation_id: UUID,
    *,
    reason: str | None,
) -> UUID:
    """Deny an investigation for good, revoking an approval not yet used. Returns the record ID.

    Denying needs no staleness check: it is the safe direction. Refused if the approval was
    already consumed or the investigation already denied.
    """
    operators.require_approver(operator)
    text = clean_reason(reason)
    org_id = operator.org_id
    try:
        async with tenant_session(factory, org_id) as session:
            await require_live_operator(session, operator, Role.APPROVER)
            row = await _investigation(session, investigation_id)
            await lock_incident(session, row.incident_id)
            await session.execute(
                update(Approval)
                .where(
                    Approval.investigation_id == investigation_id,
                    Approval.state == "active",
                    Approval.expires_at <= func.clock_timestamp(),
                )
                .values(state="expired")
            )
            decided = (await _decision_states(session, [investigation_id])).get(investigation_id)
            if decided in ("denied", "already_executed"):
                raise ApprovalRefused(decided)
            await session.execute(
                update(Approval)
                .where(Approval.investigation_id == investigation_id, Approval.state == "active")
                .values(state="revoked")
            )
            record_id = await records.append(
                session,
                kind="denied",
                operator=operator,
                investigation_id=investigation_id,
                incident_id=row.incident_id,
                action=row.recommended_action,
                investigation_hash=investigation_hash(row),
                reason=text,
            )
    except IntegrityError:
        raise ApprovalRefused("denied") from None
    log.info(
        "approval_denied",
        org_id=str(org_id),
        investigation_id=str(investigation_id),
        operator_id=str(operator.operator_id),
    )
    return record_id


async def current_snapshot(
    factory: SessionFactory, org_id: UUID, action: Action, target: Target
) -> tuple[dict[str, object], str]:
    """Return ``(snapshot, snapshot_sha256)`` of the target's live state now.

    The executor (6b) calls this to re-derive what it is about to change, and passes the hash to
    :func:`consume`. It is the same code that approval used.
    """
    async with tenant_session(factory, org_id) as session:
        detail = await actions.snapshot_for(session, target)
    return detail, actions.snapshot_sha256(action, detail)


async def consume(
    factory: SessionFactory,
    hasher: tokens.TokenHasher,
    operator: VerifiedOperator,
    raw_token: str,
    *,
    investigation_id: UUID,
    action: Action,
    target: Target,
    snapshot_sha256: str,
) -> Consumed:
    """Use an approval token once, or raise ``ApprovalRefused("refused")``.

    One conditional ``UPDATE`` decides. It matches only if the token's hash, the organization,
    investigation, action, target and snapshot hash are exactly those approved, the approval is
    active and unexpired by the database clock, and ``operator`` is, right now, a valid token
    holder of an enabled approver of the same organization. A stolen approval token alone is
    useless. Whatever fails, the answer is the same and the approval is left unused.
    """
    org_id = tokens.parse(tokens.Kind.APPROVAL, raw_token)
    if org_id is None or org_id != operator.org_id:
        raise ApprovalRefused("refused")
    async with tenant_session(factory, org_id) as session:
        consumed = await consume_in(
            session,
            hasher,
            operator,
            raw_token,
            investigation_id=investigation_id,
            action=action,
            target=target,
            snapshot_sha256=snapshot_sha256,
        )
    log_consumed(consumed, operator)
    return consumed


async def consume_in(
    session: AsyncSession,
    hasher: tokens.TokenHasher,
    operator: VerifiedOperator,
    raw_token: str,
    *,
    investigation_id: UUID,
    action: Action,
    target: Target,
    snapshot_sha256: str | None,
) -> Consumed:
    """:func:`consume` inside the caller's transaction (the executor's).

    ``snapshot_sha256=None`` leaves the snapshot out of the condition, and only for a no-op: the
    executor passes ``None`` solely when ``actions.execution_plan`` found the action's goal
    already reached, so nothing is changed and there is nothing for the snapshot to protect.
    Every other condition still applies. The ``consumed`` record carries the approved hash.
    """
    org_id = tokens.parse(tokens.Kind.APPROVAL, raw_token)
    if org_id is None or org_id != operator.org_id:
        raise ApprovalRefused("refused")
    digest = hasher.hash(tokens.Kind.APPROVAL, org_id, raw_token)
    conditions = [
        Approval.org_id == org_id,
        Approval.token_hash == digest,
        Approval.investigation_id == investigation_id,
        Approval.action == action.value,
        Approval.target_kind == target.kind.value,
        Approval.target_id == target.id,
        Approval.state == "active",
        Approval.expires_at > func.clock_timestamp(),
        exists().where(
            Operator.id == operator.operator_id,
            Operator.org_id == org_id,
            Operator.role == Role.APPROVER.value,
            Operator.disabled_at.is_(None),
        ),
        exists().where(
            OperatorToken.id == operator.token_id,
            OperatorToken.operator_id == operator.operator_id,
            OperatorToken.org_id == org_id,
            OperatorToken.revoked_at.is_(None),
            OperatorToken.expires_at > func.clock_timestamp(),
        ),
    ]
    if snapshot_sha256 is not None:
        conditions.append(Approval.snapshot_sha256 == snapshot_sha256)
    row = (
        await session.execute(
            update(Approval)
            .where(*conditions)
            .values(
                state="consumed",
                consumed_at=func.clock_timestamp(),
                consumed_by=operator.operator_id,
            )
            .returning(
                Approval.id, Approval.incident_id, Approval.snapshot, Approval.snapshot_sha256
            )
        )
    ).first()
    if row is None:
        log.warning(
            "approval_consume_refused",
            org_id=str(org_id),
            investigation_id=str(investigation_id),
            operator_id=str(operator.operator_id),
        )
        raise ApprovalRefused("refused")
    investigation = await _investigation(session, investigation_id)
    await records.append(
        session,
        kind="consumed",
        operator=operator,
        investigation_id=investigation_id,
        incident_id=row.incident_id,
        action=action.value,
        investigation_hash=investigation_hash(investigation),
        approval_id=row.id,
        target_kind=target.kind.value,
        target_id=target.id,
        snapshot_sha256=row.snapshot_sha256,
    )
    return Consumed(
        row.id, investigation_id, row.incident_id, action, target, row.snapshot, row.snapshot_sha256
    )


def log_consumed(consumed: Consumed, operator: VerifiedOperator) -> None:
    """Log a consumption. Called after the transaction that made it has committed."""
    log.info(
        "approval_consumed",
        org_id=str(operator.org_id),
        approval_id=str(consumed.approval_id),
        operator_id=str(operator.operator_id),
    )
