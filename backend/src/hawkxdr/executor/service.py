"""Execute an approval once, then verify it and, if verification fails, alert.

One database transaction, holding the incident's row lock (the lock approve, deny and every
incident change take) and then the approval row's, does all of this or none of it:

1. check the operator is a live approver and the approval token belongs to this approval;
2. return the first execution if there is one (a replay does nothing else);
3. refuse, without burning the approval, if it expired, the incident or prompt went stale, or
   the operator is the approver and the setting forbids it;
4. re-derive the target's snapshot with ``actions.snapshot_for`` and decide with the one rule in
   ``actions.execution_plan`` (apply, no-op because the goal is reached, or target changed);
5. consume the approval, perform the action through the existing service functions, store the
   execution and append the ``executed`` record.

Any failure rolls all of it back: the approval is never burned without the action, and the
action never happens without the consume. No network call is made inside the transaction.

After the commit, in new sessions, ``finish`` verifies at the enforcement point and, on failure,
alerts. ``finish`` is also what a repeated POST resumes after a crash. It never runs the action.
"""

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from uuid import UUID

import structlog
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.alerts.sender import Sender
from hawkxdr.approvals import operators, records, service, tokens
from hawkxdr.approvals.errors import ApprovalRefused
from hawkxdr.approvals.operators import Role, VerifiedOperator
from hawkxdr.core.crypto import SecretBox
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import Approval, ApprovalRecord, Execution, Investigation
from hawkxdr.core.db.session import tenant_session
from hawkxdr.core.settings import ApiSettings
from hawkxdr.executor import alert, apply, verify
from hawkxdr.investigator import actions, prompt
from hawkxdr.investigator.actions import Plan, Target, TargetKind
from hawkxdr.investigator.schema import Action

log = structlog.get_logger(__name__)

OUTCOME = {Plan.APPLY: "applied", Plan.NOOP: "noop_already_reached"}
_RUNNING: set[asyncio.Task[None]] = set()


@dataclass(frozen=True, slots=True)
class _Done:
    execution_id: UUID
    replayed: bool


def _iso(value: Any) -> str | None:
    return None if value is None else str(value.isoformat())


class Executor:
    """Executes approvals. It holds settings and pools, never per-request state."""

    def __init__(
        self,
        settings: ApiSettings,
        factory: SessionFactory,
        hasher: tokens.TokenHasher,
        enforcing: verify.Enforcing,
        box: SecretBox,
        sender: Sender,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        """Wire the executor. ``enforcing`` and ``sleep`` can be replaced in tests."""
        self._settings = settings
        self._factory = factory
        self._hasher = hasher
        self._enforcing = enforcing
        self._box = box
        self._sender = sender
        self._sleep = sleep

    async def execute(
        self, operator: VerifiedOperator, approval_id: UUID, raw_token: str
    ) -> dict[str, Any]:
        """Execute, or return the first execution; then verify and alert what is unfinished."""
        operators.require_approver(operator)
        org_id = tokens.parse(tokens.Kind.APPROVAL, raw_token)
        if org_id is None or org_id != operator.org_id:
            raise ApprovalRefused("refused")
        try:
            done = await self._transact(operator, approval_id, raw_token)
        except IntegrityError:
            # A unique key was the backstop behind the locks: the other call won. Replay it.
            done = await self._transact(operator, approval_id, raw_token)
        task = asyncio.ensure_future(self._finish_quietly(operator, done.execution_id))
        _RUNNING.add(task)
        task.add_done_callback(_RUNNING.discard)
        # Shielded: a client that hangs up does not stop the verification half way.
        await asyncio.shield(task)
        view = await status(self._factory, operator.org_id, approval_id)
        return view | {"replayed": done.replayed}

    async def _transact(
        self, operator: VerifiedOperator, approval_id: UUID, raw_token: str
    ) -> _Done:
        org_id = operator.org_id
        digest = self._hasher.hash(tokens.Kind.APPROVAL, org_id, raw_token)
        after_commit: list[Callable[[], None]] = []
        async with tenant_session(self._factory, org_id) as session:
            await service.require_live_operator(session, operator, Role.APPROVER)
            incident_id = await session.scalar(
                select(Approval.incident_id).where(
                    Approval.id == approval_id, Approval.token_hash == digest
                )
            )
            if incident_id is None:
                raise ApprovalRefused("refused")
            # Incident first, then the approval: the order approve and deny use.
            incident = await service.lock_incident(session, incident_id)
            approval = await session.scalar(
                select(Approval).where(Approval.id == approval_id).with_for_update()
            )
            if approval is None:
                raise ApprovalRefused("refused")
            existing = await session.scalar(
                select(Execution.id).where(Execution.approval_id == approval_id)
            )
            if existing is not None:
                return _Done(existing, True)
            execution_id = await self._run(
                session, operator, approval, incident, raw_token, after_commit
            )
        for callback in after_commit:
            callback()
        return _Done(execution_id, False)

    async def _run(
        self,
        session: AsyncSession,
        operator: VerifiedOperator,
        approval: Approval,
        incident: tuple[str, str],
        raw_token: str,
        after_commit: list[Callable[[], None]],
    ) -> UUID:
        org_id = operator.org_id
        expired = await session.scalar(
            select(Approval.expires_at <= func.clock_timestamp()).where(Approval.id == approval.id)
        )
        if approval.state != "active" or expired:
            raise ApprovalRefused("refused")
        if (
            self._settings.executor_require_different_operator
            and approval.operator_id == operator.operator_id
        ):
            raise ApprovalRefused("same_operator")
        investigation = await session.get(Investigation, approval.investigation_id)
        if investigation is None:
            raise ApprovalRefused("refused")
        stale = service.staleness(
            action=investigation.recommended_action,
            status=investigation.status,
            prompt_version=investigation.prompt_version,
            severity=investigation.incident_severity,
            current_prompt=prompt.load().version,
            incident_severity=incident[0],
            incident_status=incident[1],
        )
        if stale is not None:
            raise ApprovalRefused(stale)
        action = Action(approval.action)
        target = Target(TargetKind(approval.target_kind), approval.target_id)
        fresh = await actions.snapshot_for(session, target)
        fresh_sha = actions.snapshot_sha256(action, fresh)
        plan = actions.execution_plan(
            action, approval.snapshot, approval.snapshot_sha256, fresh, fresh_sha
        )
        if plan is Plan.CHANGED:
            raise ApprovalRefused("target_changed")
        consumed = await service.consume_in(
            session,
            self._hasher,
            operator,
            raw_token,
            investigation_id=approval.investigation_id,
            action=action,
            target=target,
            snapshot_sha256=fresh_sha if plan is Plan.APPLY else None,
        )
        result: dict[str, Any] = (
            await apply.apply_action(session, operator, action, target, approval.snapshot)
            if plan is Plan.APPLY
            else {"changed": 0}
        )
        execution = Execution(
            org_id=org_id,
            approval_id=approval.id,
            investigation_id=approval.investigation_id,
            incident_id=approval.incident_id,
            action=action.value,
            target_kind=target.kind.value,
            target_id=target.id,
            outcome=OUTCOME[plan],
            approved_snapshot_sha256=approval.snapshot_sha256,
            executed_snapshot_sha256=fresh_sha,
            result=result,
            operator_id=operator.operator_id,
        )
        session.add(execution)
        await session.flush()
        await records.append(
            session,
            kind="executed",
            operator=operator,
            investigation_id=approval.investigation_id,
            incident_id=approval.incident_id,
            action=action.value,
            investigation_hash=service.investigation_hash(investigation),
            approval_id=approval.id,
            target_kind=target.kind.value,
            target_id=target.id,
            snapshot_sha256=approval.snapshot_sha256,
            execution_id=execution.id,
            outcome=OUTCOME[plan],
            detail={
                "plan": plan.value,
                "will_change": actions.change_description(action),
                "result": result,
                "executed_snapshot_sha256": fresh_sha,
            },
        )
        after_commit.append(lambda: service.log_consumed(consumed, operator))
        after_commit.append(
            lambda: log.info(
                "approval_executed",
                org_id=str(org_id),
                approval_id=str(approval.id),
                operator_id=str(operator.operator_id),
                action=action.value,
                outcome=OUTCOME[plan],
            )
        )
        if "changes" in result:
            after_commit.append(
                lambda: log.warning(
                    "guard_settings_changed",
                    org_id=str(org_id),
                    actor=apply.actor_of(operator),
                    changes=result["changes"],
                )
            )
        return execution.id

    async def _finish_quietly(self, operator: VerifiedOperator, execution_id: UUID) -> None:
        try:
            await self.finish(operator, execution_id)
        except Exception as failure:
            # The execution stands; the state shows verify or alert as pending, and a repeated
            # POST resumes it. Only IDs and the class are logged.
            log.error(
                "executor_finish_failed",
                org_id=str(operator.org_id),
                execution_id=str(execution_id),
                error=type(failure).__name__,
            )

    async def finish(self, operator: VerifiedOperator, execution_id: UUID) -> None:
        """Verify if not yet verified, and alert if verification failed and no alert was made.

        Never runs the action. Safe to call again and from two requests at once: each result has
        a unique record, so one of them wins and the other reads it.
        """
        org_id = operator.org_id
        async with tenant_session(self._factory, org_id) as session:
            execution = await session.get(Execution, execution_id)
            if execution is None:
                return
            approval = await session.get(Approval, execution.approval_id)
            investigation = await session.get(Investigation, execution.investigation_id)
            assert approval is not None  # noqa: S101 - a foreign key points at it
            assert investigation is not None  # noqa: S101 - a foreign key points at it
            existing = {
                row.kind: row
                for row in await session.scalars(
                    select(ApprovalRecord).where(
                        ApprovalRecord.approval_id == execution.approval_id,
                        ApprovalRecord.kind.in_(
                            ("verify_passed", "verify_failed", "alert_sent", "alert_failed")
                        ),
                    )
                )
            }
            for row in (execution, approval, investigation):
                session.expunge(row)
        action = Action(execution.action)
        target = Target(TargetKind(execution.target_kind), execution.target_id)
        failed: tuple[str, ...] | None = None
        verdict = existing.get("verify_passed") or existing.get("verify_failed")
        if verdict is None:
            token_ids = (
                apply.approved_token_ids(target, approval.snapshot)
                if action is Action.REVOKE_AGENT_TOKENS
                else []
            )
            ttl = verify.cache_ttl_seconds(action, self._settings)
            result = await verify.verify(
                self._enforcing,
                org_id,
                action,
                target,
                token_ids,
                wait=verify.wait_seconds(action, self._settings, self._settings),
                cache_ttl=ttl,
                sleep=self._sleep,
            )
            kind = "verify_passed" if result.passed else "verify_failed"
            if await self._append(
                operator,
                execution,
                investigation,
                kind,
                "ok" if result.passed else (result.failed_codes or ("no_checks",))[0],
                result.detail(),
            ):
                log.info(
                    "execution_verified",
                    org_id=str(org_id),
                    execution_id=str(execution_id),
                    result=kind,
                )
            failed = None if result.passed else result.failed_codes or ("no_checks",)
        elif verdict.kind == "verify_failed":
            checks = (verdict.detail or {}).get("checks", [])
            failed = tuple(
                sorted({str(item["code"]) for item in checks if not item.get("ok", False)})
            ) or ("no_checks",)
        if failed is None or "alert_sent" in existing or "alert_failed" in existing:
            return
        delivered = await alert.alert_verify_failed(
            self._factory,
            self._box,
            self._sender,
            org_id,
            alert.Subject(
                execution_id=execution.id,
                approval_id=execution.approval_id,
                investigation_id=execution.investigation_id,
                incident_id=execution.incident_id,
                action=execution.action,
                target_kind=execution.target_kind,
                target_id=execution.target_id,
                failed_checks=failed,
            ),
            attempts=self._settings.executor_alert_attempts,
            retry_seconds=self._settings.executor_alert_retry_seconds,
        )
        await self._append(
            operator,
            execution,
            investigation,
            "alert_sent" if delivered.outcome == "sent" else "alert_failed",
            delivered.outcome,
            {"destinations": delivered.destinations, "sent": delivered.sent},
        )

    async def _append(
        self,
        operator: VerifiedOperator,
        execution: Execution,
        investigation: Investigation,
        kind: str,
        outcome: str,
        detail: dict[str, Any],
    ) -> bool:
        """Append one record of an execution; ``False`` if another request already did."""
        try:
            async with tenant_session(self._factory, operator.org_id) as session:
                await records.append(
                    session,
                    kind=kind,
                    operator=operator,
                    investigation_id=execution.investigation_id,
                    incident_id=execution.incident_id,
                    action=execution.action,
                    investigation_hash=service.investigation_hash(investigation),
                    approval_id=execution.approval_id,
                    target_kind=execution.target_kind,
                    target_id=execution.target_id,
                    snapshot_sha256=execution.approved_snapshot_sha256,
                    execution_id=execution.id,
                    outcome=outcome,
                    detail=detail,
                )
        except IntegrityError:
            return False
        return True


async def status(factory: SessionFactory, org_id: UUID, approval_id: UUID) -> dict[str, Any]:
    """Return an approval's execution, its verification and its alert. Strictly read-only.

    It never verifies and never alerts: it reads rows. Only ``Executor.execute`` resumes.
    """
    async with tenant_session(factory, org_id) as session:
        execution = await session.scalar(
            select(Execution).where(Execution.approval_id == approval_id)
        )
        if execution is None:
            raise ApprovalRefused("not_found")
        rows = list(
            await session.scalars(
                select(ApprovalRecord)
                .where(
                    ApprovalRecord.approval_id == approval_id,
                    ApprovalRecord.execution_id == execution.id,
                )
                .order_by(ApprovalRecord.seq)
            )
        )
    by_kind = {row.kind: row for row in rows}
    executed = by_kind.get("executed")
    verdict = by_kind.get("verify_passed") or by_kind.get("verify_failed")
    sent = by_kind.get("alert_sent") or by_kind.get("alert_failed")
    action = Action(execution.action)
    alert_state = (
        sent.kind
        if sent is not None
        else "pending"
        if verdict is not None and verdict.kind == "verify_failed"
        else "not_needed"
    )
    return {
        "approval_id": str(execution.approval_id),
        "execution_id": str(execution.id),
        "investigation_id": str(execution.investigation_id),
        "incident_id": str(execution.incident_id),
        "action": execution.action,
        "target": {"kind": execution.target_kind, "id": str(execution.target_id)},
        "outcome": execution.outcome,
        "result": execution.result,
        "will_change": actions.change_description(action),
        "approved_snapshot_sha256": execution.approved_snapshot_sha256,
        "executed_snapshot_sha256": execution.executed_snapshot_sha256,
        "executed_by": None
        if executed is None
        else {
            "operator_id": str(executed.operator_id),
            "name": executed.operator_name,
            "role": executed.operator_role,
        },
        "executed_at": _iso(execution.created_at),
        "verify": {
            "state": "pending" if verdict is None else verdict.kind,
            "outcome": None if verdict is None else verdict.outcome,
            "detail": None if verdict is None else verdict.detail,
            "at": None if verdict is None else _iso(verdict.created_at),
        },
        "alert": {
            "state": alert_state,
            "outcome": None if sent is None else sent.outcome,
            "detail": None if sent is None else sent.detail,
        },
    }
