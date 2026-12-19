"""Run one check and record it. Content is hashed, and goes nowhere but the engine."""

import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from uuid import UUID, uuid4

import structlog
from opentelemetry import trace
from pydantic import JsonValue
from sqlalchemy import insert

from hawkxdr.core import tracing
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import GuardDecisionRecord, OutboxMessage
from hawkxdr.core.db.session import tenant_session
from hawkxdr.event_bus.topics import GUARD_DECISION_TYPE, GUARD_TOPIC
from hawkxdr.guard.base import (
    Action,
    Decision,
    Enforcement,
    FailMode,
    Match,
    PolicyEngine,
    PolicyEngineError,
    TenantGuardSettings,
    TenantSettingsResolver,
)

log = structlog.get_logger(__name__)


@dataclass(frozen=True, slots=True)
class CheckInput:
    """One validated request to check. Every value is untrusted data."""

    stage: str
    content: str
    tool_name: str | None = None
    tool_arguments: Mapping[str, JsonValue] | None = None
    session_id: str | None = None
    actor_id: str | None = None
    metadata: Mapping[str, JsonValue] | None = None


@dataclass(frozen=True, slots=True)
class Verdict:
    """What the caller is told, and how that was reached."""

    action: Action
    decided_action: Action
    """What the policy or the fail mode decided."""
    matches: list[Match]
    engine_error: bool
    bypassed: bool
    enforcement: Enforcement
    dry_run: bool
    would_have_action: Action | None
    """In a dry run, what ``action`` would have been."""


def apply_modes(decision: Decision, modes: TenantGuardSettings) -> Verdict:
    """Turn the engine's or fail mode's ``decision`` into the tenant's answer."""
    enforced = decision.action
    # A block from a check that could not run is the fail mode's to decide, not this one's.
    if (
        modes.enforcement is Enforcement.ALERT_ONLY
        and enforced is Action.BLOCK
        and not decision.engine_error
    ):
        enforced = Action.ALERT
    return Verdict(
        action=Action.ALLOW if modes.dry_run else enforced,
        decided_action=decision.action,
        matches=decision.matches,
        engine_error=decision.engine_error,
        bypassed=False,
        enforcement=modes.enforcement,
        dry_run=modes.dry_run,
        would_have_action=enforced if modes.dry_run else None,
    )


def bypass(modes: TenantGuardSettings) -> Verdict:
    """Allow without running a rule: the answer under the kill switch."""
    return Verdict(
        action=Action.ALLOW,
        decided_action=Action.ALLOW,
        matches=[],
        engine_error=False,
        bypassed=True,
        enforcement=modes.enforcement,
        dry_run=modes.dry_run,
        would_have_action=None,
    )


class Guard:
    """Decides and records checks for every tenant. Holds no state between them."""

    def __init__(
        self,
        engine: PolicyEngine,
        tenant_settings: TenantSettingsResolver,
        sessions: SessionFactory,
        max_content_bytes: int,
    ) -> None:
        """Check with ``engine`` and record through ``sessions``."""
        self._engine = engine
        self._tenant_settings = tenant_settings
        self._sessions = sessions
        self._max_content_bytes = max_content_bytes

    async def check(self, org_id: UUID, app_id: UUID, check: CheckInput) -> tuple[UUID, Verdict]:
        """Return the recorded verdict and its ID.

        Raises if it cannot be recorded, so no decision takes effect unaudited.
        """
        identifiers = {"hawkxdr.org_id": str(org_id), "hawkxdr.app_id": str(app_id)}
        with tracing.tracer().start_as_current_span("guard.check", attributes=identifiers) as span:
            content = check.content.encode()
            verdict, outcome = await self._evaluate(org_id, app_id, check, content)
            decision_id = await self._record(org_id, app_id, check, content, verdict)
            span.set_attributes({"hawkxdr.outcome": outcome, "hawkxdr.count": len(verdict.matches)})
        return decision_id, verdict

    async def evaluate(self, org_id: UUID, app_id: UUID, check: CheckInput) -> tuple[Verdict, str]:
        """Return the verdict ``check`` would give, recording nothing.

        The same settings (through the same cache), kill switch, engine, fail mode and modes as
        ``check``, without the decision row or its outbox message. For a probe, such as the
        executor's verify step, that must not create events.
        """
        return await self._evaluate(org_id, app_id, check, check.content.encode())

    async def _evaluate(
        self, org_id: UUID, app_id: UUID, check: CheckInput, content: bytes
    ) -> tuple[Verdict, str]:
        modes = await self._tenant_settings.settings(org_id)
        if modes.kill_switch:
            return bypass(modes), "bypassed"
        decision = await self._decide(org_id, app_id, check, len(content))
        verdict = apply_modes(decision, modes)
        return verdict, "engine_error" if verdict.engine_error else verdict.action.value

    async def close(self) -> None:
        """Release the engine's connections."""
        await self._engine.close()

    async def _decide(
        self, org_id: UUID, app_id: UUID, check: CheckInput, content_bytes: int
    ) -> Decision:
        tool: JsonValue = None
        if check.tool_name is not None:
            tool = {"name": check.tool_name, "arguments": dict(check.tool_arguments or {})}
        document: dict[str, JsonValue] = {
            "stage": check.stage,
            "content": check.content,
            "content_bytes": content_bytes,
            "tool": tool,
            "session_id": check.session_id,
            "actor_id": check.actor_id,
            "metadata": dict(check.metadata or {}),
            "limits": {"max_content_bytes": self._max_content_bytes},
        }
        with tracing.tracer().start_as_current_span(
            "guard.opa", kind=trace.SpanKind.CLIENT
        ) as span:
            try:
                decision = await self._engine.evaluate(document)
            except PolicyEngineError as error:
                mode = await self._tenant_settings.fail_mode(org_id, app_id)
                log.error("guard_engine_error", error=str(error), fail_mode=mode)
                span.set_attribute("hawkxdr.outcome", "engine_error")
                action = Action.ALLOW if mode is FailMode.OPEN else Action.BLOCK
                return Decision(action=action, matches=[], engine_error=True)
            span.set_attribute("hawkxdr.outcome", decision.action)
        return decision

    async def _record(
        self,
        org_id: UUID,
        app_id: UUID,
        check: CheckInput,
        content: bytes,
        verdict: Verdict,
    ) -> UUID:
        """Write the decision and its outbox message in one transaction."""
        decision_id = uuid4()
        # The relay and workers continue this request's trace.
        parent = tracing.traceparent()
        trace_context = {} if parent is None else {"traceparent": parent}
        async with tenant_session(self._sessions, org_id) as session:
            created_at = await session.scalar(
                insert(GuardDecisionRecord)
                .values(
                    id=decision_id,
                    org_id=org_id,
                    app_id=app_id,
                    stage=check.stage,
                    action=verdict.action.value,
                    decided_action=verdict.decided_action.value,
                    enforcement=verdict.enforcement.value,
                    dry_run=verdict.dry_run,
                    bypassed=verdict.bypassed,
                    engine_error=verdict.engine_error,
                    matches=[match.model_dump(mode="json") for match in verdict.matches],
                    content_sha256=hashlib.sha256(content).hexdigest(),
                    content_length=len(content),
                    tool_name=check.tool_name,
                    session_id=check.session_id,
                    actor_id=check.actor_id,
                )
                .returning(GuardDecisionRecord.created_at)
            )
            assert created_at is not None  # noqa: S101 - an insert returns its row
            await session.execute(
                insert(OutboxMessage).values(
                    org_id=org_id,
                    topic=GUARD_TOPIC,
                    payload={
                        "event_row_id": str(decision_id),
                        "received_at": created_at.isoformat(),
                        "app_id": str(app_id),
                        "type": GUARD_DECISION_TYPE,
                        **trace_context,
                    },
                )
            )
        return decision_id
