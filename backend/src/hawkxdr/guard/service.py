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
    FailModeResolver,
    PolicyEngine,
    PolicyEngineError,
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


class Guard:
    """Decides and records checks for every tenant. Holds no state between them."""

    def __init__(
        self,
        engine: PolicyEngine,
        fail_modes: FailModeResolver,
        sessions: SessionFactory,
        max_content_bytes: int,
    ) -> None:
        """Check with ``engine`` and record through ``sessions``."""
        self._engine = engine
        self._fail_modes = fail_modes
        self._sessions = sessions
        self._max_content_bytes = max_content_bytes

    async def check(self, org_id: UUID, app_id: UUID, check: CheckInput) -> tuple[UUID, Decision]:
        """Return the recorded decision and its ID.

        Raises if it cannot be recorded, so no decision takes effect unaudited.
        """
        identifiers = {"hawkxdr.org_id": str(org_id), "hawkxdr.app_id": str(app_id)}
        with tracing.tracer().start_as_current_span("guard.check", attributes=identifiers) as span:
            content = check.content.encode()
            decision = await self._decide(org_id, app_id, check, len(content))
            decision_id = await self._record(org_id, app_id, check, content, decision)
            span.set_attributes(
                {
                    "hawkxdr.outcome": "engine_error" if decision.engine_error else decision.action,
                    "hawkxdr.count": len(decision.matches),
                }
            )
        return decision_id, decision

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
                mode = await self._fail_modes.fail_mode(org_id, app_id)
                log.error("guard_engine_error", error=str(error), fail_mode=mode)
                span.set_attribute("hawkxdr.outcome", "engine_error")
                action = Action.ALLOW if mode == "open" else Action.BLOCK
                return Decision(action=action, matches=[], engine_error=True)
            span.set_attribute("hawkxdr.outcome", decision.action)
        return decision

    async def _record(
        self,
        org_id: UUID,
        app_id: UUID,
        check: CheckInput,
        content: bytes,
        decision: Decision,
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
                    action=decision.action.value,
                    engine_error=decision.engine_error,
                    matches=[match.model_dump(mode="json") for match in decision.matches],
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
