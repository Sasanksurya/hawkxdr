"""Process one message in one tenant transaction, at most once in effect."""

import structlog
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import (
    Event,
    EventProcessing,
    GuardDecisionRecord,
    IncidentRecord,
    McpGatewayEvent,
)
from hawkxdr.core.db.session import tenant_session
from hawkxdr.event_bus import Envelope
from hawkxdr.event_bus.topics import GATEWAY_DENIAL_TYPE, GUARD_DECISION_TYPE, INCIDENT_TYPES
from hawkxdr.incidents.engine import (
    Change,
    Correlator,
    item_from_decision,
    item_from_event,
    item_from_gateway_event,
)
from hawkxdr.incidents.evidence import EvidenceBuilder
from hawkxdr.workers.registry import HandlerContext, HandlerRegistry


class PermanentError(Exception):
    """Retrying cannot help; the message goes to the dead-letter queue."""


log = structlog.get_logger(__name__)


async def _decision(session: AsyncSession, envelope: Envelope) -> GuardDecisionRecord:
    found = await session.scalar(
        select(GuardDecisionRecord).where(
            GuardDecisionRecord.id == envelope.event_row_id,
            GuardDecisionRecord.created_at == envelope.received_at,
            GuardDecisionRecord.app_id == envelope.app_id,
        )
    )
    if found is None:
        # Decisions are committed before they are published, so this is final.
        raise PermanentError("guard decision not found")
    return found


async def _gateway_event(session: AsyncSession, envelope: Envelope) -> McpGatewayEvent:
    found = await session.scalar(
        select(McpGatewayEvent).where(
            McpGatewayEvent.id == envelope.event_row_id,
            McpGatewayEvent.created_at == envelope.received_at,
            McpGatewayEvent.app_id == envelope.app_id,
        )
    )
    if found is None:
        # Written in the transaction that published it, so this is final.
        raise PermanentError("gateway event not found")
    return found


async def _require_incident(session: AsyncSession, envelope: Envelope) -> None:
    found = await session.scalar(
        select(IncidentRecord.id).where(IncidentRecord.id == envelope.event_row_id)
    )
    if found is None:
        raise PermanentError("incident not found")


async def process(
    sessions: SessionFactory,
    registry: HandlerRegistry,
    correlator: Correlator,
    envelope: Envelope,
    evidence: EvidenceBuilder | None = None,
) -> bool:
    """Record the message as processed, run its handlers and correlate it.

    Returns ``False``, doing nothing, if it was already processed. The record is
    inserted first: a concurrent duplicate waits on the key until this commits.
    A message about an incident builds its evidence, with ``evidence`` or a new builder.
    """
    # An incident is announced more than once, so its messages are told apart.
    announces_incident = envelope.type in INCIDENT_TYPES
    processed_id = envelope.message_id if announces_incident else envelope.event_row_id
    changes: list[Change] = []
    async with tenant_session(sessions, envelope.org_id) as session:
        claimed = await session.scalar(
            insert(EventProcessing)
            .values(org_id=envelope.org_id, event_row_id=processed_id)
            .on_conflict_do_nothing()
            .returning(EventProcessing.event_row_id)
        )
        if claimed is None:
            return False
        if announces_incident:
            # Alerts (3c) will consume these too.
            await _require_incident(session, envelope)
            await (evidence or EvidenceBuilder()).build(session, envelope.event_row_id)
        elif envelope.type == GUARD_DECISION_TYPE:
            # Handlers are for events. Decisions are only correlated.
            decision = await _decision(session, envelope)
            changes = await correlator.correlate(session, item_from_decision(decision))
        elif envelope.type == GATEWAY_DENIAL_TYPE:
            denial = await _gateway_event(session, envelope)
            changes = await correlator.correlate(session, item_from_gateway_event(denial))
        else:
            event = await session.scalar(
                select(Event).where(
                    Event.id == envelope.event_row_id,
                    Event.received_at == envelope.received_at,
                    Event.app_id == envelope.app_id,
                )
            )
            if event is None:
                # Events are committed before they are published, so this is final.
                raise PermanentError("event not found")
            for handler in registry.handlers_for(event.type):
                await handler(HandlerContext(session=session, envelope=envelope, event=event))
            changes = await correlator.correlate(session, item_from_event(event))
    # After the commit, so the log never reports a change that did not happen.
    for change in changes:
        if change.kind != "joined":
            log.warning(
                f"incident_{change.kind}",
                org_id=str(envelope.org_id),
                incident_id=str(change.incident_id),
                rule_id=change.rule_id,
            )
    return True
