"""Process one message in one tenant transaction, at most once in effect."""

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import Event, EventProcessing, GuardDecisionRecord
from hawkxdr.core.db.session import tenant_session
from hawkxdr.event_bus import Envelope
from hawkxdr.event_bus.topics import GUARD_DECISION_TYPE
from hawkxdr.workers.registry import HandlerContext, HandlerRegistry


class PermanentError(Exception):
    """Retrying cannot help; the message goes to the dead-letter queue."""


async def _require_decision(session: AsyncSession, envelope: Envelope) -> None:
    found = await session.scalar(
        select(GuardDecisionRecord.id).where(
            GuardDecisionRecord.id == envelope.event_row_id,
            GuardDecisionRecord.created_at == envelope.received_at,
            GuardDecisionRecord.app_id == envelope.app_id,
        )
    )
    if found is None:
        # Decisions are committed before they are published, so this is final.
        raise PermanentError("guard decision not found")


async def process(sessions: SessionFactory, registry: HandlerRegistry, envelope: Envelope) -> bool:
    """Record the event as processed and run its handlers.

    Returns ``False``, doing nothing, if it was already processed. The record is
    inserted first: a concurrent duplicate waits on the key until this commits.
    """
    async with tenant_session(sessions, envelope.org_id) as session:
        claimed = await session.scalar(
            insert(EventProcessing)
            .values(org_id=envelope.org_id, event_row_id=envelope.event_row_id)
            .on_conflict_do_nothing()
            .returning(EventProcessing.event_row_id)
        )
        if claimed is None:
            return False
        if envelope.type == GUARD_DECISION_TYPE:
            # Handlers are for events. Nothing consumes decisions until detection does.
            await _require_decision(session, envelope)
            return True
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
    return True
