"""Store a batch once: idempotency ledger, events and outbox in one transaction."""

from collections.abc import Sequence
from uuid import UUID, uuid4

from sqlalchemy import insert
from sqlalchemy.dialects.postgresql import insert as pg_insert

from hawkxdr.api.v1.events.schemas import EventIn, EventResult
from hawkxdr.core import tracing
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import Event, EventKey, OutboxMessage
from hawkxdr.core.db.session import tenant_session
from hawkxdr.event_bus.topics import EVENTS_TOPIC


def _payload(event: EventIn) -> dict[str, object]:
    payload = event.model_dump(
        mode="json", include={"occurred_at", "actor", "session_id", "source", "attributes"}
    )
    # Stored only when sent.
    if event.source is None:
        del payload["source"]
    return payload


async def store_events(
    factory: SessionFactory, org_id: UUID, app_id: UUID, events: Sequence[EventIn]
) -> list[EventResult]:
    """Store the events not seen before and report the rest as duplicates.

    The first write of an ``event_id`` wins, including within one batch.
    """
    first: dict[str, EventIn] = {}
    for event in events:
        first.setdefault(event.event_id, event)

    # The relay and workers continue this request's trace.
    parent = tracing.traceparent()
    trace_context = {} if parent is None else {"traceparent": parent}

    async with tenant_session(factory, org_id) as session:
        # Sorted, so concurrent overlapping batches take row locks in one order.
        claim = (
            pg_insert(EventKey)
            .values(
                [
                    {"org_id": org_id, "app_id": app_id, "event_id": event_id}
                    for event_id in sorted(first)
                ]
            )
            .on_conflict_do_nothing(index_elements=[EventKey.app_id, EventKey.event_id])
            .returning(EventKey.event_id)
        )
        new = set((await session.scalars(claim)).all())
        if new:
            rows = [
                {
                    "id": uuid4(),
                    "org_id": org_id,
                    "app_id": app_id,
                    "event_id": event_id,
                    "type": event.type.value,
                    "payload": _payload(event),
                }
                for event_id, event in first.items()
                if event_id in new
            ]
            stored = await session.execute(
                insert(Event).returning(Event.id, Event.received_at, Event.event_id, Event.type),
                rows,
            )
            await session.execute(
                insert(OutboxMessage),
                [
                    {
                        "org_id": org_id,
                        "topic": EVENTS_TOPIC,
                        "payload": {
                            "event_row_id": str(row.id),
                            "received_at": row.received_at.isoformat(),
                            "app_id": str(app_id),
                            "event_id": row.event_id,
                            "type": row.type,
                            **trace_context,
                        },
                    }
                    for row in stored
                ],
            )

    results: list[EventResult] = []
    for event in events:
        status = "accepted" if event.event_id in new else "duplicate"
        new.discard(event.event_id)
        results.append(EventResult.model_validate({"event_id": event.event_id, "status": status}))
    return results
