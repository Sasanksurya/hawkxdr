"""Move ``outbox`` rows to the bus, across tenants, as the ``hawkxdr_relay`` role.

Rows are locked with ``FOR UPDATE SKIP LOCKED``, so relays do not collide, and are
marked published in the same transaction. A crash between publishing and committing
publishes the same message again.
"""

import asyncio
import json
import time
from collections.abc import Sequence
from datetime import timedelta

import structlog
from opentelemetry import trace
from opentelemetry.context import Context
from opentelemetry.instrumentation.utils import suppress_instrumentation
from pydantic import ValidationError
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import SQLAlchemyError

from hawkxdr.core import metrics, tracing
from hawkxdr.core.backoff import backoff_delay
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import OutboxMessage
from hawkxdr.core.metric_catalogue import RELAY_MESSAGES
from hawkxdr.core.process import heartbeat, pause
from hawkxdr.core.settings import RelaySettings
from hawkxdr.event_bus.base import BusUnavailableError, EventBus
from hawkxdr.event_bus.envelope import Envelope
from hawkxdr.event_bus.topics import TOPICS

log = structlog.get_logger(__name__)


def _envelope(row: OutboxMessage, traceparent: str | None) -> Envelope:
    if row.topic not in TOPICS:
        raise ValueError(f"unknown topic {row.topic!r}")
    return Envelope.model_validate(
        {
            "message_id": row.id,
            "org_id": row.org_id,
            "traceparent": traceparent,
            **{
                name: row.payload.get(name)
                for name in ("app_id", "event_row_id", "received_at", "type")
            },
        }
    )


class Relay:
    """One relay process. Any number may run at once."""

    def __init__(self, settings: RelaySettings, bus: EventBus, sessions: SessionFactory) -> None:
        """Publish from the database behind ``sessions`` to ``bus``."""
        self._settings = settings
        self._bus = bus
        self._sessions = sessions

    async def publish_batch(self) -> int:
        """Publish one batch and return how many rows were handled.

        Returns 0 without reading while the bus backlog is at its limit.
        """
        # Polling is not traced; an idle relay would bury the traces that matter.
        with suppress_instrumentation():
            backlog = await self._bus.backlog()
        if backlog >= self._settings.backlog_relay_limit:
            log.warning("relay_paused", backlog=backlog)
            return 0
        failure: BusUnavailableError | None = None
        async with self._sessions() as session, session.begin():
            with suppress_instrumentation():
                rows = (
                    await session.scalars(
                        select(OutboxMessage)
                        .where(OutboxMessage.published_at.is_(None))
                        .order_by(OutboxMessage.created_at)
                        .limit(self._settings.relay_batch_size)
                        .with_for_update(skip_locked=True)
                    )
                ).all()
            if not rows:
                return 0
            parents = [tracing.context_from(row.payload.get("traceparent")) for row in rows]
            # A new trace for the batch, linked to the trace of each event in it.
            with tracing.tracer().start_as_current_span(
                "relay.publish_batch",
                context=tracing.context_from(None),
                links=tracing.links_to(parents),
                attributes={"hawkxdr.count": len(rows)},
            ) as batch:
                try:
                    await self._publish(rows, parents, batch)
                except BusUnavailableError as error:
                    failure = error
                    values: dict[str, object] = {"attempts": OutboxMessage.attempts + 1}
                else:
                    values = {"published_at": func.now()}
                await session.execute(
                    update(OutboxMessage)
                    .where(OutboxMessage.id.in_([row.id for row in rows]))
                    .values(values)
                    .execution_options(synchronize_session=False)
                )
        if failure is not None:
            raise failure
        return len(rows)

    async def _publish(
        self, rows: Sequence[OutboxMessage], parents: Sequence[Context], batch: trace.Span
    ) -> None:
        """Publish the rows, with one producer span in the trace of each event."""
        tracer = tracing.tracer()
        envelopes: list[Envelope] = []
        spans: list[trace.Span] = []
        batch_link = (
            [trace.Link(batch.get_span_context())] if batch.get_span_context().is_valid else []
        )
        for row, parent in zip(rows, parents, strict=True):
            span = tracer.start_span(
                "events.publish",
                context=parent,
                kind=trace.SpanKind.PRODUCER,
                links=batch_link,
                attributes={
                    "hawkxdr.org_id": str(row.org_id),
                    "hawkxdr.message_id": str(row.id),
                },
            )
            context = trace.set_span_in_context(span, parent)
            try:
                envelope = _envelope(row, tracing.traceparent(context))
            except (ValidationError, ValueError) as error:
                # It can never be published, and must not block the rows behind it.
                log.error("outbox_row_rejected", outbox_id=str(row.id), error=type(error).__name__)
                body = json.dumps({"outbox_id": str(row.id), "org_id": str(row.org_id)})
                await self._bus.reject(body.encode(), "invalid outbox row")
                metrics.add(RELAY_MESSAGES, outcome="rejected")
                span.set_attribute("hawkxdr.outcome", "rejected")
                span.end()
                continue
            span.set_attributes(
                {
                    "hawkxdr.app_id": str(envelope.app_id),
                    "hawkxdr.event_row_id": str(envelope.event_row_id),
                    "hawkxdr.event_type": envelope.type,
                }
            )
            envelopes.append(envelope)
            spans.append(span)
        outcome = "failed"
        try:
            await self._bus.publish(envelopes)
            outcome = "published"
        finally:
            metrics.add(RELAY_MESSAGES, len(envelopes), outcome=outcome)
            for span in spans:
                span.set_attribute("hawkxdr.outcome", outcome)
                span.end()

    async def delete_expired(self) -> int:
        """Delete rows published longer ago than the retention age."""
        age = timedelta(seconds=self._settings.outbox_retention_seconds)
        total = 0
        while True:
            async with self._sessions() as session, session.begin():
                expired = (
                    select(OutboxMessage.id)
                    .where(OutboxMessage.published_at < func.now() - age)
                    .limit(self._settings.relay_batch_size)
                    .with_for_update(skip_locked=True)
                )
                removed = await session.execute(
                    delete(OutboxMessage)
                    .where(OutboxMessage.id.in_(expired))
                    .returning(OutboxMessage.id)
                    .execution_options(synchronize_session=False)
                )
                count = len(removed.all())
            total += count
            if count < self._settings.relay_batch_size:
                return total

    async def run(self, stop: asyncio.Event) -> None:
        """Publish until ``stop`` is set, backing off while a dependency is down."""
        settings = self._settings
        failures = 0
        next_cleanup = time.monotonic()
        while not stop.is_set():
            heartbeat(settings.heartbeat_file)
            try:
                with suppress_instrumentation():
                    await self._bus.ensure_group()
                count = await self.publish_batch()
                if time.monotonic() >= next_cleanup:
                    with suppress_instrumentation():
                        deleted = await self.delete_expired()
                    if deleted:
                        log.info("outbox_rows_deleted", count=deleted)
                    next_cleanup = time.monotonic() + settings.outbox_cleanup_interval_seconds
            except (BusUnavailableError, SQLAlchemyError, OSError, TimeoutError) as error:
                failures += 1
                delay = backoff_delay(
                    failures,
                    settings.relay_backoff_base_seconds,
                    settings.relay_backoff_max_seconds,
                )
                log.warning(
                    "relay_retrying",
                    error=type(error).__name__,
                    failures=failures,
                    delay_seconds=round(delay, 3),
                )
            else:
                failures = 0
                full = count == settings.relay_batch_size
                delay = 0 if full else settings.relay_poll_interval_seconds
            await pause(stop, delay)
