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
from pydantic import ValidationError
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import SQLAlchemyError

from hawkxdr.core.backoff import backoff_delay
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import OutboxMessage
from hawkxdr.core.process import heartbeat, pause
from hawkxdr.core.settings import RelaySettings
from hawkxdr.event_bus.base import BusUnavailableError, EventBus
from hawkxdr.event_bus.envelope import Envelope

TOPIC = "events.received"

log = structlog.get_logger(__name__)


def _envelope(row: OutboxMessage) -> Envelope:
    if row.topic != TOPIC:
        raise ValueError(f"unknown topic {row.topic!r}")
    return Envelope.model_validate(
        {
            "message_id": row.id,
            "org_id": row.org_id,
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
        backlog = await self._bus.backlog()
        if backlog >= self._settings.backlog_relay_limit:
            log.warning("relay_paused", backlog=backlog)
            return 0
        failure: BusUnavailableError | None = None
        async with self._sessions() as session, session.begin():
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
            ids = [row.id for row in rows]
            try:
                await self._publish(rows)
            except BusUnavailableError as error:
                failure = error
                values: dict[str, object] = {"attempts": OutboxMessage.attempts + 1}
            else:
                values = {"published_at": func.now()}
            await session.execute(
                update(OutboxMessage)
                .where(OutboxMessage.id.in_(ids))
                .values(values)
                .execution_options(synchronize_session=False)
            )
        if failure is not None:
            raise failure
        return len(rows)

    async def _publish(self, rows: Sequence[OutboxMessage]) -> None:
        envelopes: list[Envelope] = []
        for row in rows:
            try:
                envelopes.append(_envelope(row))
            except (ValidationError, ValueError) as error:
                # It can never be published, and must not block the rows behind it.
                log.error("outbox_row_rejected", outbox_id=str(row.id), error=type(error).__name__)
                body = json.dumps({"outbox_id": str(row.id), "org_id": str(row.org_id)})
                await self._bus.reject(body.encode(), "invalid outbox row")
        await self._bus.publish(envelopes)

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
                await self._bus.ensure_group()
                count = await self.publish_batch()
                if time.monotonic() >= next_cleanup:
                    if deleted := await self.delete_expired():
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
