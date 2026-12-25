"""Report how far behind the platform is, as gauges: the outbox, each consumer and dead letters.

The relay does it, so the numbers of a consumer that has stopped are still reported. A reading
that fails is not replaced by an old one: the gauge goes quiet.
"""

import asyncio
from collections.abc import Mapping

import structlog
from opentelemetry.instrumentation.utils import suppress_instrumentation
from sqlalchemy import func, literal, select
from sqlalchemy.exc import SQLAlchemyError

from hawkxdr.core import metrics
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import OutboxMessage
from hawkxdr.core.metric_catalogue import BUS_BACKLOG, BUS_DEAD_LETTERS, OUTBOX_UNPUBLISHED
from hawkxdr.core.process import pause
from hawkxdr.event_bus.base import BusUnavailableError, EventBus

SAMPLE_INTERVAL_SECONDS = 5.0
OUTBOX_COUNT_CAP = 100_000
"""Counting stops here, so that a very large backlog does not make the count expensive."""

log = structlog.get_logger(__name__)


async def sample(sessions: SessionFactory, consumers: Mapping[str, EventBus]) -> None:
    """Read each number once. ``consumers`` maps a consumer's metric name to its group's bus."""
    async with sessions() as session, session.begin():
        rows = (
            select(literal(1))
            .select_from(OutboxMessage)
            .where(OutboxMessage.published_at.is_(None))
            .limit(OUTBOX_COUNT_CAP)
        )
        unpublished = await session.scalar(select(func.count()).select_from(rows.subquery()))
    metrics.set_gauge(OUTBOX_UNPUBLISHED, int(unpublished or 0))
    for name, bus in consumers.items():
        metrics.set_gauge(BUS_BACKLOG, await bus.backlog(), consumer=name)
    # The groups share one dead-letter stream.
    metrics.set_gauge(BUS_DEAD_LETTERS, await next(iter(consumers.values())).dead_letter_count())


async def report_backlog(
    stop: asyncio.Event, sessions: SessionFactory, consumers: Mapping[str, EventBus]
) -> None:
    """Sample every few seconds until ``stop`` is set."""
    failing = False
    while not stop.is_set():
        try:
            # Polling is not traced, as in the relay.
            with suppress_instrumentation():
                await sample(sessions, consumers)
        except (BusUnavailableError, SQLAlchemyError, OSError, TimeoutError) as error:
            if not failing:
                log.warning("backlog_sample_failed", error=type(error).__name__)
            failing = True
        else:
            failing = False
        await pause(stop, SAMPLE_INTERVAL_SECONDS)
