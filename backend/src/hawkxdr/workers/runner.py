"""The consume loop: bounded concurrency, retries, dead letters and graceful stop.

While Postgres or Redis is down the worker stops consuming, like an open circuit
breaker. The messages it could not process stay pending under its name, so the
outage costs them no attempts, and are processed once both answer again.
"""

import asyncio
import os
import secrets
import socket
import time

import structlog
from opentelemetry import trace
from opentelemetry.instrumentation.utils import suppress_instrumentation
from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from hawkxdr.core import metrics, tracing
from hawkxdr.core.backoff import backoff_delay
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.metric_catalogue import CONSUMER_MESSAGES
from hawkxdr.core.process import heartbeat, pause
from hawkxdr.core.settings import WorkerSettings
from hawkxdr.event_bus import BusUnavailableError, Delivery, Envelope, EventBus
from hawkxdr.incidents.engine import Correlator
from hawkxdr.incidents.evidence import EvidenceBuilder
from hawkxdr.workers.outage import DatabaseUnavailableError, database_answers, is_outage
from hawkxdr.workers.outcome import GiveUp, Outcome, Processed, Processor, RetryLater
from hawkxdr.workers.processing import PermanentError, process
from hawkxdr.workers.registry import HandlerRegistry

# Longest wait between checks for abandoned messages.
_RECLAIM_INTERVAL_SECONDS = 5.0
_REASON_LIMIT = 300

log = structlog.get_logger(__name__)


def _reason(error: Exception) -> str:
    # Database messages can quote row values, so only the class is kept for them.
    if isinstance(error, SQLAlchemyError):
        return type(error).__name__
    return f"{type(error).__name__}: {error}"[:_REASON_LIMIT]


class Worker:
    """One consumer in the group."""

    def __init__(
        self,
        settings: WorkerSettings,
        bus: EventBus,
        sessions: SessionFactory,
        registry: HandlerRegistry,
        processor: Processor | None = None,
        *,
        kind: str = "worker",
    ) -> None:
        """Consume from ``bus`` under a name unique to this instance.

        ``processor`` replaces the event processor, which correlates events and builds
        evidence; the alerts process uses it so that it loads no masking model. ``kind`` names
        the consumer group in metrics.
        """
        self._kind = kind
        self._settings = settings
        self._bus = bus
        self._sessions = sessions
        self._registry = registry
        self._correlator = Correlator()
        self._processor: Processor = processor or self._process_event
        self._evidence: EvidenceBuilder | None = None
        if processor is None:
            # Loads the masking model now: a worker that cannot mask must not start.
            self._evidence = EvidenceBuilder()
        self.name = f"{socket.gethostname()}-{os.getpid()}-{secrets.token_hex(3)}"
        self._tasks: set[asyncio.Task[None]] = set()
        self._next_reclaim = 0.0
        # Messages being processed now.
        self._active: set[tuple[str, str]] = set()
        # Messages waiting for an outage to end, still pending on the bus.
        self._held: dict[tuple[str, str], Delivery] = {}
        self._paused = False
        # Probes and resumptions since a message last got through.
        self._outage_rounds = 0

    def _count(self, outcome: str) -> None:
        metrics.add(CONSUMER_MESSAGES, consumer=self._kind, outcome=outcome)

    async def run(self, stop: asyncio.Event) -> None:
        """Consume until ``stop`` is set, then finish the work in flight.

        Work still running after the shutdown timeout is cancelled and stays
        pending, so another worker reclaims it.
        """
        try:
            while not stop.is_set():
                heartbeat(self._settings.heartbeat_file)
                if self._paused:
                    await self._wait_out_outage(stop)
                    continue
                free = self._settings.worker_concurrency - len(self._tasks)
                if free <= 0:
                    await asyncio.wait(self._tasks, timeout=1, return_when=asyncio.FIRST_COMPLETED)
                    continue
                try:
                    # Polling is not traced; only messages are.
                    with suppress_instrumentation():
                        deliveries = await self._next(free)
                except BusUnavailableError as error:
                    self._pause(error)
                    continue
                for delivery in deliveries:
                    self._start(delivery)
        finally:
            await self._drain()

    def _start(self, delivery: Delivery) -> None:
        self._active.add((delivery.source, delivery.entry_id))
        task = asyncio.create_task(self._handle(delivery))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def _pause(self, error: Exception) -> None:
        if not self._paused:
            log.warning("worker_paused", error=type(error).__name__)
        self._paused = True

    def _reclaim_interval(self) -> float:
        return min(self._settings.worker_claim_idle_seconds / 2, _RECLAIM_INTERVAL_SECONDS)

    async def _wait_out_outage(self, stop: asyncio.Event) -> None:
        """Back off, keep hold of the waiting messages, and resume once all is well."""
        settings = self._settings
        self._outage_rounds += 1
        delay = backoff_delay(
            self._outage_rounds,
            settings.worker_outage_backoff_base_seconds,
            settings.worker_outage_backoff_max_seconds,
        )
        # Often enough that no other worker sees a held message as abandoned.
        await pause(stop, min(delay, settings.worker_claim_idle_seconds / 3))
        if stop.is_set():
            return
        with suppress_instrumentation():
            try:
                await self._bus.ensure_group()
                await self._bus.hold(self.name, list(self._held.values()))
            except BusUnavailableError:
                return
            if not await database_answers(self._sessions, settings.worker_probe_timeout_seconds):
                return
        # Workers that held messages through a Redis outage need time to claim them
        # again before anyone treats them as abandoned.
        self._next_reclaim = time.monotonic() + max(
            self._reclaim_interval(), 2 * settings.worker_outage_backoff_max_seconds
        )
        self._paused = False
        held, self._held = list(self._held.values()), {}
        log.info("worker_resumed", held=len(held))
        for delivery in held:
            self._start(delivery)

    async def _next(self, free: int) -> list[Delivery]:
        idle = self._settings.worker_claim_idle_seconds
        if time.monotonic() >= self._next_reclaim:
            await self._bus.ensure_group()
            # An outage can make work outlast the idle time: never take over our own.
            claimed = [
                delivery
                for delivery in await self._bus.reclaim(self.name, idle, free)
                if (delivery.source, delivery.entry_id) not in self._active | self._held.keys()
            ]
            if claimed:
                log.warning("messages_reclaimed", count=len(claimed))
                return claimed
            self._next_reclaim = time.monotonic() + self._reclaim_interval()
        return await self._bus.consume(self.name, free, self._settings.worker_block_seconds)

    async def _drain(self) -> None:
        if self._tasks:
            log.info("worker_draining", in_flight=len(self._tasks))
            _, unfinished = await asyncio.wait(
                self._tasks, timeout=self._settings.shutdown_timeout_seconds
            )
            for task in unfinished:
                task.cancel()
            if unfinished:
                log.warning("worker_abandoned_in_flight", count=len(unfinished))
                await asyncio.gather(*unfinished, return_exceptions=True)
        try:
            with suppress_instrumentation():
                await self._bus.leave(self.name)
        except BusUnavailableError:
            log.warning("worker_leave_failed")

    def _hold(self, delivery: Delivery, error: Exception) -> None:
        self._held[delivery.source, delivery.entry_id] = delivery
        self._count("outage")
        trace.get_current_span().set_attribute("hawkxdr.outcome", "outage")
        log.warning("message_left_pending", error=type(error).__name__)
        self._pause(error)

    async def _handle(self, delivery: Delivery) -> None:
        try:
            await self._attempt(delivery)
        except BusUnavailableError as error:
            # The outcome was not recorded on the bus. Processing again is safe.
            self._hold(delivery, error)
        except Exception:
            log.exception("message_handling_failed")
        finally:
            self._active.discard((delivery.source, delivery.entry_id))

    async def _attempt(self, delivery: Delivery) -> None:
        try:
            envelope = Envelope.model_validate_json(delivery.body)
        except ValidationError as error:
            fields = sorted({".".join(map(str, item["loc"])) for item in error.errors()})
            await self._dead_letter(delivery, f"invalid envelope: {', '.join(fields)}")
            return
        with tracing.tracer().start_as_current_span(
            "events.process",
            context=tracing.context_from(envelope.traceparent),
            kind=trace.SpanKind.CONSUMER,
            attributes={
                "hawkxdr.org_id": str(envelope.org_id),
                "hawkxdr.app_id": str(envelope.app_id),
                "hawkxdr.message_id": str(envelope.message_id),
                "hawkxdr.event_row_id": str(envelope.event_row_id),
                "hawkxdr.event_type": envelope.type,
                "hawkxdr.attempt": delivery.attempt,
            },
        ):
            try:
                await self._process(delivery, envelope)
            except BusUnavailableError as error:
                self._hold(delivery, error)

    async def _process(self, delivery: Delivery, envelope: Envelope) -> None:
        settings = self._settings
        context = {"message_id": str(envelope.message_id), "org_id": str(envelope.org_id)}
        if delivery.attempt > settings.worker_max_attempts:
            # It keeps taking its consumer down before an outcome is recorded.
            await self._dead_letter(delivery, "attempt limit exceeded without an outcome", context)
            return
        try:
            outcome = await self._run_handlers(envelope, delivery)
        except PermanentError as error:
            await self._dead_letter(delivery, _reason(error), context)
        except Exception as error:
            if await is_outage(error, self._sessions, settings.worker_probe_timeout_seconds):
                self._hold(delivery, error)
                return
            if delivery.attempt >= settings.worker_max_attempts:
                await self._dead_letter(delivery, _reason(error), context)
                return
            delay = backoff_delay(
                delivery.attempt,
                settings.worker_retry_base_seconds,
                settings.worker_retry_max_seconds,
            )
            await self._bus.retry(delivery, delay)
            self._count("retry")
            trace.get_current_span().set_attribute("hawkxdr.outcome", "retry")
            log.warning(
                "message_retry_scheduled",
                error=type(error).__name__,
                attempt=delivery.attempt,
                delay_seconds=round(delay, 3),
                **context,
            )
        else:
            await self._conclude(delivery, outcome, context)

    async def _conclude(
        self, delivery: Delivery, outcome: Outcome, context: dict[str, str]
    ) -> None:
        match outcome:
            case GiveUp(reason=reason):
                await self._dead_letter(delivery, reason, context)
            case RetryLater(delay_seconds=delay):
                await self._bus.retry(delivery, delay)
                self._count("deferred")
                self._outage_rounds = 0
                trace.get_current_span().set_attribute("hawkxdr.outcome", "deferred")
                log.info("message_deferred", delay_seconds=round(delay, 3), **context)
            case Processed(new=new):
                await self._bus.ack(delivery)
                self._outage_rounds = 0
                label = "processed" if new else "duplicate"
                self._count(label)
                trace.get_current_span().set_attribute("hawkxdr.outcome", label)
                log.info("message_processed", duplicate=not new, **context)

    async def _process_event(self, envelope: Envelope, _delivery: Delivery) -> Outcome:
        assert self._evidence is not None  # noqa: S101 - set whenever this is the processor
        new = await process(
            self._sessions, self._registry, self._correlator, envelope, self._evidence
        )
        return Processed(new)

    async def _run_handlers(self, envelope: Envelope, delivery: Delivery) -> Outcome:
        """Run the processor within the handler timeout."""
        settings = self._settings
        work = asyncio.create_task(self._processor(envelope, delivery))
        try:
            done, _ = await asyncio.wait({work}, timeout=settings.worker_handler_timeout_seconds)
            if done:
                return work.result()
            # Asked at the deadline: cancelling waits for the connection, which can
            # take longer than a short outage, and the database would answer again.
            if not await database_answers(self._sessions, settings.worker_probe_timeout_seconds):
                raise DatabaseUnavailableError
            raise TimeoutError
        finally:
            if not work.done():
                work.cancel()
                await asyncio.gather(work, return_exceptions=True)

    async def _dead_letter(
        self, delivery: Delivery, reason: str, context: dict[str, str] | None = None
    ) -> None:
        await self._bus.dead_letter(delivery, reason)
        self._count("dead_letter")
        trace.get_current_span().set_attribute("hawkxdr.outcome", "dead_letter")
        log.error(
            "message_dead_lettered",
            reason=reason,
            attempt=delivery.attempt,
            **(context or {}),
        )
