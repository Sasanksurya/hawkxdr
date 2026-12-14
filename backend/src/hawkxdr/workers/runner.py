"""The consume loop: bounded concurrency, retries, dead letters and graceful stop."""

import asyncio
import os
import secrets
import socket
import time

import structlog
from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from hawkxdr.core.backoff import backoff_delay
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.process import heartbeat, pause
from hawkxdr.core.settings import WorkerSettings
from hawkxdr.event_bus import BusUnavailableError, Delivery, Envelope, EventBus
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
    ) -> None:
        """Consume from ``bus`` under a name unique to this instance."""
        self._settings = settings
        self._bus = bus
        self._sessions = sessions
        self._registry = registry
        self.name = f"{socket.gethostname()}-{os.getpid()}-{secrets.token_hex(3)}"
        self._tasks: set[asyncio.Task[None]] = set()
        self._next_reclaim = 0.0

    async def run(self, stop: asyncio.Event) -> None:
        """Consume until ``stop`` is set, then finish the work in flight.

        Work still running after the shutdown timeout is cancelled and stays
        pending, so another worker reclaims it.
        """
        failures = 0
        try:
            while not stop.is_set():
                heartbeat(self._settings.heartbeat_file)
                free = self._settings.worker_concurrency - len(self._tasks)
                if free <= 0:
                    await asyncio.wait(self._tasks, timeout=1, return_when=asyncio.FIRST_COMPLETED)
                    continue
                try:
                    deliveries = await self._next(free)
                except BusUnavailableError as error:
                    failures += 1
                    log.warning("worker_bus_unavailable", error=str(error), failures=failures)
                    await pause(stop, backoff_delay(failures, 0.5, 30))
                    continue
                failures = 0
                for delivery in deliveries:
                    task = asyncio.create_task(self._handle(delivery))
                    self._tasks.add(task)
                    task.add_done_callback(self._tasks.discard)
        finally:
            await self._drain()

    async def _next(self, free: int) -> list[Delivery]:
        idle = self._settings.worker_claim_idle_seconds
        if time.monotonic() >= self._next_reclaim:
            await self._bus.ensure_group()
            claimed = await self._bus.reclaim(self.name, idle, free)
            if claimed:
                log.warning("messages_reclaimed", count=len(claimed))
                return claimed
            self._next_reclaim = time.monotonic() + min(idle / 2, _RECLAIM_INTERVAL_SECONDS)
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
            await self._bus.leave(self.name)
        except BusUnavailableError:
            log.warning("worker_leave_failed")

    async def _handle(self, delivery: Delivery) -> None:
        try:
            await self._attempt(delivery)
        except BusUnavailableError as error:
            # Still pending, so it will be reclaimed.
            log.warning("message_left_pending", error=str(error))
        except Exception:
            log.exception("message_handling_failed")

    async def _attempt(self, delivery: Delivery) -> None:
        settings = self._settings
        try:
            envelope = Envelope.model_validate_json(delivery.body)
        except ValidationError as error:
            fields = sorted({".".join(map(str, item["loc"])) for item in error.errors()})
            await self._dead_letter(delivery, f"invalid envelope: {', '.join(fields)}")
            return
        context = {"message_id": str(envelope.message_id), "org_id": str(envelope.org_id)}
        if delivery.attempt > settings.worker_max_attempts:
            # It keeps taking its consumer down before an outcome is recorded.
            await self._dead_letter(delivery, "attempt limit exceeded without an outcome", context)
            return
        try:
            async with asyncio.timeout(settings.worker_handler_timeout_seconds):
                new = await process(self._sessions, self._registry, envelope)
        except PermanentError as error:
            await self._dead_letter(delivery, _reason(error), context)
        except Exception as error:
            if delivery.attempt >= settings.worker_max_attempts:
                await self._dead_letter(delivery, _reason(error), context)
                return
            delay = backoff_delay(
                delivery.attempt,
                settings.worker_retry_base_seconds,
                settings.worker_retry_max_seconds,
            )
            await self._bus.retry(delivery, delay)
            log.warning(
                "message_retry_scheduled",
                error=type(error).__name__,
                attempt=delivery.attempt,
                delay_seconds=round(delay, 3),
                **context,
            )
        else:
            await self._bus.ack(delivery)
            log.debug("message_processed", duplicate=not new, **context)

    async def _dead_letter(
        self, delivery: Delivery, reason: str, context: dict[str, str] | None = None
    ) -> None:
        await self._bus.dead_letter(delivery, reason)
        log.error(
            "message_dead_lettered",
            reason=reason,
            attempt=delivery.attempt,
            **(context or {}),
        )
