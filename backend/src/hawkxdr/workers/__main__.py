"""Run a worker: ``python -m hawkxdr.workers`` or ``hawkxdr-worker``."""

import asyncio

import structlog

from hawkxdr.core import metrics, tracing
from hawkxdr.core.db.engine import create_engine, create_session_factory
from hawkxdr.core.logging import configure_logging
from hawkxdr.core.metric_catalogue import CONSUMER_MESSAGES
from hawkxdr.core.process import stop_on_signals
from hawkxdr.core.settings import WorkerSettings
from hawkxdr.event_bus import create_bus
from hawkxdr.workers.registry import registry
from hawkxdr.workers.runner import Worker

log = structlog.get_logger(__name__)


async def serve(settings: WorkerSettings) -> None:
    """Consume until SIGINT or SIGTERM, then drain and close pools."""
    stop = stop_on_signals()
    engine = create_engine(settings)
    bus = create_bus(settings, block_seconds=settings.worker_block_seconds)
    worker = Worker(settings, bus, create_session_factory(engine), registry)
    log.info("worker_started", consumer=worker.name)
    try:
        await worker.run(stop)
    finally:
        await bus.close()
        await engine.dispose()
        tracing.flush()
        log.info("worker_stopped", consumer=worker.name)


def main() -> None:
    """Load settings and run."""
    settings = WorkerSettings()
    configure_logging(settings.log_level)
    tracing.configure("hawkxdr-worker")
    metrics.zero(CONSUMER_MESSAGES, consumer="worker")
    asyncio.run(serve(settings))


if __name__ == "__main__":
    main()
