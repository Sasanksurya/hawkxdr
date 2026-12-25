"""Run the investigator process: ``python -m hawkxdr.investigator`` or ``hawkxdr-investigator``."""

import asyncio

import structlog

from hawkxdr.alerts.pseudonyms import Pseudonymizer
from hawkxdr.core import metrics, tracing
from hawkxdr.core.db.engine import create_engine, create_session_factory
from hawkxdr.core.logging import configure_logging
from hawkxdr.core.metric_catalogue import CONSUMER_MESSAGES, INVESTIGATOR_SKIPPED
from hawkxdr.core.process import stop_on_signals
from hawkxdr.core.settings import InvestigatorWorkerSettings
from hawkxdr.event_bus import create_bus
from hawkxdr.investigator.http_providers import ConfigurationError, build_provider
from hawkxdr.investigator.processor import InvestigatorProcessor
from hawkxdr.workers.registry import HandlerRegistry
from hawkxdr.workers.runner import Worker

log = structlog.get_logger(__name__)


async def serve(settings: InvestigatorWorkerSettings) -> None:
    """Consume incident messages until SIGINT or SIGTERM, then drain and close pools."""
    stop = stop_on_signals()
    # Built first: a missing or invalid key stops the process before it reads anything.
    provider = build_provider(settings)
    engine = create_engine(settings)
    # Incidents from before the process existed are not investigated: each would be a model
    # call, and an organization has to be switched on first.
    bus = create_bus(
        settings,
        block_seconds=settings.worker_block_seconds,
        group=settings.investigator_consumer_group,
        new_messages_only=True,
    )
    sessions = create_session_factory(engine)
    processor = InvestigatorProcessor(
        settings, sessions, provider, Pseudonymizer(settings.master_key)
    )
    worker = Worker(settings, bus, sessions, HandlerRegistry(), processor, kind="investigator")
    log.info(
        "investigator_started",
        consumer=worker.name,
        provider=provider.name,
        model=provider.version,
    )
    try:
        await worker.run(stop)
    finally:
        await bus.close()
        await engine.dispose()
        tracing.flush()
        log.info("investigator_stopped", consumer=worker.name)


def main() -> None:
    """Load settings and run."""
    settings = InvestigatorWorkerSettings()
    configure_logging(settings.log_level)
    tracing.configure("hawkxdr-investigator")
    metrics.zero(CONSUMER_MESSAGES, consumer="investigator")
    metrics.zero(INVESTIGATOR_SKIPPED)
    try:
        asyncio.run(serve(settings))
    except ConfigurationError as error:
        # Names a variable or setting, never a value.
        log.error("investigator_configuration_error", problem=str(error))
        raise SystemExit(2) from None


if __name__ == "__main__":
    main()
