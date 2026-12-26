"""Run the alerts process: ``python -m hawkxdr.alerts`` or ``hawkxdr-alerts``."""

import asyncio

import structlog

from hawkxdr.alerts.processor import AlertProcessor
from hawkxdr.alerts.pseudonyms import Pseudonymizer
from hawkxdr.alerts.sender import Sender
from hawkxdr.alerts.ssrf import Transport
from hawkxdr.core import metrics, tracing
from hawkxdr.core.crypto import SecretBox
from hawkxdr.core.db.engine import create_engine, create_session_factory
from hawkxdr.core.logging import configure_logging
from hawkxdr.core.metric_catalogue import ALERT_DELIVERIES, CONSUMER_MESSAGES
from hawkxdr.core.process import stop_on_signals
from hawkxdr.core.settings import AlertSendSettings, AlertSettings
from hawkxdr.event_bus import create_bus
from hawkxdr.workers.registry import HandlerRegistry
from hawkxdr.workers.runner import Worker

log = structlog.get_logger(__name__)


def transport_for(settings: AlertSendSettings) -> Transport:
    """Build the sender's transport from settings."""
    return Transport(
        allow_insecure=settings.alerts_allow_insecure_destinations,
        connect_timeout=settings.alerts_connect_timeout_seconds,
        total_timeout=settings.alerts_total_timeout_seconds,
        max_response_bytes=settings.alerts_response_max_bytes,
    )


async def serve(settings: AlertSettings) -> None:
    """Consume incident messages until SIGINT or SIGTERM, then drain and close pools."""
    stop = stop_on_signals()
    engine = create_engine(settings)
    # The first start does not read the stream's history: it holds nothing to alert on, since a
    # destination alerts only for incidents opened after it was added.
    bus = create_bus(
        settings,
        block_seconds=settings.worker_block_seconds,
        group=settings.alerts_consumer_group,
        new_messages_only=True,
    )
    sessions = create_session_factory(engine)
    processor = AlertProcessor(
        settings,
        sessions,
        SecretBox(settings.master_key, settings.hawkxdr_master_key_version),
        Sender(transport_for(settings)),
        Pseudonymizer(settings.master_key),
    )
    worker = Worker(settings, bus, sessions, HandlerRegistry(), processor, kind="alerts")
    log.info("alerts_started", consumer=worker.name)
    try:
        await worker.run(stop)
    finally:
        await bus.close()
        await engine.dispose()
        tracing.flush()
        log.info("alerts_stopped", consumer=worker.name)


def main() -> None:
    """Load settings and run."""
    settings = AlertSettings()
    configure_logging(settings.log_level)
    tracing.configure("hawkxdr-alerts")
    metrics.zero(CONSUMER_MESSAGES, consumer="alerts")
    metrics.zero(ALERT_DELIVERIES)
    asyncio.run(serve(settings))


if __name__ == "__main__":
    main()
