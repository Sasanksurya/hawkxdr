"""Run the outbox relay: ``python -m hawkxdr.event_bus`` or ``hawkxdr-relay``."""

import asyncio

import structlog

from hawkxdr.core import metrics, tracing
from hawkxdr.core.db.engine import create_engine, create_session_factory
from hawkxdr.core.logging import configure_logging
from hawkxdr.core.metric_catalogue import RELAY_MESSAGES
from hawkxdr.core.process import stop_on_signals
from hawkxdr.core.settings import RelaySettings
from hawkxdr.event_bus import create_bus
from hawkxdr.event_bus.backlog_metrics import report_backlog
from hawkxdr.event_bus.relay import Relay

log = structlog.get_logger(__name__)


async def serve(settings: RelaySettings) -> None:
    """Relay until SIGINT or SIGTERM, then finish the current batch and close pools."""
    stop = stop_on_signals()
    engine = create_engine(settings)
    bus = create_bus(settings)
    sessions = create_session_factory(engine)
    # Its own task, so the numbers keep coming while the relay is paused or backing off.
    consumers = {
        "worker": bus,
        "alerts": create_bus(settings, group=settings.alerts_consumer_group),
        "investigator": create_bus(settings, group=settings.investigator_consumer_group),
    }
    sampler = (
        asyncio.create_task(report_backlog(stop, sessions, consumers))
        if metrics.enabled()
        else None
    )
    log.info("relay_started")
    try:
        await Relay(settings, bus, sessions).run(stop)
    finally:
        if sampler is not None:
            sampler.cancel()
            await asyncio.gather(sampler, return_exceptions=True)
        for name in ("alerts", "investigator"):
            await consumers[name].close()
        await bus.close()
        await engine.dispose()
        tracing.flush()
        log.info("relay_stopped")


def main() -> None:
    """Load settings and run."""
    settings = RelaySettings()
    configure_logging(settings.log_level)
    tracing.configure("hawkxdr-relay")
    metrics.zero(RELAY_MESSAGES)
    asyncio.run(serve(settings))


if __name__ == "__main__":
    main()
