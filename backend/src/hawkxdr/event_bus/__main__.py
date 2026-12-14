"""Run the outbox relay: ``python -m hawkxdr.event_bus`` or ``hawkxdr-relay``."""

import asyncio

import structlog

from hawkxdr.core import tracing
from hawkxdr.core.db.engine import create_engine, create_session_factory
from hawkxdr.core.logging import configure_logging
from hawkxdr.core.process import stop_on_signals
from hawkxdr.core.settings import RelaySettings
from hawkxdr.event_bus import create_bus
from hawkxdr.event_bus.relay import Relay

log = structlog.get_logger(__name__)


async def serve(settings: RelaySettings) -> None:
    """Relay until SIGINT or SIGTERM, then finish the current batch and close pools."""
    stop = stop_on_signals()
    engine = create_engine(settings)
    bus = create_bus(settings)
    log.info("relay_started")
    try:
        await Relay(settings, bus, create_session_factory(engine)).run(stop)
    finally:
        await bus.close()
        await engine.dispose()
        tracing.flush()
        log.info("relay_stopped")


def main() -> None:
    """Load settings and run."""
    settings = RelaySettings()
    configure_logging(settings.log_level)
    tracing.configure("hawkxdr-relay")
    asyncio.run(serve(settings))


if __name__ == "__main__":
    main()
