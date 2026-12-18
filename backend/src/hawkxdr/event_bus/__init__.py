"""The event bus. Only this package knows which broker is behind it."""

from redis.asyncio import Redis

from hawkxdr.core import tracing
from hawkxdr.core.settings import EventBusSettings
from hawkxdr.event_bus.base import BusUnavailableError, DeadLetter, Delivery, EventBus
from hawkxdr.event_bus.envelope import Envelope
from hawkxdr.event_bus.redis_streams import RedisStreamBus

__all__ = [
    "BusUnavailableError",
    "DeadLetter",
    "Delivery",
    "Envelope",
    "EventBus",
    "create_bus",
]


def create_bus(
    settings: EventBusSettings,
    *,
    block_seconds: float = 0,
    group: str | None = None,
    new_messages_only: bool = False,
) -> EventBus:
    """Build the configured bus. ``block_seconds`` is the longest a read may wait.

    ``group`` replaces the configured consumer group, for a second kind of consumer.
    ``new_messages_only`` makes a group that does not exist yet skip the history.
    """
    client = Redis.from_url(
        str(settings.redis_url),
        socket_timeout=settings.redis_timeout_seconds + block_seconds,
        socket_connect_timeout=settings.redis_timeout_seconds,
    )
    tracing.instrument_redis(client)
    return RedisStreamBus(
        client,
        stream=settings.event_stream,
        group=group or settings.event_consumer_group,
        maxlen=settings.event_stream_maxlen,
        new_messages_only=new_messages_only,
    )
