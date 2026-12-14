"""A cheap, briefly cached answer to "is the bus too far behind?"."""

import time

from hawkxdr.event_bus.base import EventBus


class BacklogGate:
    """Compare the bus backlog with a limit, asking the bus at most once per ``ttl``."""

    def __init__(self, bus: EventBus, limit: int, ttl_seconds: float) -> None:
        """Gate at ``limit`` messages."""
        self._bus = bus
        self._limit = limit
        self._ttl = ttl_seconds
        self._checked_at = float("-inf")
        self._overloaded = False

    async def overloaded(self) -> bool:
        """Raise ``BusUnavailableError`` if a fresh reading is needed and unavailable."""
        now = time.monotonic()
        if now - self._checked_at >= self._ttl:
            self._overloaded = await self._bus.backlog() >= self._limit
            self._checked_at = now
        return self._overloaded
