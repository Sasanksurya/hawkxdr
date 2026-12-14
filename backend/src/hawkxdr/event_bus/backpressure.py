"""A cheap, briefly cached answer to "is processing too far behind?"."""

import time
from collections.abc import Awaitable, Callable


class BacklogGate:
    """Compare a backlog with a limit, reading it at most once per ``ttl``."""

    def __init__(self, read: Callable[[], Awaitable[int]], limit: int, ttl_seconds: float) -> None:
        """Gate at ``limit`` messages of the backlog that ``read`` returns."""
        self._read = read
        self._limit = limit
        self._ttl = ttl_seconds
        self._checked_at = float("-inf")
        self._overloaded = False

    async def overloaded(self) -> bool:
        """Let the reader's error through if a fresh reading is needed and unavailable."""
        now = time.monotonic()
        if now - self._checked_at >= self._ttl:
            self._overloaded = await self._read() >= self._limit
            self._checked_at = now
        return self._overloaded
