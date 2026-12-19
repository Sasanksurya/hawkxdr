"""Fixed-window counters in Redis, for the operator API.

One atomic script per hit. If Redis cannot answer, the caller is told (and answers 503): a limit
that cannot be checked is not skipped.
"""

import asyncio
from dataclasses import dataclass

from redis.asyncio import Redis
from redis.exceptions import RedisError

_HIT = """
local n = redis.call('INCR', KEYS[1])
if n == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return {n, redis.call('TTL', KEYS[1])}
"""
WINDOW_SECONDS = 60


class RateLimitUnavailable(Exception):
    """The counter store did not answer."""


@dataclass(frozen=True, slots=True)
class Hit:
    """The count in the current window and the seconds until it resets."""

    count: int
    retry_after: int


class RateLimiter:
    """Counts events per key and window."""

    def __init__(self, redis: Redis, timeout_seconds: float) -> None:
        """Use ``redis``, giving up on a command after ``timeout_seconds``."""
        self._redis = redis
        self._timeout = timeout_seconds

    async def hit(self, key: str) -> Hit:
        """Count one event under ``key``."""
        try:
            async with asyncio.timeout(self._timeout):
                count, ttl = await self._redis.eval(_HIT, 1, key, WINDOW_SECONDS)
        except (RedisError, OSError, TimeoutError) as error:
            raise RateLimitUnavailable from error
        return Hit(int(count), max(int(ttl), 1))

    async def count(self, key: str) -> Hit:
        """Read the count under ``key`` without adding to it."""
        try:
            async with asyncio.timeout(self._timeout):
                value = await self._redis.get(key)
                ttl = await self._redis.ttl(key) if value is not None else 0
        except (RedisError, OSError, TimeoutError) as error:
            raise RateLimitUnavailable from error
        return Hit(0 if value is None else int(value), max(int(ttl), 1))
