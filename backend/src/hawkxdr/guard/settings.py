"""Tenant guard settings, cached in this process for a short time.

A change is seen on the first check after the cached entry expires, so it takes at
most the TTL to apply. Nothing stale is served: if a reload fails, so does the check.
"""

import asyncio
import time
from collections.abc import Awaitable, Callable
from uuid import UUID

from hawkxdr.guard.base import FailMode, TenantGuardSettings


class CachedTenantSettings:
    """The ``TenantSettingsResolver`` used by the API."""

    def __init__(
        self,
        load: Callable[[UUID], Awaitable[TenantGuardSettings]],
        ttl_seconds: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Read settings with ``load`` and keep each answer for ``ttl_seconds``."""
        self._load = load
        self._ttl = ttl_seconds
        self._clock = clock
        # One entry per organization that has made an authenticated check.
        self._entries: dict[UUID, tuple[float, TenantGuardSettings]] = {}
        self._locks: dict[UUID, asyncio.Lock] = {}

    async def settings(self, org_id: UUID) -> TenantGuardSettings:
        """Return the organization's settings, reading them only when expired."""
        if (cached := self._fresh(org_id)) is not None:
            return cached
        # Concurrent checks of one organization share a single read.
        async with self._locks.setdefault(org_id, asyncio.Lock()):
            if (cached := self._fresh(org_id)) is not None:
                return cached
            # Aged from before the read, so a slow read cannot stretch the delay.
            expires = self._clock() + self._ttl
            loaded = await self._load(org_id)
            self._entries[org_id] = (expires, loaded)
            return loaded

    async def fail_mode(self, org_id: UUID, app_id: UUID) -> FailMode:
        """Return the organization's fail mode. There are no per-application overrides."""
        return (await self.settings(org_id)).fail_mode

    def _fresh(self, org_id: UUID) -> TenantGuardSettings | None:
        entry = self._entries.get(org_id)
        if entry is None or self._clock() >= entry[0]:
            return None
        return entry[1]
