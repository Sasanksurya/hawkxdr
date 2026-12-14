"""Connection pools owned by one API process. They hold no application state."""

from dataclasses import dataclass
from typing import cast

from fastapi import FastAPI
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncEngine

from hawkxdr.core.db.engine import create_engine
from hawkxdr.core.settings import ApiSettings


@dataclass(frozen=True, slots=True)
class Resources:
    """Settings and pools shared by request handlers."""

    settings: ApiSettings
    engine: AsyncEngine
    redis: Redis

    @classmethod
    def create(cls, settings: ApiSettings) -> "Resources":
        """Build the pools. Connections are opened lazily on first use."""
        return cls(
            settings=settings,
            engine=create_engine(settings),
            redis=Redis.from_url(str(settings.redis_url)),
        )

    async def close(self) -> None:
        """Close both pools."""
        try:
            await self.redis.aclose()
        finally:
            await self.engine.dispose()


def get_resources(app: FastAPI) -> Resources:
    """Return the resources created by the application lifespan."""
    return cast(Resources, app.state.resources)
