"""Connection pools owned by one API process. They hold no application state."""

from dataclasses import dataclass
from typing import cast

from fastapi import FastAPI
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncEngine

from hawkxdr.core.crypto import SecretBox
from hawkxdr.core.db.engine import SessionFactory, create_engine, create_session_factory
from hawkxdr.core.settings import ApiSettings
from hawkxdr.event_bus import EventBus, create_bus
from hawkxdr.event_bus.backpressure import BacklogGate


@dataclass(frozen=True, slots=True)
class Resources:
    """Settings and pools shared by request handlers."""

    settings: ApiSettings
    engine: AsyncEngine
    redis: Redis
    sessions: SessionFactory
    secret_box: SecretBox
    bus: EventBus
    backlog_gate: BacklogGate

    @classmethod
    def create(cls, settings: ApiSettings) -> "Resources":
        """Build the pools. Connections are opened lazily on first use."""
        engine = create_engine(settings)
        bus = create_bus(settings)
        return cls(
            settings=settings,
            engine=engine,
            redis=Redis.from_url(str(settings.redis_url)),
            sessions=create_session_factory(engine),
            secret_box=SecretBox(settings.master_key, settings.hawkxdr_master_key_version),
            bus=bus,
            backlog_gate=BacklogGate(
                bus, settings.backlog_intake_limit, settings.backlog_cache_seconds
            ),
        )

    async def close(self) -> None:
        """Close the pools."""
        try:
            await self.bus.close()
            await self.redis.aclose()
        finally:
            await self.engine.dispose()


def get_resources(app: FastAPI) -> Resources:
    """Return the resources created by the application lifespan."""
    return cast(Resources, app.state.resources)
