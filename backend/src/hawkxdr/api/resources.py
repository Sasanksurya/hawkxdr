"""Connection pools owned by one API process. They hold no application state."""

from dataclasses import dataclass
from typing import cast

from fastapi import FastAPI
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncEngine

from hawkxdr.alerts.sender import Sender
from hawkxdr.alerts.ssrf import Transport
from hawkxdr.approvals.tokens import TokenHasher
from hawkxdr.core import tracing
from hawkxdr.core.crypto import SecretBox
from hawkxdr.core.db.engine import SessionFactory, create_engine, create_session_factory
from hawkxdr.core.db.outbox import unpublished_count
from hawkxdr.core.settings import ApiSettings
from hawkxdr.event_bus import EventBus, create_bus
from hawkxdr.event_bus.backpressure import BacklogGate
from hawkxdr.executor.service import Executor
from hawkxdr.executor.verify import LiveEnforcement
from hawkxdr.guard.opa import OpaPolicyEngine
from hawkxdr.guard.service import Guard
from hawkxdr.guard.settings import CachedTenantSettings
from hawkxdr.tenants import guard_settings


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
    outbox_gate: BacklogGate
    guard: Guard
    token_hasher: TokenHasher
    executor: Executor

    @classmethod
    def create(cls, settings: ApiSettings) -> "Resources":
        """Build the pools. Connections are opened lazily on first use."""
        engine = create_engine(settings)
        bus = create_bus(settings)
        sessions = create_session_factory(engine)
        redis = Redis.from_url(str(settings.redis_url))
        tracing.instrument_redis(redis)
        secret_box = SecretBox(settings.master_key, settings.hawkxdr_master_key_version)
        guard = Guard(
            OpaPolicyEngine(str(settings.opa_url), settings.opa_timeout_seconds),
            CachedTenantSettings(
                lambda org_id: guard_settings.load(sessions, org_id),
                settings.guard_settings_cache_seconds,
            ),
            sessions,
            settings.guard_max_content_bytes,
        )
        token_hasher = TokenHasher(settings.master_key)
        return cls(
            settings=settings,
            engine=engine,
            redis=redis,
            sessions=sessions,
            secret_box=secret_box,
            bus=bus,
            backlog_gate=BacklogGate(
                bus.backlog, settings.backlog_intake_limit, settings.backlog_cache_seconds
            ),
            outbox_gate=BacklogGate(
                lambda: unpublished_count(sessions, settings.outbox_intake_limit),
                settings.outbox_intake_limit,
                settings.backlog_cache_seconds,
            ),
            guard=guard,
            token_hasher=token_hasher,
            executor=Executor(
                settings,
                sessions,
                token_hasher,
                LiveEnforcement(sessions, guard),
                secret_box,
                Sender(
                    Transport(
                        allow_insecure=settings.alerts_allow_insecure_destinations,
                        connect_timeout=settings.alerts_connect_timeout_seconds,
                        total_timeout=settings.alerts_total_timeout_seconds,
                        max_response_bytes=settings.alerts_response_max_bytes,
                    )
                ),
            ),
        )

    async def close(self) -> None:
        """Close the pools."""
        try:
            await self.guard.close()
            await self.bus.close()
            await self.redis.aclose()
        finally:
            await self.engine.dispose()


def get_resources(app: FastAPI) -> Resources:
    """Return the resources created by the application lifespan."""
    return cast(Resources, app.state.resources)
