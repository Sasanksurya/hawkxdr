"""Helpers that run the real pipeline: signed intake, relay, bus and workers."""

import asyncio
import json
from collections import Counter
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import create_async_engine

from hawkxdr.core.db.engine import SessionFactory, create_engine, create_session_factory
from hawkxdr.core.db.models import Event, EventProcessing, OutboxMessage
from hawkxdr.core.db.session import tenant_session
from hawkxdr.core.settings import ApiSettings, DatabaseSettings, RelaySettings, WorkerSettings
from hawkxdr.event_bus import EventBus, create_bus
from hawkxdr.event_bus.relay import Relay
from hawkxdr.workers import HandlerContext, HandlerRegistry
from hawkxdr.workers.runner import Worker
from hawkxdr_sdk import Signer
from tests.conftest import MASTER_KEY, Postgres, Tenant, client_for


@dataclass(frozen=True)
class Pipeline:
    """Settings for one test's pipeline. Its stream is used by no other test."""

    postgres: Postgres
    redis_url: str
    stream: str
    heartbeat: Path
    # Only guard checks call OPA; tests of those pass the running server.
    opa_url: str = "http://127.0.0.1:1"

    def _bus_values(self) -> dict[str, Any]:
        return {"redis_url": self.redis_url, "event_stream": self.stream}

    def api(self, **changes: Any) -> ApiSettings:
        values = {
            "database_url": self.postgres.app_url,
            "hawkxdr_master_key": MASTER_KEY,
            "opa_url": self.opa_url,
            **self._bus_values(),
            **changes,
        }
        return ApiSettings(**values)

    def relay_settings(self, **changes: Any) -> RelaySettings:
        values = {
            "database_url": self.postgres.relay_url,
            "relay_poll_interval_seconds": 0.02,
            "relay_backoff_base_seconds": 0.05,
            "relay_backoff_max_seconds": 0.2,
            # Timed on the test's own event loop, which other work can stall for over a
            # second. A test of an outage passes its own, shorter value.
            "redis_timeout_seconds": 5.0,
            "heartbeat_file": self.heartbeat,
            **self._bus_values(),
            **changes,
        }
        return RelaySettings(**values)

    def worker_values(self, **changes: Any) -> dict[str, Any]:
        return {
            "database_url": self.postgres.app_url,
            "worker_block_seconds": 0.02,
            "worker_retry_base_seconds": 0.2,
            "worker_handler_timeout_seconds": 5.0,
            "worker_claim_idle_seconds": 30.0,
            "heartbeat_file": self.heartbeat,
            **self._bus_values(),
            **changes,
        }

    @asynccontextmanager
    async def bus(self) -> AsyncIterator[EventBus]:
        bus = create_bus(self.relay_settings())
        try:
            await bus.ensure_group()
            yield bus
        finally:
            await bus.close()

    @asynccontextmanager
    async def relay(self, **changes: Any) -> AsyncIterator[Relay]:
        """Yield a relay that is not running, so a test can call its methods."""
        settings = self.relay_settings(**changes)
        engine = create_engine(settings)
        bus = create_bus(settings)
        try:
            yield Relay(settings, bus, create_session_factory(engine))
        finally:
            await bus.close()
            await engine.dispose()

    @asynccontextmanager
    async def running_relay(self, **changes: Any) -> AsyncIterator[None]:
        async with self.relay(**changes) as relay, running(relay.run):
            yield

    @asynccontextmanager
    async def running_worker(
        self, registry: HandlerRegistry | None = None, **changes: Any
    ) -> AsyncIterator[Worker]:
        settings = WorkerSettings(**self.worker_values(**changes))
        engine = create_engine(settings)
        bus = create_bus(settings, block_seconds=settings.worker_block_seconds)
        worker = Worker(
            settings, bus, create_session_factory(engine), registry or HandlerRegistry()
        )
        try:
            async with running(worker.run):
                yield worker
        finally:
            await bus.close()
            await engine.dispose()


@asynccontextmanager
async def running(run: Callable[[asyncio.Event], Awaitable[None]]) -> AsyncIterator[None]:
    """Run a main loop in the background and stop it cleanly on exit."""
    stop = asyncio.Event()

    async def loop() -> None:
        await run(stop)

    task = asyncio.create_task(loop())
    try:
        yield
    finally:
        stop.set()
        async with asyncio.timeout(15):
            await task


def counting_registry(
    seen: Counter[UUID], action: Callable[[HandlerContext], Awaitable[None]] | None = None
) -> HandlerRegistry:
    """Return a registry whose handler counts calls per event, then runs ``action``."""
    registry = HandlerRegistry()

    @registry.register("count")
    async def count(context: HandlerContext) -> None:
        seen[context.event.id] += 1
        if action:
            await action(context)

    return registry


async def send_events(settings: ApiSettings, tenant: Tenant, count: int = 1) -> list[UUID]:
    """Send signed events through the API and return their row IDs."""
    signer = Signer(tenant.key.raw, tenant.secret.key_id, tenant.secret.raw)
    ids = [uuid4().hex for _ in range(count)]
    body = json.dumps(
        {
            "events": [
                {
                    "event_id": event_id,
                    "type": "ai.tool_call",
                    "occurred_at": datetime.now(UTC).isoformat(),
                    "actor": {"type": "agent", "id": "agent-1"},
                }
                for event_id in ids
            ]
        }
    ).encode()
    async with client_for(settings) as client:
        response = await client.post(
            "/v1/events", content=body, headers=signer.headers("POST", "/v1/events", body)
        )
    assert response.status_code == 202, response.text
    engine = create_engine(DatabaseSettings(database_url=settings.database_url))
    try:
        async with tenant_session(create_session_factory(engine), tenant.org_id) as session:
            found = await session.scalars(select(Event.id).where(Event.event_id.in_(ids)))
            return list(found)
    finally:
        await engine.dispose()


async def processed(factory: SessionFactory, tenant: Tenant, ids: list[UUID]) -> list[UUID]:
    """Return the IDs among ``ids`` that have a processing record, one per record."""
    async with tenant_session(factory, tenant.org_id) as session:
        found = await session.scalars(
            select(EventProcessing.event_row_id).where(EventProcessing.event_row_id.in_(ids))
        )
        return list(found)


async def outbox(factory: SessionFactory, tenant: Tenant) -> list[OutboxMessage]:
    async with tenant_session(factory, tenant.org_id) as session:
        return list(await session.scalars(select(OutboxMessage)))


async def empty_outbox(postgres: Postgres) -> None:
    """Remove rows left by other tests: the relay reads every tenant's."""
    engine = create_async_engine(postgres.superuser_url)
    try:
        async with engine.begin() as connection:
            await connection.execute(text("DELETE FROM outbox"))
    finally:
        await engine.dispose()


async def eventually(check: Callable[[], Awaitable[bool]], timeout_seconds: float = 20) -> None:
    async with asyncio.timeout(timeout_seconds):
        while not await check():  # noqa: ASYNC110 - the state is in another system
            await asyncio.sleep(0.02)
