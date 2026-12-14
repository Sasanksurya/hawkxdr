"""Outages of Postgres or Redis cost messages no attempts and fill no dead-letter queue."""

import asyncio
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from sqlalchemy.exc import DBAPIError
from testcontainers.core.container import DockerContainer

from hawkxdr.core.db.engine import SessionFactory, create_engine, create_session_factory
from hawkxdr.core.settings import DatabaseSettings
from hawkxdr.event_bus import BusUnavailableError, Delivery
from hawkxdr.event_bus.redis_streams import RedisStreamBus
from hawkxdr.workers import HandlerContext
from hawkxdr.workers.outage import is_outage
from tests.conftest import Postgres, Tenant, make_tenant, postgres_server
from tests.pipeline import (
    Pipeline,
    counting_registry,
    empty_outbox,
    eventually,
    processed,
    send_events,
)

# Three attempts a few tens of milliseconds apart: the retry window is well under a
# second, and abandoned messages are taken over after one second.
SHORT_RETRIES = {
    "worker_max_attempts": 3,
    "worker_retry_base_seconds": 0.02,
    "worker_retry_max_seconds": 0.05,
    "worker_handler_timeout_seconds": 0.5,
    "worker_claim_idle_seconds": 1.0,
    "worker_outage_backoff_base_seconds": 0.05,
    "worker_outage_backoff_max_seconds": 0.2,
    "worker_probe_timeout_seconds": 0.3,
    "redis_timeout_seconds": 0.5,
}
OUTAGE_SECONDS = 6


@pytest.fixture
def stoppable_postgres() -> Iterator[tuple[Postgres, DockerContainer]]:
    with postgres_server() as server:
        yield server


@pytest.fixture
async def pipeline(postgres: Postgres, redis_url: str, tmp_path: Path, tenant: Tenant) -> Pipeline:
    await empty_outbox(postgres)
    return Pipeline(postgres, redis_url, f"test:{uuid4().hex}", tmp_path / "heartbeat")


async def test_database_outage_longer_than_the_retry_window_dead_letters_nothing(
    stoppable_postgres: tuple[Postgres, DockerContainer], redis_url: str, tmp_path: Path
) -> None:
    postgres, container = stoppable_postgres
    pipeline = Pipeline(postgres, redis_url, f"test:{uuid4().hex}", tmp_path / "heartbeat")
    engine = create_engine(DatabaseSettings(database_url=postgres.app_url))
    factory = create_session_factory(engine)
    server = container.get_wrapped_container()
    try:
        tenant = await make_tenant(factory)
        await empty_outbox(postgres)
        ids = await send_events(pipeline.api(), tenant, 8)
        async with pipeline.relay() as relay:
            assert await relay.publish_batch() == 8
        await engine.dispose()

        seen: Counter[UUID] = Counter()
        server.pause()
        # The second worker starts idle and must not burn the first one's attempts.
        async with (
            pipeline.running_worker(counting_registry(seen), worker_concurrency=4, **SHORT_RETRIES),
            pipeline.running_worker(counting_registry(seen), worker_concurrency=4, **SHORT_RETRIES),
            pipeline.bus() as bus,
        ):
            await asyncio.sleep(OUTAGE_SECONDS)
            assert await bus.list_dead_letters(10) == []
            assert await bus.backlog() == 8
            server.unpause()

            async def done() -> bool:
                return await bus.backlog() == 0

            await eventually(done, 40)
            assert await bus.list_dead_letters(10) == []
        assert sorted(await processed(factory, tenant, ids)) == sorted(ids)
        assert seen == Counter(ids)
    finally:
        server.reload()
        if server.status == "paused":
            server.unpause()
        await engine.dispose()


async def test_database_dying_under_a_handler_is_not_an_attempt(
    stoppable_postgres: tuple[Postgres, DockerContainer], redis_url: str, tmp_path: Path
) -> None:
    postgres, container = stoppable_postgres
    pipeline = Pipeline(postgres, redis_url, f"test:{uuid4().hex}", tmp_path / "heartbeat")
    engine = create_engine(DatabaseSettings(database_url=postgres.app_url))
    factory = create_session_factory(engine)
    server = container.get_wrapped_container()
    paused = asyncio.Event()

    async def lose_the_database(context: HandlerContext) -> None:
        if not paused.is_set():
            server.pause()
            paused.set()
            await asyncio.sleep(600)

    try:
        tenant = await make_tenant(factory)
        await empty_outbox(postgres)
        ids = await send_events(pipeline.api(), tenant)
        async with pipeline.relay() as relay:
            await relay.publish_batch()
        await engine.dispose()
        settings = {**SHORT_RETRIES, "worker_max_attempts": 1}
        registry = counting_registry(Counter(), lose_the_database)
        async with pipeline.running_worker(registry, **settings), pipeline.bus() as bus:
            await paused.wait()
            await asyncio.sleep(2)
            server.unpause()

            async def done() -> bool:
                return await bus.backlog() == 0

            await eventually(done, 40)
            assert await bus.list_dead_letters(10) == []
        assert await processed(factory, tenant, ids) == ids
    finally:
        server.reload()
        if server.status == "paused":
            server.unpause()
        await engine.dispose()


async def test_failed_acknowledgements_are_not_attempts(
    pipeline: Pipeline,
    factory: SessionFactory,
    tenant: Tenant,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ack = RedisStreamBus.ack
    failures = 0

    async def flaky_ack(bus: RedisStreamBus, delivery: Delivery) -> None:
        nonlocal failures
        if failures < 6:
            failures += 1
            raise BusUnavailableError("down")
        await ack(bus, delivery)

    monkeypatch.setattr(RedisStreamBus, "ack", flaky_ack)
    seen: Counter[UUID] = Counter()
    ids = await send_events(pipeline.api(), tenant)
    async with (
        pipeline.running_relay(),
        pipeline.running_worker(counting_registry(seen), **SHORT_RETRIES),
        pipeline.bus() as bus,
    ):

        async def done() -> bool:
            return failures == 6 and await bus.backlog() == 0

        await eventually(done)
        assert await bus.list_dead_letters(10) == []
    assert seen == Counter(ids)


async def test_held_messages_keep_their_delivery_count(pipeline: Pipeline, tenant: Tenant) -> None:
    await send_events(pipeline.api(), tenant)
    async with pipeline.relay() as relay:
        await relay.publish_batch()
    async with pipeline.bus() as bus:
        [delivery] = await bus.consume("a", 1, 0.01)
        for _ in range(5):
            await asyncio.sleep(0.05)
            await bus.hold("a", [delivery])
        # Held just now, so nobody else takes it.
        assert await bus.reclaim("b", 0.04, 1) == []
        await asyncio.sleep(0.05)
        [taken] = await bus.reclaim("b", 0.04, 1)
        assert taken.attempt == 2


@pytest.mark.parametrize(
    ("sqlstate", "outage"),
    [("08006", True), ("57P01", True), ("53300", True), ("23505", False), ("22P02", False)],
)
async def test_only_server_errors_are_outages_while_the_database_answers(
    factory: SessionFactory, sqlstate: str, outage: bool
) -> None:
    class Original(Exception):
        pass

    Original.sqlstate = sqlstate  # type: ignore[attr-defined]
    error = DBAPIError("SELECT 1", {}, Original())
    assert await is_outage(error, factory, 2) is outage
    # A handler's own network trouble is its failure, not the platform's.
    assert await is_outage(ConnectionError(), factory, 2) is False
