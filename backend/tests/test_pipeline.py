"""Intake to processing, end to end, including the failures it must survive."""

import asyncio
import itertools
import os
import signal
import sys
from collections import Counter
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from redis.asyncio import Redis
from testcontainers.core.container import DockerContainer
from testcontainers.core.wait_strategies import LogMessageWaitStrategy

from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import OutboxMessage
from hawkxdr.core.db.session import tenant_session
from hawkxdr.event_bus import BusUnavailableError, Envelope
from hawkxdr.event_bus.relay import Relay
from hawkxdr.workers import HandlerContext
from tests.conftest import BACKEND, Postgres, Tenant
from tests.pipeline import (
    Pipeline,
    counting_registry,
    empty_outbox,
    eventually,
    outbox,
    processed,
    send_events,
)


@pytest.fixture
async def pipeline(
    postgres: Postgres, redis_url: str, tmp_path: Path, tenant: Tenant, other_tenant: Tenant
) -> Pipeline:
    # After the tenant fixtures, which leave placeholder rows in the outbox.
    await empty_outbox(postgres)
    return Pipeline(postgres, redis_url, f"test:{uuid4().hex}", tmp_path / "heartbeat")


async def assert_processed_once(
    factory: SessionFactory, tenant: Tenant, ids: list[UUID], pipeline: Pipeline
) -> None:
    async def done() -> bool:
        async with pipeline.bus() as bus:
            return await bus.backlog() == 0 and len(await processed(factory, tenant, ids)) > 0

    await eventually(done)
    assert sorted(await processed(factory, tenant, ids)) == sorted(ids)


async def test_signed_event_is_processed_once(
    pipeline: Pipeline, factory: SessionFactory, tenant: Tenant
) -> None:
    seen: Counter[UUID] = Counter()
    ids = await send_events(pipeline.api(), tenant, 3)
    async with pipeline.running_relay(), pipeline.running_worker(counting_registry(seen)):
        await assert_processed_once(factory, tenant, ids, pipeline)
    assert seen == Counter(ids)
    assert all(row.published_at is not None for row in await outbox(factory, tenant))
    assert pipeline.heartbeat.exists()


async def test_two_relays_and_two_workers_process_each_event_once(
    pipeline: Pipeline, factory: SessionFactory, tenant: Tenant, other_tenant: Tenant
) -> None:
    first: Counter[UUID] = Counter()
    second: Counter[UUID] = Counter()

    async def slow(context: HandlerContext) -> None:
        await asyncio.sleep(0.01)

    ids = await send_events(pipeline.api(), tenant, 60)
    others = await send_events(pipeline.api(), other_tenant, 60)
    async with (
        pipeline.running_relay(relay_batch_size=10),
        pipeline.running_relay(relay_batch_size=10),
        pipeline.running_worker(counting_registry(first, slow), worker_concurrency=4),
        pipeline.running_worker(counting_registry(second, slow), worker_concurrency=4),
    ):
        await assert_processed_once(factory, tenant, ids, pipeline)
        await assert_processed_once(factory, other_tenant, others, pipeline)
    assert first + second == Counter(ids + others)
    assert first
    assert second


@asynccontextmanager
async def worker_process(
    pipeline: Pipeline, sleep_seconds: float, **changes: Any
) -> AsyncIterator[asyncio.subprocess.Process]:
    """Start a worker process and wait until its handler is running."""
    environment = {
        **os.environ,
        **{key.upper(): str(value) for key, value in pipeline.worker_values(**changes).items()},
        "HANDLER_SLEEP_SECONDS": str(sleep_seconds),
        "PYTHONPATH": str(BACKEND),
    }
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "tests.worker_process",
        cwd=BACKEND,
        env=environment,
        stdout=asyncio.subprocess.PIPE,
    )
    try:
        assert process.stdout is not None
        async with asyncio.timeout(30):
            assert await process.stdout.readline() == b"started\n"
        yield process
    finally:
        if process.returncode is None:
            process.kill()
        await process.wait()


async def test_message_of_a_killed_worker_is_processed_by_another(
    pipeline: Pipeline, factory: SessionFactory, tenant: Tenant
) -> None:
    ids = await send_events(pipeline.api(), tenant)
    async with pipeline.relay() as relay:
        await relay.publish_batch()
    async with worker_process(pipeline, 600, worker_handler_timeout_seconds=900,
                              worker_claim_idle_seconds=1000) as process:  # fmt: skip
        process.kill()
        await process.wait()
    assert await processed(factory, tenant, ids) == []

    seen: Counter[UUID] = Counter()
    async with pipeline.running_worker(
        counting_registry(seen),
        worker_handler_timeout_seconds=0.5,
        worker_claim_idle_seconds=1.0,
    ):
        await assert_processed_once(factory, tenant, ids, pipeline)
    assert seen == Counter(ids)


async def test_sigterm_finishes_work_in_flight(
    pipeline: Pipeline, factory: SessionFactory, tenant: Tenant
) -> None:
    ids = await send_events(pipeline.api(), tenant)
    async with pipeline.relay() as relay:
        await relay.publish_batch()
    async with worker_process(pipeline, 1.0) as process:
        process.send_signal(signal.SIGTERM)
        async with asyncio.timeout(15):
            await process.wait()
        assert process.returncode == 0
    assert await processed(factory, tenant, ids) == ids
    async with pipeline.bus() as bus:
        assert await bus.backlog() == 0


async def test_work_over_the_shutdown_timeout_stays_pending(
    pipeline: Pipeline, factory: SessionFactory, tenant: Tenant
) -> None:
    started = asyncio.Event()

    async def hang(context: HandlerContext) -> None:
        started.set()
        await asyncio.sleep(600)

    ids = await send_events(pipeline.api(), tenant)
    async with pipeline.relay() as relay:
        await relay.publish_batch()
    async with pipeline.running_worker(
        counting_registry(Counter(), hang), shutdown_timeout_seconds=0.2
    ):
        async with asyncio.timeout(10):
            await started.wait()
    assert await processed(factory, tenant, ids) == []
    async with pipeline.bus() as bus:
        assert await bus.backlog() == 1


async def test_relay_crash_before_marking_duplicates_the_message_not_the_work(
    pipeline: Pipeline, factory: SessionFactory, tenant: Tenant, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Crash(Exception):
        pass

    publish = Relay._publish

    async def publish_then_crash(relay: Relay, rows: Sequence[OutboxMessage]) -> None:
        await publish(relay, rows)
        raise Crash

    ids = await send_events(pipeline.api(), tenant)
    async with pipeline.relay() as relay:
        with monkeypatch.context() as patch:
            patch.setattr(Relay, "_publish", publish_then_crash)
            with pytest.raises(Crash):
                await relay.publish_batch()
        assert [row.published_at for row in await outbox(factory, tenant)] == [None]
        assert await relay.publish_batch() == 1
    async with pipeline.bus() as bus:
        assert await bus.backlog() == 2

    seen: Counter[UUID] = Counter()
    async with pipeline.running_worker(counting_registry(seen)):
        await assert_processed_once(factory, tenant, ids, pipeline)
    assert seen == Counter(ids)


@pytest.fixture
def stoppable_redis() -> Any:
    """Yield a Redis of its own, which the test can freeze."""
    container = (
        DockerContainer("redis:7")
        .with_exposed_ports(6379)
        .waiting_for(LogMessageWaitStrategy("Ready to accept connections"))
    )
    with container:
        yield container


async def test_nothing_is_lost_while_redis_is_down(
    pipeline: Pipeline, factory: SessionFactory, tenant: Tenant, stoppable_redis: DockerContainer
) -> None:
    url = (
        f"redis://{stoppable_redis.get_container_host_ip()}:"
        f"{stoppable_redis.get_exposed_port(6379)}/0"
    )
    broken = Pipeline(pipeline.postgres, url, pipeline.stream, pipeline.heartbeat)
    # Intake needs Redis for nonces, so it keeps using the healthy one.
    ids = await send_events(pipeline.api(), tenant, 5)
    server = stoppable_redis.get_wrapped_container()
    server.pause()
    try:
        async with broken.running_relay():
            await asyncio.sleep(2)
            assert [row.published_at for row in await outbox(factory, tenant)] == [None] * 5
            server.unpause()

            async def published() -> bool:
                return all(row.published_at for row in await outbox(factory, tenant))

            await eventually(published)
            async with broken.running_worker():
                await assert_processed_once(factory, tenant, ids, broken)
    finally:
        server.reload()
        if server.status == "paused":
            server.unpause()


async def test_failed_publish_keeps_rows_and_counts_the_attempt(
    pipeline: Pipeline, factory: SessionFactory, tenant: Tenant, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def unavailable(relay: Relay, rows: Sequence[OutboxMessage]) -> None:
        raise BusUnavailableError("down")

    await send_events(pipeline.api(), tenant)
    monkeypatch.setattr(Relay, "_publish", unavailable)
    async with pipeline.relay() as relay:
        with pytest.raises(BusUnavailableError):
            await relay.publish_batch()
    assert [(r.published_at, r.attempts) for r in await outbox(factory, tenant)] == [(None, 1)]


async def test_unpublishable_row_is_dead_lettered_without_blocking_others(
    pipeline: Pipeline, factory: SessionFactory, tenant: Tenant
) -> None:
    async with tenant_session(factory, tenant.org_id) as session:
        session.add(OutboxMessage(org_id=tenant.org_id, topic="events.received", payload={}))
    await send_events(pipeline.api(), tenant)
    async with pipeline.relay() as relay:
        assert await relay.publish_batch() == 2
    assert all(row.published_at for row in await outbox(factory, tenant))
    async with pipeline.bus() as bus:
        assert await bus.backlog() == 1
        assert [letter.reason for letter in await bus.list_dead_letters(10)] == [
            "invalid outbox row"
        ]


async def test_retention_deletes_only_old_published_rows(
    pipeline: Pipeline, factory: SessionFactory, tenant: Tenant
) -> None:
    await send_events(pipeline.api(), tenant, 3)
    async with pipeline.relay(relay_batch_size=2) as relay:
        assert await relay.publish_batch() == 2
        assert await relay.delete_expired() == 0
    async with pipeline.relay(relay_batch_size=1, outbox_retention_seconds=0) as relay:
        assert await relay.delete_expired() == 2
    assert [row.published_at for row in await outbox(factory, tenant)] == [None]


async def test_transient_failure_is_retried_with_growing_delays(
    pipeline: Pipeline, factory: SessionFactory, tenant: Tenant
) -> None:
    calls: list[float] = []

    async def fail_three_times(context: HandlerContext) -> None:
        calls.append(asyncio.get_running_loop().time())
        if len(calls) <= 3:
            raise ConnectionError("try again")

    ids = await send_events(pipeline.api(), tenant)
    registry = counting_registry(Counter(), fail_three_times)
    async with pipeline.running_relay(), pipeline.running_worker(registry):
        await assert_processed_once(factory, tenant, ids, pipeline)
    gaps = [later - earlier for earlier, later in itertools.pairwise(calls)]
    # Jittered between half and all of 0.2, 0.4 and 0.8 seconds.
    assert [gap >= floor for gap, floor in zip(gaps, (0.1, 0.2, 0.4), strict=True)] == [True] * 3
    async with pipeline.bus() as bus:
        assert await bus.list_dead_letters(10) == []


async def test_permanent_failure_is_dead_lettered_after_the_attempt_limit(
    pipeline: Pipeline, factory: SessionFactory, tenant: Tenant
) -> None:
    async def fail(context: HandlerContext) -> None:
        raise ValueError("cannot handle this")

    seen: Counter[UUID] = Counter()
    ids = await send_events(pipeline.api(), tenant)
    async with (
        pipeline.running_relay(),
        pipeline.running_worker(
            counting_registry(seen, fail), worker_max_attempts=3, worker_retry_base_seconds=0.02
        ),
        pipeline.bus() as bus,
    ):

        async def dead() -> bool:
            return bool(await bus.list_dead_letters(10))

        await eventually(dead)
        [letter] = await bus.list_dead_letters(10)
        assert (letter.attempts, letter.reason) == (3, "ValueError: cannot handle this")
        assert await bus.backlog() == 0
    assert seen == Counter({ids[0]: 3})
    assert await processed(factory, tenant, ids) == []


async def test_slow_handler_times_out_and_is_retried(
    pipeline: Pipeline, factory: SessionFactory, tenant: Tenant
) -> None:
    seen: Counter[UUID] = Counter()

    async def slow_once(context: HandlerContext) -> None:
        if seen[context.event.id] == 1:
            await asyncio.sleep(600)

    ids = await send_events(pipeline.api(), tenant)
    registry = counting_registry(seen, slow_once)
    async with (
        pipeline.running_relay(),
        pipeline.running_worker(registry, worker_handler_timeout_seconds=0.3),
    ):
        await assert_processed_once(factory, tenant, ids, pipeline)
    assert seen == Counter({ids[0]: 2})


async def test_missing_event_and_poison_go_straight_to_the_dead_letters(
    pipeline: Pipeline, tenant: Tenant
) -> None:
    missing = Envelope(
        message_id=uuid4(),
        org_id=tenant.org_id,
        app_id=tenant.app_id,
        event_row_id=uuid4(),
        received_at="2026-01-01T00:00:00Z",
        type="ai.tool_call",
    )
    redis = Redis.from_url(pipeline.redis_url)
    async with pipeline.bus() as bus:
        await redis.xadd(pipeline.stream, {"body": b"\xff not json"})
        await redis.xadd(pipeline.stream, {"unexpected": "field"})
        await bus.publish([missing])
        async with pipeline.running_worker():

            async def dead() -> bool:
                return len(await bus.list_dead_letters(10)) == 3

            await eventually(dead)
        letters = await bus.list_dead_letters(10)
        assert {letter.attempts for letter in letters} == {1}
        assert sorted(letter.reason.split(":")[0] for letter in letters) == [
            "PermanentError",
            "invalid envelope",
            "invalid envelope",
        ]
        assert await bus.backlog() == 0
    await redis.aclose()
