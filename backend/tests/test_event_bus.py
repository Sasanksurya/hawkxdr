"""The Redis bus itself, backpressure, the dead-letter CLI and configuration."""

import asyncio
import json
import os
import re
import sys
from collections import Counter
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError
from redis.asyncio import Redis

from hawkxdr.core.backoff import backoff_delay
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.outbox import unpublished_count
from hawkxdr.core.settings import RelaySettings, WorkerSettings
from hawkxdr.event_bus import Envelope, EventBus, create_bus
from hawkxdr.event_bus.backpressure import BacklogGate
from hawkxdr.workers import HandlerContext, HandlerRegistry
from hawkxdr_sdk import HawkXDRClient, HawkXDRError, Signer
from tests.conftest import BACKEND, Postgres, Tenant, client_for
from tests.pipeline import (
    Pipeline,
    counting_registry,
    empty_outbox,
    eventually,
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


@pytest.fixture
async def redis(redis_url: str) -> AsyncIterator[Redis]:
    client = Redis.from_url(redis_url)
    yield client
    await client.aclose()


@pytest.fixture
async def bus(pipeline: Pipeline) -> AsyncIterator[EventBus]:
    async with pipeline.bus() as bus:
        yield bus


def envelope() -> Envelope:
    return Envelope(
        message_id=uuid4(),
        org_id=uuid4(),
        app_id=uuid4(),
        event_row_id=uuid4(),
        received_at=datetime.now(UTC),
        type="ai.output",
    )


async def test_trimming_never_drops_unfinished_messages(pipeline: Pipeline, redis: Redis) -> None:
    async with pipeline.relay(
        event_stream_maxlen=200, backlog_relay_limit=199, backlog_intake_limit=1
    ) as relay:
        bus = relay._bus
        await bus.ensure_group()
        await bus.publish([envelope() for _ in range(600)])
        assert await redis.xlen(pipeline.stream) == 600  # nothing consumed, so nothing cut

        first = await bus.consume("a", 300, 0.01)
        for delivery in first[1:]:
            await bus.ack(delivery)
        await bus.publish([envelope()])
        assert await redis.xlen(pipeline.stream) == 601  # the oldest is still pending

        await bus.ack(first[0])
        await bus.publish([envelope()])
        assert await redis.xlen(pipeline.stream) <= 402  # consumed history is gone
        assert await bus.backlog() == 302
        assert len(await bus.consume("a", 1000, 0.01)) == 302


async def test_reclaim_counts_attempts_and_crash_loops_end_in_the_dead_letters(
    pipeline: Pipeline, bus: EventBus
) -> None:
    await bus.publish([envelope()])
    [delivery] = await bus.consume("crashes", 1, 0.01)
    assert delivery.attempt == 1
    assert await bus.reclaim("next", 60, 10) == []
    for attempt in (2, 3):
        [delivery] = await bus.reclaim(f"crashes-{attempt}", 0, 10)
        assert delivery.attempt == attempt
    seen: Counter[UUID] = Counter()
    async with pipeline.running_worker(
        counting_registry(seen),
        worker_max_attempts=3,
        worker_handler_timeout_seconds=0.1,
        worker_claim_idle_seconds=0.2,
    ):

        async def dead() -> bool:
            return bool(await bus.list_dead_letters(1))

        await eventually(dead)
    [letter] = await bus.list_dead_letters(1)
    assert (letter.attempts, letter.reason) == (4, "attempt limit exceeded without an outcome")
    assert not seen


async def test_lost_group_is_recreated(pipeline: Pipeline, bus: EventBus, redis: Redis) -> None:
    await redis.flushdb()
    assert await bus.consume("a", 1, 0.01) == []
    await bus.publish([envelope()])
    assert len(await bus.consume("a", 1, 0.01)) == 1


async def test_a_second_group_can_start_at_the_end_of_the_stream(
    pipeline: Pipeline, bus: EventBus
) -> None:
    await bus.publish([envelope(), envelope()])
    settings = pipeline.relay_settings()
    late = create_bus(settings, group="late", new_messages_only=True)
    full = create_bus(settings, group="full")
    try:
        await late.ensure_group()
        await full.ensure_group()
        await bus.publish([envelope()])
        assert len(await late.consume("a", 10, 0.01)) == 1
        assert len(await full.consume("a", 10, 0.01)) == 3
        # An existing group keeps its place.
        again = create_bus(settings, group="late", new_messages_only=True)
        try:
            await again.ensure_group()
            await bus.publish([envelope()])
            assert len(await again.consume("a", 10, 0.01)) == 1
        finally:
            await again.close()
    finally:
        await late.close()
        await full.close()


async def test_backlog_before_any_group_counts_every_message(pipeline: Pipeline) -> None:
    async with pipeline.relay() as relay:
        assert await relay._bus.backlog() == 0
        await relay._bus.publish([envelope(), envelope()])
        assert await relay._bus.backlog() == 2


async def test_backpressure_refuses_intake_and_pauses_the_relay(
    pipeline: Pipeline, bus: EventBus, tenant: Tenant, factory: SessionFactory
) -> None:
    limits = {"backlog_intake_limit": 2, "backlog_relay_limit": 2}
    settings = pipeline.api(backlog_cache_seconds=0, **limits)
    await send_events(settings, tenant)
    await bus.publish([envelope(), envelope()])

    async with pipeline.relay(**limits) as relay:
        assert await relay.publish_batch() == 0

    signer = Signer(tenant.key.raw, tenant.secret.key_id, tenant.secret.raw)
    body = b'{"events": []}'
    async with client_for(settings) as client:
        response = await client.post(
            "/v1/events", content=body, headers=signer.headers("POST", "/v1/events", body)
        )
        assert (response.status_code, response.headers["Retry-After"]) == (503, "5")
        # Unauthenticated callers learn nothing about load.
        assert (await client.post("/v1/events", content=body)).status_code == 401
        async with HawkXDRClient("http://test", signer, transport=client._transport) as sdk:
            with pytest.raises(HawkXDRError) as error:
                await sdk.send_events([])
            assert error.value.status_code == 503

    for delivery in await bus.consume("a", 10, 0.01):
        await bus.ack(delivery)
    assert len(await send_events(settings, tenant)) == 1


async def test_unpublished_outbox_rows_refuse_intake_while_the_relay_is_down(
    pipeline: Pipeline, tenant: Tenant, other_tenant: Tenant, factory: SessionFactory
) -> None:
    settings = pipeline.api(backlog_cache_seconds=0, outbox_intake_limit=3)
    # Rows of two tenants count together, though neither can see the other's.
    await send_events(settings, tenant, 2)
    await send_events(settings, other_tenant, 1)
    assert await unpublished_count(factory, 100) == 3
    assert await unpublished_count(factory, 2) == 2

    signer = Signer(tenant.key.raw, tenant.secret.key_id, tenant.secret.raw)
    async with (
        client_for(settings) as client,
        HawkXDRClient("http://test", signer, transport=client._transport) as sdk,
    ):
        with pytest.raises(HawkXDRError) as error:
            await sdk.send_events([])
        assert error.value.status_code == 503

    async with pipeline.relay() as relay:
        assert await relay.publish_batch() == 3
    assert await unpublished_count(factory, 100) == 0
    assert len(await send_events(settings, tenant)) == 1


async def test_outbox_count_is_cached_briefly(
    pipeline: Pipeline, tenant: Tenant, factory: SessionFactory
) -> None:
    gate = BacklogGate(lambda: unpublished_count(factory, 1), 1, 60)
    assert not await gate.overloaded()
    await send_events(pipeline.api(), tenant)
    assert not await gate.overloaded()
    assert await BacklogGate(lambda: unpublished_count(factory, 1), 1, 0).overloaded()


@dataclass(frozen=True)
class CliResult:
    """What the process returned."""

    exit_code: int
    stdout: str
    output: str


async def cli(pipeline: Pipeline, *args: str, answer: str = "") -> CliResult:
    """Run ``hawkxdr-admin`` as a process, so its logging stays apart from the worker's."""
    env = {**os.environ, "REDIS_URL": pipeline.redis_url, "EVENT_STREAM": pipeline.stream}
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        "from hawkxdr.tenants.cli import app; app()",
        *args,
        env=env,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    async with asyncio.timeout(30):
        out, err = await process.communicate(answer.encode())
    assert process.returncode is not None
    return CliResult(process.returncode, out.decode(), out.decode() + err.decode())


async def test_dead_letter_cli_lists_replays_and_purges(
    pipeline: Pipeline, factory: SessionFactory, tenant: Tenant, bus: EventBus
) -> None:
    broken = True

    async def fail_while_broken(context: HandlerContext) -> None:
        if broken:
            raise RuntimeError("bug")

    registry: HandlerRegistry = counting_registry(Counter(), fail_while_broken)
    ids = await send_events(pipeline.api(), tenant)
    async with pipeline.running_relay(), pipeline.running_worker(registry, worker_max_attempts=1):

        async def dead() -> bool:
            return bool(await bus.list_dead_letters(1))

        await eventually(dead)
        listed = await cli(pipeline, "dlq-list")
        record = json.loads(listed.stdout.splitlines()[-1])
        assert record["reason"] == "RuntimeError: bug"
        assert json.loads(record["body"])["org_id"] == str(tenant.org_id)

        broken = False
        replayed = await cli(pipeline, "dlq-replay", record["id"])
        assert replayed.exit_code == 0, replayed.output

        async def done() -> bool:
            return await processed(factory, tenant, ids) == ids

        await eventually(done)
    assert await bus.list_dead_letters(1) == []
    for unknown in (record["id"], "not-an-id"):
        result = await cli(pipeline, "dlq-replay", unknown)
        assert (result.exit_code, "not found" in result.output) == (1, True)

    await bus.reject(b"x", "test")
    declined = await cli(pipeline, "dlq-purge", answer="n\n")
    assert declined.exit_code == 1
    assert len(await bus.list_dead_letters(10)) == 1
    purged = await cli(pipeline, "dlq-purge", answer="y\n")
    assert "purged: 1" in purged.output
    assert await bus.list_dead_letters(10) == []


def test_only_the_event_bus_package_uses_redis_streams() -> None:
    stream_call = re.compile(
        r"\.x(add|read|readgroup|ack|autoclaim|claim|pending|trim|range|group)"
    )
    source = BACKEND / "src" / "hawkxdr"
    offenders = [
        path.relative_to(source).as_posix()
        for path in source.rglob("*.py")
        if path.parent.name != "event_bus" and stream_call.search(path.read_text())
    ]
    assert offenders == []


def test_unsafe_settings_are_refused() -> None:
    values = {"database_url": "postgresql+asyncpg://u:p@h/d", "redis_url": "redis://h"}
    with pytest.raises(ValidationError, match="BACKLOG_INTAKE_LIMIT"):
        RelaySettings(**values, event_stream_maxlen=10)  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match="WORKER_CLAIM_IDLE_SECONDS"):
        WorkerSettings(**values, worker_claim_idle_seconds=1)  # type: ignore[arg-type]
    with pytest.raises(ValidationError, match="WORKER_CONCURRENCY"):
        WorkerSettings(**values, worker_concurrency=16)  # type: ignore[arg-type]


def test_backoff_doubles_within_its_jitter_up_to_the_maximum() -> None:
    for attempt, ceiling in ((1, 1.0), (2, 2.0), (3, 4.0), (10, 5.0), (1000, 5.0)):
        assert ceiling / 2 <= backoff_delay(attempt, 1.0, 5.0) <= ceiling


def test_default_retries_outlast_a_few_minutes_of_outage() -> None:
    settings = WorkerSettings(database_url="postgresql+asyncpg://u:p@h/d", redis_url="redis://h")
    base, maximum = settings.worker_retry_base_seconds, settings.worker_retry_max_seconds
    ceilings = [
        min(maximum, base * 2 ** (attempt - 1))
        for attempt in range(1, settings.worker_max_attempts)
    ]
    # Jitter puts each wait between half its ceiling and the ceiling.
    assert sum(ceilings) / 2 >= 4 * 60
    assert sum(ceilings) <= 10 * 60


def test_handler_registry_filters_by_type_and_refuses_duplicates() -> None:
    registry = HandlerRegistry()

    @registry.register("logins", event_types=["auth.login"])
    async def logins(context: HandlerContext) -> None: ...

    @registry.register("all")
    async def everything(context: HandlerContext) -> None: ...

    assert registry.handlers_for("auth.login") == [logins, everything]
    assert registry.handlers_for("ai.output") == [everything]
    with pytest.raises(ValueError, match="already registered"):
        registry.register("all")(logins)
