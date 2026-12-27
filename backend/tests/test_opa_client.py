"""The OPA client when OPA is late: it must keep its limit, and must recover.

A fake OPA decides when each answer leaves. ``stall`` reproduces what a busy process does: the
answers arrive, and the event loop then stands still past the limit. Where in the client's work
the timeout lands depends on how many steps the loop makes first, so the tests try each of them.
"""

import asyncio
import json
import time
from collections import Counter
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from typing import Any
from uuid import UUID, uuid4

import pytest
from opentelemetry.sdk.metrics.export import InMemoryMetricReader
from sqlalchemy import func, select

from hawkxdr.core import metrics, tracing
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import GuardDecisionRecord
from hawkxdr.core.db.session import tenant_session
from hawkxdr.core.metric_catalogue import GUARD_DECISIONS
from hawkxdr.core.settings import ApiSettings
from hawkxdr.guard import opa
from hawkxdr.guard.base import (
    Action,
    Decision,
    FailMode,
    PolicyEngineError,
    TenantGuardSettings,
)
from hawkxdr.guard.opa import OpaPolicyEngine
from hawkxdr.guard.service import CheckInput, Guard
from hawkxdr.mcp_gateway.scan import Scanner
from hawkxdr.tenants import guard_settings
from tests.conftest import Tenant, client_for, make_tenant
from tests.test_guard import record, send, with_guard_key, with_settings

LIMIT = 0.05
ALLOW: dict[str, Any] = {"action": "allow", "matches": []}
BLOCK: dict[str, Any] = {
    "action": "block",
    "matches": [{"rule_id": "fake.rule", "severity": "high", "reason": "fake", "tags": []}],
}
DOCUMENT: dict[str, Any] = {"stage": "input", "content": "hello"}
# A pool holds 100 connections. Each round lost this many before the fix, at one of the steps.
GROUP = 5
STEPS = (0, 1, 2, 3)
ROUNDS = 100 // GROUP + 5


class FakeOpa:
    """Answers at once, after ``delay``, never (``hang``), or in groups before a stall."""

    def __init__(self) -> None:
        """Start healthy."""
        self.url = ""
        self.result = ALLOW
        self.delay = 0.0
        self.hang = False
        self.stall_after: int | None = None
        self.connections = 0
        self.open = 0
        self.running = 0
        self.answered = 0
        self._waiting: list[tuple[asyncio.StreamWriter, bytes]] = []

    def healthy(self) -> None:
        """Answer everything at once from now on."""
        self.delay, self.hang, self.stall_after = 0.0, False, None

    def reply(self, head: bytes) -> tuple[bytes, dict[str, Any]]:
        """Return the status line and body for the request that starts with ``head``."""
        return b"200 OK", {"result": self.result}

    def _answer(self, writer: asyncio.StreamWriter, head: bytes) -> None:
        status, answer = self.reply(head)
        body = json.dumps(answer).encode()
        writer.write(b"HTTP/1.1 %s\r\nContent-Length: %d\r\n\r\n" % (status, len(body)) + body)
        self.answered += 1

    def _stall(self, steps: int) -> None:
        if steps:
            asyncio.get_running_loop().call_soon(self._stall, steps - 1)
        else:
            time.sleep(LIMIT * 1.2)

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Serve one connection until the client closes it."""
        self.connections += 1
        self.open += 1
        try:
            while True:
                head = (await reader.readuntil(b"\r\n\r\n")).lower()
                length = int(head.split(b"content-length: ")[1].split(b"\r\n")[0])
                await reader.readexactly(length)
                if self.stall_after is not None:
                    self._waiting.append((writer, head))
                    if len(self._waiting) == GROUP:
                        for waiting in self._waiting:
                            self._answer(*waiting)
                        self._waiting.clear()
                        self._stall(self.stall_after)
                    continue
                self.running += 1
                try:
                    if self.hang:
                        # Until the client goes away.
                        await reader.read(1)
                        return
                    await asyncio.sleep(self.delay)
                finally:
                    self.running -= 1
                self._answer(writer, head)
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            self.open -= 1
            writer.close()


@pytest.fixture
async def fake() -> AsyncIterator[FakeOpa]:
    server_side = FakeOpa()
    server = await asyncio.start_server(server_side.serve, "127.0.0.1", 0, backlog=500)
    server_side.url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    yield server_side
    server.close()


@asynccontextmanager
async def engine_for(fake: FakeOpa, limit: float = LIMIT) -> AsyncIterator[OpaPolicyEngine]:
    engine = OpaPolicyEngine(fake.url, limit)
    try:
        yield engine
    finally:
        await engine.close()


async def ask(engine: OpaPolicyEngine) -> str:
    try:
        return (await engine.evaluate(DOCUMENT)).action.value
    except PolicyEngineError as error:
        return str(error)


async def until(condition: Any, seconds: float = 3.0) -> None:
    async with asyncio.timeout(seconds):
        while not condition():  # noqa: ASYNC110 - it watches the fake server, not a task
            await asyncio.sleep(0.01)


class Modes:
    """Fixed tenant settings, so that a guard needs no database to decide."""

    def __init__(self, fail_mode: FailMode = FailMode.CLOSED) -> None:
        """Use ``fail_mode`` for every tenant."""
        self.modes = TenantGuardSettings(fail_mode=fail_mode)

    async def settings(self, org_id: UUID) -> TenantGuardSettings:
        return self.modes

    async def fail_mode(self, org_id: UUID, app_id: UUID) -> FailMode:
        return self.modes.fail_mode


@pytest.fixture
async def tenant(factory: SessionFactory) -> Tenant:
    return await with_guard_key(factory, await make_tenant(factory))


@pytest.fixture
def reader() -> Iterator[InMemoryMetricReader]:
    tracing.shutdown()
    memory = InMemoryMetricReader()
    metrics.start("test", reader=memory)
    yield memory
    tracing.shutdown()


def decisions_counted(reader: InMemoryMetricReader) -> Counter[tuple[str, str]]:
    found: Counter[tuple[str, str]] = Counter()
    data = reader.get_metrics_data()
    for resource in data.resource_metrics if data else []:
        for scope in resource.scope_metrics:
            for metric in scope.metrics:
                if metric.name == GUARD_DECISIONS.name:
                    for point in metric.data.data_points:
                        labels = dict(point.attributes or {})
                        value = int(getattr(point, "value", 0))
                        if value:
                            found[str(labels["action"]), str(labels["outcome"])] += value
    return found


# --- recovery: each of these fails on a client that cancels a late call from outside ---


async def test_the_guard_works_again_after_many_late_answers(
    fake: FakeOpa, factory: SessionFactory
) -> None:
    """The guard's own path: at the limit, over and over, then a healthy OPA."""
    async with engine_for(fake) as engine:
        guard = Guard(engine, Modes(), factory, 32_768)
        ids, content = (uuid4(), uuid4()), CheckInput(stage="input", content="hello")

        async def check() -> tuple[str, bool]:
            verdict, _ = await guard.evaluate(*ids, content)
            return verdict.action.value, verdict.engine_error

        late = 0
        for steps in STEPS:
            fake.stall_after = steps
            for _ in range(ROUNDS):
                answers = await asyncio.gather(*(check() for _ in range(GROUP)))
                late += answers.count(("block", True))
        assert late >= ROUNDS * GROUP
        fake.healthy()
        await asyncio.sleep(LIMIT)
        before = fake.connections
        assert [await check() for _ in range(30)] == [("allow", False)] * 30
        assert fake.connections - before <= 1, "connections are no longer reused"


async def test_the_gateway_works_again_after_its_own_time_runs_out(
    fake: FakeOpa, factory: SessionFactory, tenant: Tenant
) -> None:
    """The gateway's result check cancels the pieces that are late, whatever the engine's limit."""
    async with engine_for(fake, limit=2.0) as engine:
        guard = Guard(engine, Modes(), factory, 32_768, surface="mcp_gateway")
        pieces = [f"piece {number}" for number in range(GROUP)]
        whole = CheckInput(stage="tool_call", content="".join(pieces), tool_name="fake__echo")

        async def check(seconds: float) -> tuple[Action, bool]:
            _, verdict = await guard.check_result(
                tenant.org_id,
                tenant.app_id,
                whole,
                pieces,
                truncated=False,
                concurrency=GROUP,
                timeout_seconds=seconds,
            )
            return verdict.action, verdict.engine_error

        for steps in STEPS:
            fake.stall_after = steps
            for _ in range(ROUNDS):
                await check(LIMIT)
        fake.healthy()
        before = fake.connections
        assert [await check(2.0) for _ in range(5)] == [(Action.ALLOW, False)] * 5
        assert fake.connections - before <= GROUP, "connections are no longer reused"


async def test_the_gateways_tool_scan_works_again(fake: FakeOpa) -> None:
    async with engine_for(fake) as engine:
        scanner = Scanner(engine)
        for steps in STEPS:
            fake.stall_after = steps
            for _ in range(ROUNDS):
                await asyncio.gather(*(scanner.scan("Echoes text.", {}) for _ in range(GROUP)))
        fake.healthy()
        await asyncio.sleep(LIMIT)
        results = [await scanner.scan("Echoes text.", {}) for _ in range(10)]
        assert not any(result.failed for result in results)


async def test_recovers_after_opa_hung(fake: FakeOpa) -> None:
    async with engine_for(fake) as engine:
        fake.hang = True
        for _ in range(3):
            answers = await asyncio.gather(*(ask(engine) for _ in range(120)))
            assert "allow" not in answers
        fake.healthy()
        await asyncio.sleep(opa.LATE_SECONDS + LIMIT + 0.2)
        assert [await ask(engine) for _ in range(20)] == ["allow"] * 20
        assert fake.open <= 1


# --- the limit, and what a late answer may do ---


async def test_the_answer_comes_at_the_limit(fake: FakeOpa) -> None:
    async with engine_for(fake, limit=0.1) as engine:
        fake.delay = 0.5
        started = time.monotonic()
        assert await ask(engine) == "TimeoutError"
        assert 0.09 <= time.monotonic() - started < 0.3


async def test_an_answer_read_after_the_limit_is_not_used(fake: FakeOpa) -> None:
    """Also when the loop stood still, so that answer and limit are seen together."""
    async with engine_for(fake) as engine:
        for steps in STEPS:
            fake.stall_after = steps
            started = time.monotonic()
            answers = await asyncio.gather(*(ask(engine) for _ in range(GROUP)))
            elapsed = time.monotonic() - started
            # Whatever finished before the stall may count; nothing after it may.
            assert elapsed >= LIMIT
            assert set(answers) <= {"allow", "TimeoutError"}
            if steps == 0:
                assert answers == ["TimeoutError"] * GROUP


@pytest.mark.parametrize(
    ("fail_mode", "late_result", "action"),
    [(FailMode.CLOSED, ALLOW, "block"), (FailMode.OPEN, BLOCK, "allow")],
)
async def test_a_late_answer_changes_no_decision_record_or_metric(
    fake: FakeOpa,
    api_settings: ApiSettings,
    factory: SessionFactory,
    tenant: Tenant,
    reader: InMemoryMetricReader,
    fail_mode: FailMode,
    late_result: dict[str, Any],
    action: str,
) -> None:
    await guard_settings.change(factory, tenant.org_id, "test", fail_mode=fail_mode)
    fake.result, fake.delay = late_result, 0.4
    settings = with_settings(api_settings, opa_url=fake.url, opa_timeout_seconds=0.1)

    async def count() -> int:
        async with tenant_session(factory, tenant.org_id) as session:
            return int(await session.scalar(select(func.count(GuardDecisionRecord.id))) or 0)

    async with client_for(settings) as client:
        status, result = await send(client, tenant)
        assert status == 200
        assert (result["action"], result["engine_error"], result["matches"]) == (action, True, [])
        assert fake.answered == 0
        row = await record(factory, tenant, result["decision_id"])
        first = {column.name: getattr(row, column.name) for column in row.__table__.columns}
        rows, counted = await count(), decisions_counted(reader)
        assert counted == {(action, "engine_error"): 1}

        await until(lambda: fake.answered == 1)
        await asyncio.sleep(0.1)
        row = await record(factory, tenant, result["decision_id"])
        after = {column.name: getattr(row, column.name) for column in row.__table__.columns}
        assert after == first
        assert await count() == rows
        assert decisions_counted(reader) == counted
        # The late answer is not kept for the next check either.
        fake.healthy()
        fake.result = ALLOW if late_result is BLOCK else BLOCK
        _, following = await send(client, tenant)
        assert (following["action"], following["engine_error"]) == (fake.result["action"], False)


# --- bounds ---


async def test_late_calls_are_bounded_in_number_and_time(fake: FakeOpa) -> None:
    async with engine_for(fake) as engine:
        fake.hang = True
        started = time.monotonic()
        answers = await asyncio.gather(*(ask(engine) for _ in range(80)))
        assert answers == ["TimeoutError"] * 80
        # The rest were told to stop. Those left reach the server in the next moment, if not yet.
        await until(lambda: fake.running == opa.MAX_LATE_CALLS, seconds=0.5)
        await asyncio.sleep(0.1)
        assert fake.running == opa.MAX_LATE_CALLS

        # At the bound, OPA is not asked and nobody waits.
        served = fake.connections
        asked = time.monotonic()
        assert [await ask(engine) for _ in range(50)] == ["TooManyLateCalls"] * 50
        assert time.monotonic() - asked < LIMIT
        assert (fake.connections, fake.running) == (served, opa.MAX_LATE_CALLS)

        await until(lambda: fake.running == 0)
        assert time.monotonic() - started < opa.LATE_SECONDS + LIMIT + 0.5
        fake.healthy()
        assert await ask(engine) == "allow"


@pytest.mark.parametrize(
    ("fail_mode", "action"), [(FailMode.CLOSED, Action.BLOCK), (FailMode.OPEN, Action.ALLOW)]
)
async def test_at_the_bound_the_fail_mode_decides_at_once(
    fake: FakeOpa, factory: SessionFactory, tenant: Tenant, fail_mode: FailMode, action: Action
) -> None:
    async with engine_for(fake) as engine:
        guard = Guard(engine, Modes(fail_mode), factory, 32_768)
        fake.hang = True
        await asyncio.gather(*(ask(engine) for _ in range(opa.MAX_LATE_CALLS + 5)))
        content = CheckInput(stage="input", content="hello")
        started = time.monotonic()
        verdict, _ = await guard.evaluate(tenant.org_id, tenant.app_id, content)
        assert time.monotonic() - started < LIMIT
        assert (verdict.action, verdict.engine_error) == (action, True)
        # It is still a decision like any other: recorded, as an engine error.
        decision_id, _ = await guard.check(tenant.org_id, tenant.app_id, content)
        row = await record(factory, tenant, str(decision_id))
        assert (row.action, row.engine_error) == (action.value, True)


async def test_a_cancelled_caller_leaves_a_bounded_call_behind(fake: FakeOpa) -> None:
    async with engine_for(fake, limit=5.0) as engine:
        fake.hang = True
        callers = [asyncio.create_task(ask(engine)) for _ in range(40)]
        await until(lambda: fake.running == 40)
        for caller in callers:
            caller.cancel()
        assert all(
            isinstance(result, asyncio.CancelledError)
            for result in await asyncio.gather(*callers, return_exceptions=True)
        )
        await until(lambda: fake.running <= opa.MAX_LATE_CALLS, seconds=0.5)
        fake.healthy()
        await until(lambda: fake.running == 0, seconds=opa.LATE_SECONDS + 1)
        assert await ask(engine) == "allow"


# --- shutdown ---


async def test_closing_ends_every_call_and_connection(
    fake: FakeOpa, caplog: pytest.LogCaptureFixture
) -> None:
    others = asyncio.all_tasks()
    engine = OpaPolicyEngine(fake.url, LIMIT)
    assert await ask(engine) == "allow"
    fake.hang = True
    await asyncio.gather(*(ask(engine) for _ in range(30)))
    assert fake.running
    waiting = asyncio.create_task(ask(engine))
    slow = OpaPolicyEngine(fake.url, 5.0)
    in_time = asyncio.create_task(ask(slow))
    await asyncio.sleep(0.01)

    started = time.monotonic()
    await asyncio.gather(engine.close(), slow.close())
    assert time.monotonic() - started < 0.5
    assert await waiting == "TooManyLateCalls"
    assert await in_time not in ("allow", "block")
    await until(lambda: fake.open == 0)

    def left() -> set[asyncio.Task[Any]]:
        # What the fake server runs is not the client's.
        return {
            task for task in asyncio.all_tasks() - others if "FakeOpa" not in repr(task.get_coro())
        }

    await until(lambda: not left())
    assert await ask(engine) == "Closed"
    await engine.close()
    assert not [entry for entry in caplog.records if entry.name == "asyncio"]


async def test_an_answer_in_time_is_used(fake: FakeOpa) -> None:
    async with engine_for(fake, limit=1.0) as engine:
        fake.result, fake.delay = BLOCK, 0.05
        decision = await engine.evaluate(DOCUMENT)
        assert decision == Decision.model_validate(BLOCK)
