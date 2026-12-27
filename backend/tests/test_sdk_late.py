"""The SDK's client when HawkXDR is late: it must keep its limit, and must recover.

The same fault as in ``test_opa_client``, which explains the stall, in a customer's application.
"""

import asyncio
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import httpx
import pytest

from hawkxdr_sdk import ClientFailMode, Event, HawkXDRClient, Signer
from hawkxdr_sdk.transport import LATE_SECONDS, MAX_LATE_CALLS
from tests.test_opa_client import GROUP, LIMIT, ROUNDS, STEPS, FakeOpa, until

FAIL_MODES: list[tuple[ClientFailMode, str]] = [("closed", "block"), ("open", "allow")]
SIGNER = Signer("key", "hsk_0000000000000000", "secret")


class FakeApi(FakeOpa):
    """The guard and event endpoints, as late as told."""

    action = "alert"

    def reply(self, head: bytes) -> tuple[bytes, dict[str, Any]]:
        if b"/v1/events" in head:
            return b"202 Accepted", {"results": [{"event_id": "e", "status": "accepted"}]}
        answer = {"decision_id": "d", "action": self.action, "matches": [], "engine_error": False}
        return b"200 OK", answer


@pytest.fixture
async def fake() -> AsyncIterator[FakeApi]:
    server_side = FakeApi()
    server = await asyncio.start_server(server_side.serve, "127.0.0.1", 0, backlog=500)
    server_side.url = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}"
    yield server_side
    server.close()


@asynccontextmanager
async def sdk(fake: FakeApi, **options: Any) -> AsyncIterator[HawkXDRClient]:
    options.setdefault("guard_timeout_seconds", LIMIT)
    async with HawkXDRClient(fake.url, SIGNER, **options) as client:
        yield client


async def ask(client: HawkXDRClient) -> tuple[str, str | None]:
    result = await client.guard.check("input", "hello")
    return result.action, result.client_failure


async def send(client: HawkXDRClient) -> str:
    event: Event = {
        "event_id": uuid4().hex,
        "type": "auth.login",
        "occurred_at": datetime.now(UTC).isoformat(),
        "actor": {"type": "user", "id": "u"},
    }
    [result] = await client.send_events([event])
    return result.status


async def many_late_answers(fake: FakeApi, client: HawkXDRClient) -> list[tuple[str, str | None]]:
    answers = []
    for steps in STEPS:
        fake.stall_after = steps
        for _ in range(ROUNDS):
            answers += await asyncio.gather(*(ask(client) for _ in range(GROUP)))
    fake.healthy()
    await asyncio.sleep(LIMIT)
    return answers


# --- recovery: these fail on a client that cancels a late call from outside ---


@pytest.mark.parametrize(("mode", "action"), FAIL_MODES)
async def test_checks_work_again_after_many_late_answers(
    fake: FakeApi, mode: ClientFailMode, action: str
) -> None:
    async with sdk(fake, guard_fail_mode=mode) as client:
        late = await many_late_answers(fake, client)
        assert late.count((action, "timeout")) >= ROUNDS * GROUP
        assert set(late) <= {(action, "timeout"), ("alert", None)}
        before = fake.connections
        assert [await ask(client) for _ in range(30)] == [("alert", None)] * 30
        assert fake.connections - before <= 1, "connections are no longer reused"


async def test_send_events_works_after_many_late_checks(fake: FakeApi) -> None:
    async with sdk(fake, timeout_seconds=1.0) as client:
        await many_late_answers(fake, client)
        assert [await send(client) for _ in range(5)] == ["accepted"] * 5


# --- the limit and the bounds ---


@pytest.mark.parametrize(("mode", "action"), FAIL_MODES)
async def test_late_checks_are_bounded_and_then_fail_at_once(
    fake: FakeApi, mode: ClientFailMode, action: str
) -> None:
    async with sdk(fake, guard_fail_mode=mode) as client:
        fake.hang = True
        started = time.monotonic()
        sending = asyncio.create_task(send(client))
        await until(lambda: fake.running == 1)
        assert set(await asyncio.gather(*(ask(client) for _ in range(60)))) == {(action, "timeout")}
        # The event is still on its way, on a client that new calls no longer use.
        await until(lambda: fake.running == MAX_LATE_CALLS + 1, seconds=0.5)
        assert not sending.done()

        served, asked = fake.connections, time.monotonic()
        assert [await ask(client) for _ in range(30)] == [(action, "timeout")] * 30
        assert time.monotonic() - asked < LIMIT
        assert fake.connections == served, "the server was asked although the bound was reached"

        await until(lambda: fake.running == 1)
        assert time.monotonic() - started < LATE_SECONDS + LIMIT + 0.5
        sending.cancel()
        await until(lambda: fake.running == 0)
        fake.healthy()
        assert await ask(client) == ("alert", None)
        assert await send(client) == "accepted"
        assert fake.open == 1, "a client that was replaced is still open"


async def test_a_late_answer_is_thrown_away(fake: FakeApi) -> None:
    async with sdk(fake, guard_timeout_seconds=0.1) as client:
        fake.delay = 0.3
        started = time.monotonic()
        assert await ask(client) == ("block", "timeout")
        assert 0.09 <= time.monotonic() - started < 0.25
        await until(lambda: fake.answered == 1)
        # Sent is not yet read.
        await asyncio.sleep(0.05)
        fake.healthy()
        fake.action = "allow"
        assert await ask(client) == ("allow", None)
        assert fake.connections == 1, "the late call did not keep its connection"


# --- closing ---


async def test_aclose_ends_late_checks_and_keeps_its_errors(
    fake: FakeApi, caplog: pytest.LogCaptureFixture
) -> None:
    fake.hang = True
    client = HawkXDRClient(fake.url, SIGNER, guard_timeout_seconds=LIMIT)
    await asyncio.gather(*(ask(client) for _ in range(30)))
    slow = HawkXDRClient(fake.url, SIGNER, guard_timeout_seconds=5.0)
    waiting = asyncio.create_task(ask(slow))
    await asyncio.sleep(0.05)
    started = time.monotonic()
    await asyncio.gather(client.aclose(), slow.aclose())
    assert time.monotonic() - started < 0.5
    assert await waiting == ("block", "network")
    await until(lambda: fake.open == 0)
    for call in (ask, send):
        with pytest.raises(RuntimeError, match="closed"):
            await call(client)
    await client.aclose()
    assert not [entry for entry in caplog.records if entry.name == "asyncio"]


# --- a transport of the caller's own ---


class Own(httpx.AsyncHTTPTransport):
    """Counts how often it is closed."""

    closed = 0

    async def aclose(self) -> None:
        self.closed += 1
        await super().aclose()


async def test_a_callers_transport_is_only_closed_by_aclose(fake: FakeApi) -> None:
    own = Own()
    async with sdk(fake, transport=own) as client:
        fake.hang = True
        # Far more than may stay late, so most of them are stopped.
        await asyncio.gather(*(ask(client) for _ in range(60)))
        # The server may not have begun with them yet, and then none runs either.
        await until(lambda: fake.running == MAX_LATE_CALLS)
        await until(lambda: fake.running == 0)
        assert own.closed == 0
        fake.healthy()
        assert await ask(client) == ("alert", None)
        await many_late_answers(fake, client)
        assert await ask(client) == ("alert", None)
        assert await send(client) == "accepted"
        assert own.closed == 0
    assert own.closed == 1
