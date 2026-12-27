"""The policy engine as an OPA server reached over HTTP.

A caller waits at most the engine's limit. The HTTP call behind it runs in a task of its own,
because cancelling one from outside can lose its place in httpcore's connection pool for good:
httpcore shields its cleanup with anyio, which a plain asyncio cancellation passes through
(encode/httpcore issues 1093 and 1115). Enough lost places, and no call gets a connection until
the process restarts.

So a call that misses the limit is left to finish, and its answer is thrown away. Such late
calls are bounded: ``MAX_LATE_CALLS`` of them, for ``LATE_SECONDS`` each. The rest are told to
stop, and a client in which a call had to be stopped gets no new calls and is closed.
"""

import asyncio
import contextlib
import time
from collections.abc import Mapping
from dataclasses import dataclass

import anyio
import httpx
from pydantic import BaseModel, JsonValue, ValidationError

from hawkxdr.guard.base import Decision, PolicyEngineError

DECISION_PATH = "v1/data/hawkxdr/guard/decision"

MAX_LATE_CALLS = 20
"""While this many late calls are unfinished, OPA is not asked: each check fails at once."""
LATE_SECONDS = 1.0
"""How long a call may go on after its caller stopped waiting for it."""
CLOSE_SECONDS = 2.0
"""How long :meth:`OpaPolicyEngine.close` waits for stopped calls before it cancels them."""


class _Response(BaseModel):
    # OPA answers 200 with no "result" when the policy is not loaded.
    result: Decision


@dataclass(slots=True, eq=False)
class _Pool:
    """One HTTP client and how many calls are using it."""

    client: httpx.AsyncClient
    calls: int = 0


@dataclass(frozen=True, slots=True)
class _Outcome:
    """How a call ended, and when."""

    at: float
    decision: Decision | None = None
    error: str = "TimeoutError"


class OpaPolicyEngine:
    """Asks one OPA server, over a pool of connections shared by all requests."""

    def __init__(self, url: str, timeout_seconds: float) -> None:
        """Connect lazily to ``url``."""
        self._url = url
        self._timeout = timeout_seconds
        # Built once: loading the certificates takes milliseconds.
        self._tls = httpx.create_ssl_context(trust_env=False)
        self._pool = self._new_pool()
        self._calls: dict[asyncio.Task[_Outcome], anyio.CancelScope] = {}
        self._late: set[asyncio.Task[_Outcome]] = set()
        self._closed = False

    async def evaluate(self, document: Mapping[str, JsonValue]) -> Decision:
        """Evaluate within the timeout, or raise ``PolicyEngineError``."""
        if self._closed:
            raise PolicyEngineError("Closed")
        if len(self._late) >= MAX_LATE_CALLS:
            raise PolicyEngineError("TooManyLateCalls")
        deadline = time.monotonic() + self._timeout
        scope = anyio.CancelScope(deadline=anyio.current_time() + self._timeout + LATE_SECONDS)
        call = asyncio.create_task(self._call(self._pool, scope, dict(document)))
        self._calls[call] = scope
        call.add_done_callback(self._forget)
        try:
            await asyncio.wait({call}, timeout=self._timeout)
        finally:
            # Also when the caller itself is cancelled.
            if not call.done():
                self._leave(call, scope)
        # An answer read after the limit does not count, even if it is here by now: a process
        # that stood still sees both at once.
        if not call.done() or call.cancelled() or (outcome := call.result()).at > deadline:
            raise PolicyEngineError("TimeoutError")
        if outcome.decision is None:
            raise PolicyEngineError(outcome.error)
        return outcome.decision

    async def close(self) -> None:
        """Stop every call and close every connection."""
        self._closed = True
        for scope in self._calls.values():
            scope.cancel()
        if self._calls:
            _, stuck = await asyncio.wait(set(self._calls), timeout=CLOSE_SECONDS)
            for call in stuck:
                call.cancel()
            await asyncio.gather(*stuck, return_exceptions=True)
        await self._pool.client.aclose()

    def _new_pool(self) -> _Pool:
        return _Pool(
            httpx.AsyncClient(
                base_url=self._url,
                # A backstop for each step. The scope of a call bounds all of it, and ends first.
                timeout=self._timeout + LATE_SECONDS,
                verify=self._tls,
                # A proxy variable must never route content somewhere else.
                trust_env=False,
            )
        )

    def _leave(self, call: asyncio.Task[_Outcome], scope: anyio.CancelScope) -> None:
        """Let a call nobody waits for finish by itself, or stop it if too many do."""
        if self._closed or len(self._late) >= MAX_LATE_CALLS:
            scope.cancel()
        else:
            self._late.add(call)
            # Sooner than set at the start if the caller was cancelled before the limit.
            scope.deadline = min(scope.deadline, anyio.current_time() + LATE_SECONDS)

    def _forget(self, call: asyncio.Task[_Outcome]) -> None:
        self._calls.pop(call, None)
        self._late.discard(call)
        if not call.cancelled():
            # Marks it as seen; whoever still waits for the call gets it as well.
            call.exception()

    async def _call(
        self, pool: _Pool, scope: anyio.CancelScope, document: dict[str, JsonValue]
    ) -> _Outcome:
        """Ask once over ``pool``, until ``scope`` ends."""
        pool.calls += 1
        try:
            with scope:
                try:
                    return await self._ask(pool.client, document)
                except asyncio.CancelledError:
                    # It may have lost its place in the pool, so nothing new may use this one.
                    self._retire(pool)
                    raise
            return _Outcome(time.monotonic())
        finally:
            pool.calls -= 1
            if pool is not self._pool and pool.calls == 0:
                with contextlib.suppress(httpx.HTTPError, OSError):
                    await pool.client.aclose()

    def _retire(self, pool: _Pool) -> None:
        """Give new calls a new client. The last call on the old one closes it."""
        if pool is self._pool and not self._closed:
            self._pool = self._new_pool()

    async def _ask(self, client: httpx.AsyncClient, document: dict[str, JsonValue]) -> _Outcome:
        try:
            response = await client.post(
                DECISION_PATH,
                # Without this, a failing builtin silently switches its rule off.
                params={"strict-builtin-errors": "true"},
                json={"input": document},
            )
            response.raise_for_status()
            decision = _Response.model_validate_json(response.content).result
        except (httpx.HTTPError, TimeoutError, OSError, ValidationError) as error:
            # Only the class name: the original may carry parts of the request.
            return _Outcome(time.monotonic(), error=type(error).__name__)
        return _Outcome(time.monotonic(), decision)
