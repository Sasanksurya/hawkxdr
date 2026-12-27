"""Signed POST requests, shared by event sending and guard checks.

Cancelling an httpx call from outside, as ``asyncio.timeout`` does, can lose its place in the
connection pool for good (encode/httpcore issues 1093 and 1115). Enough lost places, and every
call fails until the client is replaced. So a guard check that misses its limit leaves its call
to finish by itself, bounded in number and time, and a client in which a call was cancelled gets
no new calls.
"""

import asyncio
import contextlib
import time
from collections.abc import Callable
from dataclasses import dataclass

import anyio
import httpx

from hawkxdr_sdk.signer import Signer

MAX_LATE_CALLS = 20
"""While this many late calls are unfinished, a new check fails at once."""
LATE_SECONDS = 1.0
"""How long a call may go on after its caller stopped waiting for it."""
CLOSE_SECONDS = 2.0
"""How long :meth:`SignedTransport.aclose` waits for stopped calls before it cancels them."""


class HawkXDRError(Exception):
    """The server did not accept the request."""

    def __init__(self, status_code: int, body: str = "") -> None:
        """Keep the status so callers can decide whether to retry."""
        detail = f": {body}" if body else ""
        super().__init__(f"HawkXDR returned {status_code}{detail}")
        self.status_code = status_code


type _Call = asyncio.Task[tuple[float, httpx.Response] | None]


@dataclass(slots=True, eq=False)
class _Pool:
    """One HTTP client and how many calls are using it."""

    http: httpx.AsyncClient
    calls: int = 0


class SignedTransport:
    """One connection pool and signer for one application."""

    def __init__(
        self,
        http: httpx.AsyncClient,
        signer: Signer,
        renew: Callable[[], httpx.AsyncClient] | None = None,
    ) -> None:
        """Send through ``http``, signing with ``signer``.

        ``renew`` makes the client that replaces one in which a call was cancelled. Without it
        ``http`` is kept.
        """
        self._pool = _Pool(http)
        self._pools = {self._pool}
        self._signer = signer
        self._renew = renew
        self._calls: dict[_Call, anyio.CancelScope] = {}
        self._late: set[_Call] = set()
        self._closed = False

    async def post(
        self, path: str, body: bytes, *, timeout_seconds: float | None = None
    ) -> httpx.Response:
        """Sign ``body`` afresh and POST it, with the pool's timeout unless one is given."""
        pool = self._pool
        request = pool.http.build_request(
            "POST",
            path,
            content=body,
            headers={"Content-Type": "application/json"},
            timeout=httpx.USE_CLIENT_DEFAULT if timeout_seconds is None else timeout_seconds,
        )
        request.headers.update(self._signer.headers(request.method, request.url.path, body))
        pool.calls += 1
        try:
            return await pool.http.send(request)
        except asyncio.CancelledError:
            if self._renew is not None and pool is self._pool and not self._closed:
                self._pool = _Pool(self._renew())
                self._pools.add(self._pool)
            raise
        finally:
            pool.calls -= 1
            if pool is not self._pool and not pool.calls:
                # The last call on a client that was replaced closes it.
                with anyio.CancelScope(shield=True), contextlib.suppress(httpx.HTTPError, OSError):
                    await pool.http.aclose()
                self._pools.discard(pool)

    async def post_within(self, path: str, body: bytes, seconds: float) -> httpx.Response:
        """POST as :meth:`post` does, or raise ``TimeoutError`` once ``seconds`` are over.

        An answer that arrives later is thrown away.
        """
        if len(self._late) >= MAX_LATE_CALLS:
            raise TimeoutError
        deadline = time.monotonic() + seconds
        scope = anyio.CancelScope(deadline=anyio.current_time() + seconds + LATE_SECONDS)
        call = asyncio.create_task(self._call(path, body, seconds + LATE_SECONDS, scope))
        self._calls[call] = scope
        call.add_done_callback(self._forget)
        try:
            await asyncio.wait({call}, timeout=seconds)
        finally:
            # Also when the caller itself is cancelled.
            if not call.done():
                self._leave(call, scope)
        answer = call.result() if call.done() and not call.cancelled() else None
        if answer is None and self._closed:
            raise httpx.CloseError("The client was closed.")
        if answer is None or answer[0] > deadline:
            raise TimeoutError
        return answer[1]

    async def aclose(self) -> None:
        """Stop the calls of :meth:`post_within` and close every connection."""
        self._closed = True
        for scope in self._calls.values():
            scope.cancel()
        if self._calls:
            _, stuck = await asyncio.wait(set(self._calls), timeout=CLOSE_SECONDS)
            for call in stuck:
                call.cancel()
            await asyncio.gather(*stuck, return_exceptions=True)
        for pool in list(self._pools):
            await pool.http.aclose()

    async def _call(
        self, path: str, body: bytes, seconds: float, scope: anyio.CancelScope
    ) -> tuple[float, httpx.Response] | None:
        """Return the answer and when it was complete, or ``None`` if ``scope`` ended first."""
        with scope:
            response = await self.post(path, body, timeout_seconds=seconds)
            return time.monotonic(), response
        return None

    def _leave(self, call: _Call, scope: anyio.CancelScope) -> None:
        """Let a call nobody waits for finish by itself, or stop it if too many do."""
        if self._closed or len(self._late) >= MAX_LATE_CALLS:
            scope.cancel()
        else:
            self._late.add(call)
            scope.deadline = min(scope.deadline, anyio.current_time() + LATE_SECONDS)

    def _forget(self, call: _Call) -> None:
        self._calls.pop(call, None)
        self._late.discard(call)
        if not call.cancelled():
            # Marks it as seen, so that asyncio does not log it: it may quote the request.
            call.exception()
