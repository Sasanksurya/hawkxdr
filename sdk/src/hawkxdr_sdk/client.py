"""A small async client for event intake and guard checks."""

import json
from collections.abc import Sequence
from dataclasses import dataclass
from types import TracebackType
from typing import Any, Literal, NotRequired, Self, TypedDict

import httpx

from hawkxdr_sdk.guard import DEFAULT_TIMEOUT_SECONDS, ClientFailMode, GuardClient
from hawkxdr_sdk.signer import Signer
from hawkxdr_sdk.transport import HawkXDRError, SignedTransport

EVENTS_PATH = "/v1/events"


class Actor(TypedDict):
    """Who or what performed the action."""

    type: Literal["user", "agent", "service"]
    id: str


class Event(TypedDict):
    """One event. ``occurred_at`` is ISO 8601 with a time zone.

    Send ``auth.login_failed`` for every failed sign-in: ``actor.id`` is the account that
    was tried and ``source`` where the attempt came from, such as its IP address. Never put
    the password or token that was tried anywhere in the event.
    """

    event_id: str
    type: Literal[
        "auth.login",
        "auth.login_failed",
        "data.record_access",
        "ai.input",
        "ai.output",
        "ai.tool_call",
    ]
    occurred_at: str
    actor: Actor
    session_id: NotRequired[str]
    source: NotRequired[str]
    attributes: NotRequired[dict[str, Any]]


@dataclass(frozen=True, slots=True)
class EventResult:
    """What the server did with one event."""

    event_id: str
    status: Literal["accepted", "duplicate"]


class HawkXDRClient:
    """Talk to one HawkXDR server. Use as an async context manager.

    ``guard`` checks content; ``send_events`` sends events.
    """

    def __init__(
        self,
        base_url: str,
        signer: Signer,
        *,
        timeout_seconds: float = 10.0,
        guard_timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        guard_fail_mode: ClientFailMode = "closed",
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        """Connect lazily to ``base_url``.

        ``guard_fail_mode`` is what a guard check answers when the server cannot be
        asked: ``closed`` blocks, ``open`` allows.
        """
        # Built once: loading the certificates takes milliseconds.
        tls = httpx.create_ssl_context() if transport is None else True

        def connect() -> httpx.AsyncClient:
            return httpx.AsyncClient(
                base_url=base_url, timeout=timeout_seconds, transport=transport, verify=tls
            )

        # A caller's own transport holds the connections itself: a second client would share
        # them, and closing the first would close them.
        self._transport = SignedTransport(connect(), signer, connect if transport is None else None)
        self.guard = GuardClient(
            self._transport, timeout_seconds=guard_timeout_seconds, fail_mode=guard_fail_mode
        )

    async def send_events(self, events: Sequence[Event]) -> list[EventResult]:
        """Send one batch. Retrying is safe: stored events come back as duplicates."""
        body = json.dumps({"events": list(events)}, separators=(",", ":")).encode()
        response = await self._transport.post(EVENTS_PATH, body)
        if response.status_code != httpx.codes.ACCEPTED:
            raise HawkXDRError(response.status_code, response.text)
        return [EventResult(**result) for result in response.json()["results"]]

    async def aclose(self) -> None:
        """Stop guard checks that are still running and close the connection pool."""
        await self._transport.aclose()

    async def __aenter__(self) -> Self:
        """Return the client."""
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Close the client."""
        await self.aclose()
