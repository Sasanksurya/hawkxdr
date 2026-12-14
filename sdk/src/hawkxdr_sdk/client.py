"""A small async client for event intake."""

import json
from collections.abc import Sequence
from dataclasses import dataclass
from types import TracebackType
from typing import Any, Literal, NotRequired, Self, TypedDict

import httpx

from hawkxdr_sdk.signer import Signer

EVENTS_PATH = "/v1/events"


class Actor(TypedDict):
    """Who or what performed the action."""

    type: Literal["user", "agent", "service"]
    id: str


class Event(TypedDict):
    """One event. ``occurred_at`` is ISO 8601 with a time zone."""

    event_id: str
    type: Literal["auth.login", "data.record_access", "ai.input", "ai.output", "ai.tool_call"]
    occurred_at: str
    actor: Actor
    session_id: NotRequired[str]
    attributes: NotRequired[dict[str, Any]]


@dataclass(frozen=True, slots=True)
class EventResult:
    """What the server did with one event."""

    event_id: str
    status: Literal["accepted", "duplicate"]


class HawkXDRError(Exception):
    """The server did not accept the batch."""

    def __init__(self, status_code: int, body: str) -> None:
        """Keep the status so callers can decide whether to retry."""
        super().__init__(f"HawkXDR returned {status_code}: {body}")
        self.status_code = status_code


class HawkXDRClient:
    """Send signed batches to one HawkXDR server. Use as an async context manager."""

    def __init__(
        self,
        base_url: str,
        signer: Signer,
        *,
        timeout_seconds: float = 10.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        """Connect lazily to ``base_url``."""
        self._signer = signer
        self._http = httpx.AsyncClient(
            base_url=base_url, timeout=timeout_seconds, transport=transport
        )

    async def send_events(self, events: Sequence[Event]) -> list[EventResult]:
        """Send one batch. Retrying is safe: stored events come back as duplicates."""
        body = json.dumps({"events": list(events)}, separators=(",", ":")).encode()
        request = self._http.build_request(
            "POST", EVENTS_PATH, content=body, headers={"Content-Type": "application/json"}
        )
        request.headers.update(self._signer.headers(request.method, request.url.path, body))
        response = await self._http.send(request)
        if response.status_code != httpx.codes.ACCEPTED:
            raise HawkXDRError(response.status_code, response.text)
        return [EventResult(**result) for result in response.json()["results"]]

    async def aclose(self) -> None:
        """Close the connection pool."""
        await self._http.aclose()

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
