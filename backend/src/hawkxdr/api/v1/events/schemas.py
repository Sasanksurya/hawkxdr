"""Request and response models for event intake.

Everything here is untrusted data. It is validated for shape and for what
Postgres can store, and is never interpreted.
"""

import json
from enum import StrEnum
from typing import Literal

from pydantic import AwareDatetime, BaseModel, Field, JsonValue, model_validator

from hawkxdr.api.schemas import Identifier, StrictModel, check_storable


class EventType(StrEnum):
    """The kinds of event the platform accepts."""

    AUTH_LOGIN = "auth.login"
    AUTH_LOGIN_FAILED = "auth.login_failed"
    DATA_RECORD_ACCESS = "data.record_access"
    AI_INPUT = "ai.input"
    AI_OUTPUT = "ai.output"
    AI_TOOL_CALL = "ai.tool_call"


class ActorType(StrEnum):
    """Who or what performed the action."""

    USER = "user"
    AGENT = "agent"
    SERVICE = "service"


class Actor(StrictModel):
    """The principal behind an event."""

    type: ActorType
    id: Identifier


class EventIn(StrictModel):
    """One event. ``event_id`` is the client's idempotency key, unique per application."""

    event_id: Identifier
    type: EventType
    occurred_at: AwareDatetime
    actor: Actor
    session_id: Identifier | None = None
    source: Identifier | None = None
    """Where the request came from, such as an IP address. Failed logins are counted by it."""
    attributes: dict[str, JsonValue] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _storable(self) -> "EventIn":
        check_storable(
            self.model_dump(include={"event_id", "actor", "session_id", "source", "attributes"})
        )
        return self

    def attributes_size(self) -> int:
        """Size of ``attributes`` as compact UTF-8 JSON."""
        return len(json.dumps(self.attributes, separators=(",", ":"), ensure_ascii=False).encode())


class EventBatch(StrictModel):
    """A batch of events. The maximum batch size is configured on the server."""

    events: list[EventIn] = Field(min_length=1)


EventStatus = Literal["accepted", "duplicate"]


class EventResult(BaseModel):
    """What happened to one submitted event."""

    event_id: str
    status: EventStatus


class IngestResponse(BaseModel):
    """Per-event results, in the order submitted."""

    results: list[EventResult]
