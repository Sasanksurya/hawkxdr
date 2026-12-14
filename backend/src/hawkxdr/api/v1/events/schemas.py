"""Request and response models for event intake.

Everything here is untrusted data. It is validated for shape and for what
Postgres can store, and is never interpreted.
"""

import json
import math
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, JsonValue, model_validator

MAX_DEPTH = 32

Identifier = Annotated[str, Field(min_length=1, max_length=200)]


class EventType(StrEnum):
    """The kinds of event the platform accepts."""

    AUTH_LOGIN = "auth.login"
    DATA_RECORD_ACCESS = "data.record_access"
    AI_INPUT = "ai.input"
    AI_OUTPUT = "ai.output"
    AI_TOOL_CALL = "ai.tool_call"


class ActorType(StrEnum):
    """Who or what performed the action."""

    USER = "user"
    AGENT = "agent"
    SERVICE = "service"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class Actor(_Strict):
    """The principal behind an event."""

    type: ActorType
    id: Identifier


def _check_storable(value: object) -> None:
    """Reject values JSONB cannot hold, and very deep nesting."""
    pending: list[tuple[object, int]] = [(value, 0)]
    while pending:
        item, depth = pending.pop()
        if depth > MAX_DEPTH:
            raise ValueError("nesting is too deep")
        if isinstance(item, str):
            if "\x00" in item or any("\ud800" <= char <= "\udfff" for char in item):
                raise ValueError("strings must not contain NUL or surrogate characters")
        elif isinstance(item, float) and not math.isfinite(item):
            raise ValueError("numbers must be finite")
        elif isinstance(item, dict):
            pending.extend((child, depth + 1) for pair in item.items() for child in pair)
        elif isinstance(item, list):
            pending.extend((child, depth + 1) for child in item)


class EventIn(_Strict):
    """One event. ``event_id`` is the client's idempotency key, unique per application."""

    event_id: Identifier
    type: EventType
    occurred_at: AwareDatetime
    actor: Actor
    session_id: Identifier | None = None
    attributes: dict[str, JsonValue] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _storable(self) -> "EventIn":
        _check_storable(self.model_dump(include={"event_id", "actor", "session_id", "attributes"}))
        return self

    def attributes_size(self) -> int:
        """Size of ``attributes`` as compact UTF-8 JSON."""
        return len(json.dumps(self.attributes, separators=(",", ":"), ensure_ascii=False).encode())


class EventBatch(_Strict):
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


class ErrorResponse(BaseModel):
    """A refusal. Authentication failures never say which check failed."""

    detail: str


class ValidationIssue(BaseModel):
    """One schema violation. The offending value is not echoed."""

    loc: list[str | int]
    msg: str
    type: str


class ValidationErrorResponse(BaseModel):
    """The batch did not match the schema."""

    detail: list[ValidationIssue]
