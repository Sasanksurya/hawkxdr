"""The versioned message carried on the bus. It references an event, never copies it."""

from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

SCHEMA_VERSION: Literal[1] = 1


class Envelope(BaseModel):
    """One event to process. An unknown field or version is rejected."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: Literal[1] = SCHEMA_VERSION
    message_id: UUID
    """The outbox row ID, so a republished message keeps its ID."""
    org_id: UUID
    app_id: UUID
    event_row_id: UUID
    received_at: AwareDatetime
    type: str = Field(min_length=1, max_length=200)
    """The event type, such as ``ai.tool_call``."""
    traceparent: str | None = Field(
        default=None, pattern=r"^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$"
    )
    """W3C trace context of the publishing span. Absent while tracing is off."""
