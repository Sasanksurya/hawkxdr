"""Request and response models for guard checks. Everything here is untrusted data."""

import json
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field, JsonValue, model_validator

from hawkxdr.api.schemas import Identifier, StrictModel, check_storable
from hawkxdr.guard.base import Action, Match

# A bound for the schema; the configured limits are lower and apply first.
MAX_CONTENT_CHARS = 1_048_576
MAX_METADATA_ENTRIES = 20
MAX_METADATA_BYTES = 4096


class Tool(StrictModel):
    """The tool a ``tool_call`` check is about."""

    name: Identifier
    arguments: dict[str, JsonValue] = Field(default_factory=dict)


class CheckRequest(StrictModel):
    """Content to check before or after a model step."""

    stage: Literal["input", "output", "tool_call"]
    content: str = Field(max_length=MAX_CONTENT_CHARS)
    tool: Tool | None = None
    session_id: Identifier | None = None
    actor_id: Identifier | None = None
    metadata: dict[str, str | int | float | bool | None] = Field(
        default_factory=dict, max_length=MAX_METADATA_ENTRIES
    )

    @model_validator(mode="after")
    def _storable(self) -> "CheckRequest":
        check_storable(self.model_dump())
        compact = json.dumps(self.metadata, separators=(",", ":"), ensure_ascii=False)
        if len(compact.encode()) > MAX_METADATA_BYTES:
            raise ValueError(f"at most {MAX_METADATA_BYTES} bytes of metadata")
        return self


class CheckResponse(BaseModel):
    """The decision. The checked content is never repeated."""

    decision_id: UUID
    action: Action
    matches: list[Match]
    engine_error: bool
    bypassed: bool
    """The tenant's kill switch is on, and no rule ran."""
    would_have_action: Action | None
    """Set only in a dry run, where ``action`` is always ``allow``."""
