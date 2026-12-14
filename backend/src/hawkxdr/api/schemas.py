"""Models shared by the signed endpoints.

Request data is untrusted. It is validated for shape and for what Postgres can
store, and is never interpreted.
"""

import math
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

MAX_DEPTH = 32

Identifier = Annotated[str, Field(min_length=1, max_length=200)]


class StrictModel(BaseModel):
    """A request model: no coercion and no unknown fields."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


def check_storable(value: object) -> None:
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


class ErrorResponse(BaseModel):
    """A refusal. Authentication failures never say which check failed."""

    detail: str


class ValidationIssue(BaseModel):
    """One schema violation. The offending value is not echoed."""

    loc: list[str | int]
    msg: str
    type: str


class ValidationErrorResponse(BaseModel):
    """The request did not match the schema."""

    detail: list[ValidationIssue]
