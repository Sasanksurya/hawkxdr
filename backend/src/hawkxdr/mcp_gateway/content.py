"""What a server reports about a tool: checked, capped and hashed. All of it is untrusted data."""

import hashlib
import json
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Any

from pydantic import BaseModel, ConfigDict, ValidationError

from hawkxdr.tenants.service import TenantError

# ASCII only and matched whole, so a Cyrillic lookalike or a trailing newline cannot
# stand in for an approved name.
NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}", re.ASCII)
SERVER_NAME = re.compile(r"[A-Za-z0-9_.-]{1,100}", re.ASCII)
MAX_DESCRIPTION_CHARS = 4000
MAX_SCHEMA_BYTES = 16_384
MAX_SCHEMA_DEPTH = 32
MAX_TOOLS_PER_SYNC = 500
MAX_FILE_BYTES = 1_048_576
# Description plus every string in a schema that is at most 16 KB: well under this.
MAX_SCAN_BYTES = 65_536


class InvalidToolError(TenantError):
    """A reported tool is over a cap or malformed. The message never quotes its content."""


class _Reported(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    name: str
    description: str
    input_schema: dict[str, Any]


@dataclass(frozen=True, slots=True)
class ToolContent:
    """One checked tool. Hashes are SHA-256 hex."""

    name: str
    description: str
    input_schema: dict[str, Any]
    description_hash: str
    schema_hash: str


def sha256(text: str) -> str:
    """Return the SHA-256 of ``text`` as hex."""
    return hashlib.sha256(text.encode()).hexdigest()


def canonical_schema(schema: Mapping[str, Any]) -> str:
    """Return the schema as JSON with sorted keys and no spaces: what is hashed and sized."""
    return json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def strings(value: object) -> Iterator[str]:
    """Yield every string in a JSON value: object keys as well as values.

    Walks with a stack, so nesting cannot exhaust Python's recursion limit.
    """
    stack: list[object] = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            yield item
        elif isinstance(item, dict):
            for key, child in item.items():
                yield str(key)
                stack.append(child)
        elif isinstance(item, list):
            stack.extend(item)


def _depth_within_cap(schema: object) -> bool:
    stack: list[tuple[object, int]] = [(schema, 1)]
    while stack:
        item, depth = stack.pop()
        if depth > MAX_SCHEMA_DEPTH:
            return False
        children = (
            list(item.values())
            if isinstance(item, dict)
            else item
            if isinstance(item, list)
            else []
        )
        stack.extend((child, depth + 1) for child in children)
    return True


def parse_tool(raw: object) -> ToolContent:
    """Validate one reported tool or raise :class:`InvalidToolError`."""
    try:
        reported = _Reported.model_validate(raw)
    except ValidationError:
        raise InvalidToolError(
            "a tool must have exactly name, description and input_schema"
        ) from None
    if NAME.fullmatch(reported.name) is None:
        raise InvalidToolError("tool name must match [A-Za-z0-9_.-]{1,128} (ASCII only)")
    if len(reported.description) > MAX_DESCRIPTION_CHARS:
        raise InvalidToolError(f"description is over {MAX_DESCRIPTION_CHARS} characters")
    if not _depth_within_cap(reported.input_schema):
        raise InvalidToolError(f"input schema is nested deeper than {MAX_SCHEMA_DEPTH}")
    try:
        schema_text = canonical_schema(reported.input_schema)
        # Surrogates cannot be encoded; NaN is not JSON; both would break storage.
        schema_size = len(schema_text.encode())
        description_bytes = reported.description.encode()
    except (ValueError, TypeError):
        raise InvalidToolError("input schema is not valid JSON") from None
    if schema_size > MAX_SCHEMA_BYTES:
        raise InvalidToolError(f"input schema is over {MAX_SCHEMA_BYTES} bytes")
    # Postgres text and jsonb cannot hold NUL.
    if "\x00" in reported.description or any(
        "\x00" in text for text in strings(reported.input_schema)
    ):
        raise InvalidToolError("text contains a NUL character")
    return ToolContent(
        name=reported.name,
        description=reported.description,
        input_schema=reported.input_schema,
        description_hash=hashlib.sha256(description_bytes).hexdigest(),
        schema_hash=sha256(schema_text),
    )


def parse_tools(raw: object) -> list[ToolContent]:
    """Validate a whole report. One bad tool refuses all of it, so nothing is half-pinned."""
    if not isinstance(raw, list):
        raise InvalidToolError("the report must be a JSON list of tools")
    if len(raw) > MAX_TOOLS_PER_SYNC:
        raise InvalidToolError(f"more than {MAX_TOOLS_PER_SYNC} tools in one report")
    tools = [parse_tool(item) for item in raw]
    if len({tool.name for tool in tools}) != len(tools):
        raise InvalidToolError("a tool name appears twice in the report")
    return tools


def scan_text(description: str, schema: Mapping[str, Any]) -> str:
    """Return what the guard policy reads: the description, then every string of the schema.

    Property names, descriptions, enums, defaults and every other string value, one per line.
    """
    return "\n".join([description, *strings(schema)])
