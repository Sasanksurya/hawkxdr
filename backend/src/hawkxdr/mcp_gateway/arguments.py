"""Checks on a tool call's arguments, before any rule or upstream sees them.

Arguments are untrusted data and are never put in an error, a log or a span: a failure is a
short code. The schema is the **pinned** one, never what the upstream reports now.
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from jsonschema import Draft202012Validator
from referencing import Registry

MAX_REFS = 50


class ArgumentsDenied(Exception):
    """The arguments were refused. ``code`` is a short reason, safe to return and log."""

    def __init__(self, code: str, size: int | None = None) -> None:
        """Keep the code, and the size in bytes if it was measured."""
        super().__init__(code)
        self.code = code
        self.size = size


@dataclass(frozen=True, slots=True)
class ArgumentLimits:
    """Caps applied before the schema, so a hostile payload never reaches the validator."""

    max_bytes: int
    max_depth: int
    max_keys: int


def _measure(arguments: Mapping[str, Any], limits: ArgumentLimits) -> None:
    """Raise if ``arguments`` are deeper, or hold more keys, than allowed. Never recurses."""
    keys = 0
    stack: list[tuple[Any, int]] = [(arguments, 1)]
    while stack:
        node, depth = stack.pop()
        if depth > limits.max_depth:
            raise ArgumentsDenied("arguments_too_deep")
        if isinstance(node, dict):
            keys += len(node)
            if keys > limits.max_keys:
                raise ArgumentsDenied("arguments_too_many_keys")
            stack.extend((value, depth + 1) for value in node.values())
        elif isinstance(node, list):
            stack.extend((value, depth + 1) for value in node)


def _local_refs_only(schema: Any) -> bool:
    """Return whether every reference in ``schema`` points inside it, and there are few."""
    refs = 0
    stack = [schema]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for key, value in node.items():
                if key in ("$ref", "$dynamicRef", "$recursiveRef"):
                    refs += 1
                    if not (isinstance(value, str) and value.startswith("#")) or refs > MAX_REFS:
                        return False
                else:
                    stack.append(value)
        elif isinstance(node, list):
            stack.extend(node)
    return True


def check_arguments(
    arguments: Mapping[str, Any], pinned_schema: Mapping[str, Any], limits: ArgumentLimits
) -> int:
    """Return the size of ``arguments`` in bytes, or raise :class:`ArgumentsDenied`.

    Raised unless they fit the limits and the pinned schema.
    """
    _measure(arguments, limits)
    try:
        size = len(json.dumps(arguments, separators=(",", ":"), ensure_ascii=False).encode())
    except (TypeError, ValueError, RecursionError):
        raise ArgumentsDenied("invalid_arguments") from None
    if size > limits.max_bytes:
        raise ArgumentsDenied("arguments_too_large", size)
    if not _local_refs_only(pinned_schema):
        # A pinned schema that points outside itself is never fetched.
        raise ArgumentsDenied("pinned_schema_unusable")
    try:
        # An empty registry: a reference that is not in the schema cannot be retrieved.
        validator = Draft202012Validator(dict(pinned_schema), registry=Registry())
        invalid = next(iter(validator.iter_errors(dict(arguments))), None)
    except Exception:
        # A bad schema, an unresolvable reference, runaway recursion: fail closed, say nothing.
        raise ArgumentsDenied("pinned_schema_unusable") from None
    if invalid is not None:
        raise ArgumentsDenied("invalid_arguments", size)
    return size


def guard_text(arguments: Mapping[str, Any]) -> str:
    """Return the string keys and values of ``arguments``, one per line, as written.

    JSON escapes are already decoded, so a rule reads what a model would. The text is never
    longer than the compact JSON, so the argument cap bounds it below the guard's limit.
    """
    parts: list[str] = []
    stack: list[Any] = [arguments]
    while stack:
        node = stack.pop()
        if isinstance(node, str):
            parts.append(node)
        elif isinstance(node, dict):
            # Reversed, so the first key is read first.
            for key, value in reversed(list(node.items())):
                stack.append(value)
                stack.append(key)
        elif isinstance(node, list):
            stack.extend(reversed(node))
    return "\n".join(parts)
