"""What the guard reads of a tool result, and in what pieces (stage 8c).

A result is untrusted data from an upstream. Every string in it that would reach the agent is
read, except base64 payloads (``data`` of an image or audio block, ``blob`` of a resource). At
most ``MAX_SCAN_BYTES`` of it are read, in overlapping pieces no larger than the guard's
content limit; a longer result passes on with its tail unread, and the decision says so.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from hawkxdr.mcp_gateway.content import strings

MAX_SCAN_BYTES = 262_144
PIECE_BYTES = 32_768
# A phrase or token shorter than this is whole in one piece or the next.
OVERLAP_BYTES = 1_024
# So at most this many calls to the policy engine per result.
MAX_PIECES = 9
# How many of them run at once.
CONCURRENCY = 3
_BINARY_BLOCKS = frozenset({"image", "audio"})


@dataclass(frozen=True, slots=True)
class Scan:
    """The text of one result that the guard reads."""

    text: str
    """Everything that is read, once."""
    pieces: list[str]
    truncated: bool
    """The result held more text than was read."""


def result_text(content: Sequence[object]) -> str:
    """Return every string an agent would read in ``content``, in order, one per line."""
    found: list[str] = []
    waiting: list[object] = list(reversed(content))
    while waiting:
        item = waiting.pop()
        if isinstance(item, str):
            found.append(item)
        elif isinstance(item, list):
            waiting.extend(reversed(item))
        elif isinstance(item, Mapping):
            children: list[object] = []
            for key, child in item.items():
                if key == "_meta":
                    # Free-form: its keys can carry text too.
                    found.extend(strings(child))
                elif (
                    key == "type"
                    or key == "blob"
                    or (key == "data" and item.get("type") in _BINARY_BLOCKS)
                ):
                    continue
                else:
                    children.append(child)
            waiting.extend(reversed(children))
    return "\n".join(found)


def split(text: str, max_content_bytes: int) -> Scan:
    """Cut ``text`` into the pieces to check, each at most ``max_content_bytes`` long."""
    encoded = text.encode(errors="replace")
    size = max(1, min(PIECE_BYTES, max_content_bytes))
    overlap = min(OVERLAP_BYTES, size // 8)
    pieces: list[str] = []
    start = covered = 0
    limit = min(len(encoded), MAX_SCAN_BYTES)
    while covered < limit and len(pieces) < MAX_PIECES:
        covered = min(start + size, limit)
        # A character cut at an edge is dropped here; the overlap holds it whole.
        pieces.append(encoded[start:covered].decode(errors="ignore"))
        start = covered - overlap
    return Scan(encoded[:covered].decode(errors="ignore"), pieces, covered < len(encoded))
