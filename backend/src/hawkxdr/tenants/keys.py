"""API key format: ``hxk_<org id>_<prefix>_<secret>``, all hexadecimal.

The organization ID is in the key so the lookup can run under row-level
security. It grants nothing by itself: a forged ID just finds no matching hash.
"""

import hashlib
import re
import secrets
from dataclasses import dataclass, field
from uuid import UUID

_FORMAT = re.compile(r"hxk_(?P<org>[0-9a-f]{32})_(?P<prefix>[0-9a-f]{12})_[0-9a-f]{64}")


@dataclass(frozen=True, slots=True)
class GeneratedKey:
    """A new key. ``raw`` is shown once and never stored."""

    raw: str = field(repr=False)
    prefix: str
    key_hash: str


@dataclass(frozen=True, slots=True)
class ParsedKey:
    """The non-secret parts of a presented key."""

    org_id: UUID
    prefix: str


def hash_api_key(raw: str) -> str:
    """Return the SHA-256 hex digest. A fast hash suffices for a 256-bit random secret."""
    return hashlib.sha256(raw.encode()).hexdigest()


def generate_api_key(org_id: UUID) -> GeneratedKey:
    """Create a key with a 256-bit random secret."""
    prefix = secrets.token_hex(6)
    raw = f"hxk_{org_id.hex}_{prefix}_{secrets.token_hex(32)}"
    return GeneratedKey(raw=raw, prefix=prefix, key_hash=hash_api_key(raw))


def parse_api_key(raw: str) -> ParsedKey | None:
    """Parse a presented key, or return ``None`` if it is not well formed."""
    match = _FORMAT.fullmatch(raw)
    if match is None:
        return None
    return ParsedKey(org_id=UUID(match["org"]), prefix=match["prefix"])
