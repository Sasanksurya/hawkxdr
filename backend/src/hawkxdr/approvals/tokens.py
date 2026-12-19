"""Operator and approval tokens: format, generation and keyed hashing.

``hxo_<org>_<prefix>_<secret>`` identifies an operator, ``hxp_...`` is an approval. Both carry
256 random bits. Only ``HMAC-SHA256`` under a key derived from the master key is stored, with a
different key for each kind and organization, so a stolen database alone does not confirm a
token, and an operator token's hash can never match an approval token. Nothing here logs or
raises with a token in it.

Rotating the master key invalidates every token (fail closed): operators are issued new ones.
"""

import hashlib
import hmac
import re
import secrets
from enum import StrEnum
from uuid import UUID

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


class Kind(StrEnum):
    """Which credential a token is."""

    OPERATOR = "hxo"
    APPROVAL = "hxp"


_INFO = {Kind.OPERATOR: b"hawkxdr/operator-token/v1", Kind.APPROVAL: b"hawkxdr/approval-token/v1"}
_FORMAT = re.compile(
    r"(?P<kind>hxo|hxp)_(?P<org>[0-9a-f]{32})_(?P<prefix>[0-9a-f]{12})_[0-9a-f]{64}"
)


class TokenHasher:
    """Keyed hashes for the tokens of one deployment."""

    def __init__(self, master_key: bytes) -> None:
        """Derive keys from ``master_key`` on demand."""
        self._master = master_key

    def _key(self, kind: Kind, org_id: UUID) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(), length=32, salt=org_id.bytes, info=_INFO[kind]
        ).derive(self._master)

    def hash(self, kind: Kind, org_id: UUID, raw: str) -> str:
        """Return the hex keyed hash of ``raw``."""
        return hmac.new(self._key(kind, org_id), raw.encode(), hashlib.sha256).hexdigest()


def generate(kind: Kind, org_id: UUID) -> tuple[str, str]:
    """Return ``(raw, prefix)`` for a new token."""
    prefix = secrets.token_hex(6)
    return f"{kind.value}_{org_id.hex}_{prefix}_{secrets.token_hex(32)}", prefix


def parse(kind: Kind, raw: str) -> UUID | None:
    """Return the organization in a token of ``kind``, or ``None`` if it is not shaped like one."""
    match = _FORMAT.fullmatch(raw)
    if match is None or match["kind"] != kind.value:
        return None
    return UUID(match["org"])
