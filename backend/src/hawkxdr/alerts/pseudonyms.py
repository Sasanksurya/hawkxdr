"""Keyed pseudonyms for identifiers that leave the platform.

``actor:alice`` becomes ``actor_3f9a1c07b2de``. The value is an HMAC under a key derived
for the organization from the master key, so:

* the same identifier gives the same pseudonym in every alert of that organization, and an
  analyst can still correlate them;
* nobody without the key can confirm a guess, which a plain hash of a user ID or an
  address would allow;
* two organizations never share a pseudonym.

Rotating the master key changes the pseudonyms.
"""

import hashlib
import hmac
from uuid import UUID

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_INFO = b"hawkxdr/alert-pseudonym/v1"
_HEX_CHARS = 12
_KIND_CHARS = 20


class Pseudonymizer:
    """Pseudonyms for the identifiers of one deployment."""

    def __init__(self, master_key: bytes) -> None:
        """Derive keys from ``master_key`` on demand."""
        self._master = master_key

    def _key(self, org_id: UUID) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=org_id.bytes, info=_INFO).derive(
            self._master
        )

    def pseudonym(self, org_id: UUID, kind: str, value: str) -> str:
        """Return ``kind_<12 hex>`` for an identifier."""
        digest = hmac.new(self._key(org_id), f"{kind}:{value}".encode(), hashlib.sha256)
        return f"{kind}_{digest.hexdigest()[:_HEX_CHARS]}"

    def subject(self, org_id: UUID, correlation_key: str) -> str:
        """Return the pseudonym of a ``kind:value`` correlation key."""
        kind, _, value = correlation_key.partition(":")
        safe_kind = "".join(c for c in kind if c.isalnum() or c == "_")[:_KIND_CHARS] or "subject"
        return self.pseudonym(org_id, safe_kind, value)
