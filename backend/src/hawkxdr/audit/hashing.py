"""The chain's hash functions. Pure: no database, no secrets.

The chain is a plain SHA-256 hash chain so that anyone can verify it without a key. Anchors
(``anchors.py``) are the keyed part. Migration ``0017`` carries its own copy of ``link_hash`` and
``genesis_hash`` to back-fill old rows; a test pins the copy to these functions.
"""

import hashlib
from uuid import UUID

LINK_DOMAIN = b"hawkxdr.audit.v1"
GENESIS_DOMAIN = b"hawkxdr.audit.genesis"


def _frame(*parts: bytes) -> bytes:
    """Join parts with a length prefix each, so no two different tuples give the same bytes."""
    return b"".join(len(part).to_bytes(4, "big") + part for part in parts)


def genesis_hash(org_id: UUID) -> str:
    """Return the ``prev_hash`` of an organization's first link: bound to the organization."""
    return hashlib.sha256(_frame(GENESIS_DOMAIN, str(org_id).encode())).hexdigest()


def link_hash(org_id: UUID, seq: int, prev_hash: str, record_id: UUID, content_hash: str) -> str:
    """Return one link's hash: it covers its position, the link before it and the record."""
    data = _frame(
        LINK_DOMAIN,
        str(org_id).encode(),
        str(seq).encode(),
        prev_hash.encode(),
        str(record_id).encode(),
        content_hash.encode(),
    )
    return hashlib.sha256(data).hexdigest()
