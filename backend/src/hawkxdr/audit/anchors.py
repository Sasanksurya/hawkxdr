"""Anchors: the chain head written outside the database, with a keyed MAC.

An anchor is ``(org_id, seq, link_hash, anchored_at)`` plus an HMAC-SHA256 under
``AUDIT_ANCHOR_KEY``. ``audit-anchor`` writes it as one structured log line; ``audit-verify
--anchors`` reads such lines back and compares them with the chain.

The key is **not** derived from the master key. The services that hold the master key (the API,
the workers, the gateway) must not be able to forge an anchor, and the audit commands must not
hold the master key, which decrypts signing secrets and keys every token hash. A leak of the
anchor key lets someone forge anchors but gives them no access to anything else; rotating either
key never touches the other.
"""

import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

ANCHOR_EVENT = "audit_anchor"
MAC_DOMAIN = "hawkxdr.audit.anchor.v1"
_HEX64 = frozenset("0123456789abcdef")


@dataclass(frozen=True, slots=True)
class Anchor:
    """One chain head, as written to the log."""

    org_id: UUID
    seq: int
    link_hash: str
    anchored_at: str
    mac: str


def anchor_mac(key: bytes, org_id: UUID, seq: int, link: str, anchored_at: str) -> str:
    """Return the MAC over an anchor's fields."""
    message = "\n".join((MAC_DOMAIN, str(org_id), str(seq), link, anchored_at)).encode()
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def make_anchor(key: bytes, org_id: UUID, seq: int, link: str, now: datetime) -> Anchor:
    """Build the anchor for a chain head read at ``now``."""
    stamp = now.astimezone(UTC).isoformat()
    return Anchor(org_id, seq, link, stamp, anchor_mac(key, org_id, seq, link, stamp))


def anchor_fields(anchor: Anchor) -> dict[str, object]:
    """Return the log fields of an anchor (the log line's ``event`` is ``audit_anchor``)."""
    return {
        "org_id": str(anchor.org_id),
        "seq": anchor.seq,
        "link_hash": anchor.link_hash,
        "anchored_at": anchor.anchored_at,
        "mac": anchor.mac,
    }


def parse_line(line: str, key: bytes) -> tuple[Anchor | None, bool]:
    """Read one log line. Returns ``(anchor, valid)``.

    ``(None, True)``: not an anchor line, ignore it. ``(None, False)``: it claims to be an
    anchor but cannot be read. ``(anchor, False)``: readable but its MAC does not match.
    Anything before the first ``{`` (a Compose prefix) is skipped.
    """
    start = line.find("{")
    if start < 0:
        return None, True
    try:
        data = json.loads(line[start:])
    except ValueError:
        return None, True
    if not isinstance(data, dict) or data.get("event") != ANCHOR_EVENT:
        return None, True
    try:
        seq = data["seq"]
        link = data["link_hash"]
        stamp = data["anchored_at"]
        mac = data["mac"]
        org_id = UUID(str(data["org_id"]))
        shaped = (
            isinstance(seq, int)
            and not isinstance(seq, bool)
            and seq >= 1
            and isinstance(link, str)
            and len(link) == 64
            and set(link) <= _HEX64
            and isinstance(stamp, str)
            and isinstance(mac, str)
        )
    except (KeyError, ValueError):
        return None, False
    if not shaped:
        return None, False
    anchor = Anchor(org_id, seq, link, stamp, mac)
    expected = anchor_mac(key, org_id, seq, link, stamp)
    return anchor, hmac.compare_digest(mac, expected)
