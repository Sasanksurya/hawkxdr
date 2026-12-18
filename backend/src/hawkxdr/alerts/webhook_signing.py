"""Signatures on generic webhooks: HMAC-SHA256 over ``<timestamp>.<raw body>``."""

import base64
import hashlib
import hmac
import secrets

SIGNATURE_HEADER = "X-HawkXDR-Signature"
TIMESTAMP_HEADER = "X-HawkXDR-Timestamp"
DELIVERY_HEADER = "X-HawkXDR-Delivery-Id"
KEY_PREFIX = "whsec_"


def generate_signing_key() -> str:
    """Return a new random key. It is shown once and stored encrypted."""
    return KEY_PREFIX + base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")


def sign(key: str, timestamp: int, body: bytes) -> str:
    """Return the hex signature of ``body`` at ``timestamp``."""
    message = str(timestamp).encode() + b"." + body
    return hmac.new(key.encode(), message, hashlib.sha256).hexdigest()


def signature_header(key: str, timestamp: int, body: bytes) -> str:
    """Return the ``t=...,v1=...`` header value."""
    return f"t={timestamp},v1={sign(key, timestamp, body)}"


def verify(key: str, header: str, body: bytes, now: int, tolerance: int = 300) -> bool:
    """Check a header the way a receiver should: the time window, then a constant-time compare."""
    fields = dict(part.split("=", 1) for part in header.split(",") if "=" in part)
    try:
        timestamp = int(fields["t"])
    except (KeyError, ValueError):
        return False
    if abs(now - timestamp) > tolerance:
        return False
    return hmac.compare_digest(sign(key, timestamp, body), fields.get("v1", ""))
