"""Server side of request signing.

The client side lives in ``sdk/`` and is deliberately independent; the tests
sign with the SDK and verify here, so the two cannot drift apart unnoticed.
"""

import hashlib
import hmac


def expected_signature(
    secret: str, *, method: str, path: str, timestamp: str, nonce: str, body: bytes
) -> str:
    """Return the hex HMAC-SHA256 over the ``v1`` canonical request."""
    canonical = "\n".join(("v1", method, path, timestamp, nonce, hashlib.sha256(body).hexdigest()))
    return hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
