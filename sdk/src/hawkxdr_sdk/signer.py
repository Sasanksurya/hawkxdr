r"""Build the headers that authenticate one request.

Signature: hex ``HMAC-SHA256(secret, "v1\n" + method + "\n" + path + "\n" +
timestamp + "\n" + nonce + "\n" + sha256_hex(body))``.
"""

import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class Signer:
    """Credentials for one application."""

    api_key: str = field(repr=False)
    key_id: str
    signing_secret: str = field(repr=False)

    def headers(
        self,
        method: str,
        path: str,
        body: bytes,
        *,
        timestamp: int | None = None,
        nonce: str | None = None,
    ) -> dict[str, str]:
        """Return the authentication headers for exactly these bytes.

        ``path`` is the URL path the server receives, without a query string.
        Call again for every attempt: the server accepts each nonce once.
        """
        sent_at = str(int(time.time()) if timestamp is None else timestamp)
        unique = secrets.token_hex(16) if nonce is None else nonce
        canonical = "\n".join(
            ("v1", method.upper(), path, sent_at, unique, hashlib.sha256(body).hexdigest())
        )
        signature = hmac.new(
            self.signing_secret.encode(), canonical.encode(), hashlib.sha256
        ).hexdigest()
        return {
            "Authorization": f"Bearer {self.api_key}",
            "X-HawkXDR-Key-Id": self.key_id,
            "X-HawkXDR-Timestamp": sent_at,
            "X-HawkXDR-Nonce": unique,
            "X-HawkXDR-Signature": signature,
        }
