"""Authentication of a signed request. Every check must pass, or nothing is accepted."""

import asyncio
import hmac
import re
import time

from fastapi import Request
from redis.exceptions import RedisError

from hawkxdr.api.resources import Resources
from hawkxdr.core.signing import expected_signature
from hawkxdr.tenants import service, signing

# Extra nonce lifetime, for clock differences between API replicas.
NONCE_MARGIN_SECONDS = 60

KEY_ID_HEADER = "X-HawkXDR-Key-Id"
TIMESTAMP_HEADER = "X-HawkXDR-Timestamp"
NONCE_HEADER = "X-HawkXDR-Nonce"
SIGNATURE_HEADER = "X-HawkXDR-Signature"

HEADER_PATTERNS = {
    KEY_ID_HEADER: r"^hsk_[0-9a-f]{16}$",
    TIMESTAMP_HEADER: r"^[0-9]{1,12}$",
    NONCE_HEADER: r"^[A-Za-z0-9._~-]{16,64}$",
    SIGNATURE_HEADER: r"^[0-9a-f]{64}$",
}


class Rejected(Exception):
    """The request is not authentic. ``reason`` is for the server log only."""

    def __init__(self, reason: str) -> None:
        """Record why."""
        super().__init__(reason)
        self.reason = reason


class Unavailable(Exception):
    """A check or write could not run, so the request cannot be accepted."""

    def __init__(self, reason: str) -> None:
        """Record why."""
        super().__init__(reason)
        self.reason = reason


def _require_fresh(timestamp: str, tolerance_seconds: int) -> None:
    if abs(time.time() - int(timestamp)) > tolerance_seconds:
        raise Rejected("timestamp outside tolerance")


def _header(request: Request, name: str) -> str:
    value = request.headers.get(name, "")
    if not re.fullmatch(HEADER_PATTERNS[name], value):
        raise Rejected(f"missing or malformed {name}")
    return value


async def _claim_nonce(resources: Resources, key: str) -> bool:
    """Record a nonce, returning ``False`` if it was already used."""
    # A timestamp up to `tolerance` ahead stays acceptable for twice the tolerance,
    # so the nonce must be remembered at least that long.
    lifetime = 2 * resources.settings.signature_tolerance_seconds + NONCE_MARGIN_SECONDS
    try:
        async with asyncio.timeout(resources.settings.redis_timeout_seconds):
            return bool(await resources.redis.set(key, "1", nx=True, ex=lifetime))
    except (RedisError, OSError, TimeoutError) as error:
        raise Unavailable("nonce store unavailable") from error


async def authenticate(
    request: Request, resources: Resources, api_key: str | None, body: bytes, *, scope: str
) -> service.VerifiedKey:
    """Verify API key, scope, timestamp, signature and nonce, in that order.

    The nonce is recorded last, so only correctly signed requests write to Redis.
    """
    if api_key is None:
        raise Rejected("missing bearer API key")
    key_id = _header(request, KEY_ID_HEADER)
    timestamp = _header(request, TIMESTAMP_HEADER)
    nonce = _header(request, NONCE_HEADER)
    signature = _header(request, SIGNATURE_HEADER)

    # One transaction reads both. The checks below still run in the documented order.
    credentials = await signing.load_credentials(resources.sessions, api_key, key_id)
    if credentials is None:
        raise Rejected("API key unknown, revoked or expired")
    identity = credentials.identity
    if scope not in identity.scopes:
        raise Rejected(f"API key lacks scope {scope}")
    tolerance = resources.settings.signature_tolerance_seconds
    _require_fresh(timestamp, tolerance)
    if credentials.signing_secret is None:
        raise Rejected("signing key not active for this application")
    secret = signing.open_secret(resources.secret_box, credentials.signing_secret)
    expected = expected_signature(
        secret,
        method=request.method,
        path=request.url.path,
        timestamp=timestamp,
        nonce=nonce,
        body=body,
    )
    if not hmac.compare_digest(expected, signature):
        raise Rejected("signature mismatch")
    if not await _claim_nonce(resources, f"hawkxdr:nonce:{identity.app_id}:{nonce}"):
        raise Rejected("nonce already used")
    # Checked again: after slow checks, an earlier use of this nonce may have expired.
    _require_fresh(timestamp, tolerance)
    return identity
