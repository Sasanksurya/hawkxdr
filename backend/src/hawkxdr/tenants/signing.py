"""Application signing secrets: issue, rotate, revoke and load.

An application may hold several active secrets, so a client can move to a new
one before the old one is revoked. Unlike API keys, secrets must be recoverable
to verify signatures, so they are encrypted rather than hashed.
"""

import secrets
from dataclasses import dataclass, field
from uuid import UUID

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.core.crypto import SecretBox
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import Application, AppSigningSecret
from hawkxdr.core.db.session import tenant_session
from hawkxdr.tenants.keys import parse_api_key
from hawkxdr.tenants.service import TenantError, VerifiedKey, find_api_key


@dataclass(frozen=True, slots=True)
class IssuedSecret:
    """A newly stored secret together with its raw value, available only now."""

    key_id: str
    raw: str = field(repr=False)


def _context(org_id: UUID, app_id: UUID, key_id: str) -> str:
    return f"hawkxdr:signing-secret:{org_id}:{app_id}:{key_id}"


def _store(session: AsyncSession, box: SecretBox, org_id: UUID, app_id: UUID) -> IssuedSecret:
    key_id = f"hsk_{secrets.token_hex(8)}"
    raw = f"hxs_{secrets.token_hex(32)}"
    session.add(
        AppSigningSecret(
            key_id=key_id,
            org_id=org_id,
            app_id=app_id,
            encrypted_secret=box.encrypt(raw.encode(), _context(org_id, app_id, key_id)),
            master_key_version=box.version,
        )
    )
    return IssuedSecret(key_id=key_id, raw=raw)


async def issue_signing_secret(
    factory: SessionFactory, box: SecretBox, org_id: UUID, app_id: UUID
) -> IssuedSecret:
    """Issue a secret for an application. Existing secrets stay valid."""
    async with tenant_session(factory, org_id) as session:
        found = await session.scalar(select(Application.id).where(Application.id == app_id))
        if found is None:
            raise TenantError("application not found")
        return _store(session, box, org_id, app_id)


async def rotate_signing_secret(
    factory: SessionFactory, box: SecretBox, org_id: UUID, key_id: str
) -> IssuedSecret:
    """Issue a replacement for an active secret. The old one works until revoked."""
    async with tenant_session(factory, org_id) as session:
        app_id = await session.scalar(
            select(AppSigningSecret.app_id).where(
                AppSigningSecret.key_id == key_id, AppSigningSecret.revoked_at.is_(None)
            )
        )
        if app_id is None:
            raise TenantError("active signing secret not found")
        return _store(session, box, org_id, app_id)


async def revoke_signing_secret(factory: SessionFactory, org_id: UUID, key_id: str) -> None:
    """Revoke a secret. Revoking again keeps the original revocation time."""
    async with tenant_session(factory, org_id) as session:
        revoked = await session.scalar(
            update(AppSigningSecret)
            .where(AppSigningSecret.key_id == key_id)
            .values(revoked_at=func.coalesce(AppSigningSecret.revoked_at, func.now()))
            .returning(AppSigningSecret.key_id)
        )
        if revoked is None:
            raise TenantError("signing secret not found")


async def _find_secret(session: AsyncSession, app_id: UUID, key_id: str) -> AppSigningSecret | None:
    return await session.scalar(
        select(AppSigningSecret).where(
            AppSigningSecret.key_id == key_id,
            AppSigningSecret.app_id == app_id,
            AppSigningSecret.revoked_at.is_(None),
        )
    )


def open_secret(box: SecretBox, stored: AppSigningSecret) -> str:
    """Decrypt a stored secret.

    Raises :class:`~hawkxdr.core.crypto.DecryptionError` if the value cannot be
    decrypted, which is a server fault rather than a bad request.
    """
    context = _context(stored.org_id, stored.app_id, stored.key_id)
    return box.decrypt(stored.encrypted_secret, context, stored.master_key_version).decode()


async def load_signing_secret(
    factory: SessionFactory, box: SecretBox, org_id: UUID, app_id: UUID, key_id: str
) -> str | None:
    """Return the raw secret if ``key_id`` is active for this application."""
    async with tenant_session(factory, org_id) as session:
        stored = await _find_secret(session, app_id, key_id)
    return None if stored is None else open_secret(box, stored)


@dataclass(frozen=True, slots=True)
class Credentials:
    """What a signed request is checked against."""

    identity: VerifiedKey
    signing_secret: AppSigningSecret | None
    """Still encrypted. ``None`` if the key ID is not active for the application."""


async def load_credentials(
    factory: SessionFactory, api_key: str, key_id: str
) -> Credentials | None:
    """Look up an API key and its application's signing secret in one transaction.

    Returns ``None`` if the API key is unknown, revoked or expired. Nothing else
    is checked here: the caller decides what the key and secret may do.
    """
    parsed = parse_api_key(api_key)
    if parsed is None:
        return None
    async with tenant_session(factory, parsed.org_id) as session:
        identity = await find_api_key(session, parsed, api_key)
        if identity is None:
            return None
        return Credentials(identity, await _find_secret(session, identity.app_id, key_id))
