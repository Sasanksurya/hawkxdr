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
from hawkxdr.tenants.service import TenantError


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


async def load_signing_secret(
    factory: SessionFactory, box: SecretBox, org_id: UUID, app_id: UUID, key_id: str
) -> str | None:
    """Return the raw secret if ``key_id`` is active for this application.

    Raises :class:`~hawkxdr.core.crypto.DecryptionError` if the stored value
    cannot be decrypted, which is a server fault rather than a bad request.
    """
    async with tenant_session(factory, org_id) as session:
        row = await session.scalar(
            select(AppSigningSecret).where(
                AppSigningSecret.key_id == key_id,
                AppSigningSecret.app_id == app_id,
                AppSigningSecret.revoked_at.is_(None),
            )
        )
    if row is None:
        return None
    context = _context(org_id, app_id, key_id)
    return box.decrypt(row.encrypted_secret, context, row.master_key_version).decode()
