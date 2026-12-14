"""Tenant administration and API key verification.

Every operation runs in a transaction scoped to one organization.
"""

import hmac
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from uuid import UUID, uuid4

from sqlalchemy import func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import ApiKey, Application, Organization
from hawkxdr.core.db.session import tenant_session
from hawkxdr.tenants.keys import ParsedKey, generate_api_key, hash_api_key, parse_api_key

# Limits how often a busy key rewrites its row.
LAST_USED_RESOLUTION = timedelta(minutes=1)


class TenantError(Exception):
    """An administrative operation was refused."""


@dataclass(frozen=True, slots=True)
class IssuedKey:
    """A newly stored key together with its raw value, available only now."""

    key_id: UUID
    raw: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class VerifiedKey:
    """The identity proven by a valid API key."""

    key_id: UUID
    org_id: UUID
    app_id: UUID
    scopes: tuple[str, ...]


def _require_name(name: str) -> str:
    cleaned = name.strip()
    if not 1 <= len(cleaned) <= 200:
        raise TenantError("name must be 1 to 200 characters")
    return cleaned


async def create_organization(factory: SessionFactory, name: str) -> UUID:
    """Create a tenant and return its ID."""
    organization = Organization(id=uuid4(), name=_require_name(name))
    async with tenant_session(factory, organization.id) as session:
        session.add(organization)
    return organization.id


async def create_application(factory: SessionFactory, org_id: UUID, name: str) -> UUID:
    """Create an application in an existing organization and return its ID."""
    application = Application(id=uuid4(), org_id=org_id, name=_require_name(name))
    try:
        async with tenant_session(factory, org_id) as session:
            if await session.get(Organization, org_id) is None:
                raise TenantError("organization not found")
            session.add(application)
    except IntegrityError as error:
        raise TenantError("an application with this name already exists") from error
    return application.id


def _store_key(
    session: AsyncSession,
    *,
    org_id: UUID,
    app_id: UUID,
    name: str,
    scopes: Sequence[str],
    lifetime: timedelta | None,
) -> IssuedKey:
    generated = generate_api_key(org_id)
    key = ApiKey(
        id=uuid4(),
        org_id=org_id,
        app_id=app_id,
        name=name,
        key_prefix=generated.prefix,
        key_hash=generated.key_hash,
        scopes=list(scopes),
        # Database time, the same clock that later judges expiry.
        expires_at=None if lifetime is None else func.now() + lifetime,
    )
    session.add(key)
    return IssuedKey(key_id=key.id, raw=generated.raw)


async def issue_api_key(
    factory: SessionFactory,
    org_id: UUID,
    app_id: UUID,
    name: str,
    scopes: Sequence[str] = (),
    lifetime: timedelta | None = None,
) -> IssuedKey:
    """Issue a key for an application. Existing keys stay valid."""
    cleaned = _require_name(name)
    if lifetime is not None and lifetime <= timedelta(0):
        raise TenantError("lifetime must be positive")
    async with tenant_session(factory, org_id) as session:
        found = await session.scalar(select(Application.id).where(Application.id == app_id))
        if found is None:
            raise TenantError("application not found")
        return _store_key(
            session,
            org_id=org_id,
            app_id=app_id,
            name=cleaned,
            scopes=scopes,
            lifetime=lifetime,
        )


async def rotate_api_key(factory: SessionFactory, org_id: UUID, key_id: UUID) -> IssuedKey:
    """Issue a replacement for an active key, with the same name, scopes and lifetime.

    The old key keeps working until it is revoked or expires.
    """
    async with tenant_session(factory, org_id) as session:
        active = or_(ApiKey.expires_at.is_(None), ApiKey.expires_at > func.now())
        old = await session.scalar(
            select(ApiKey).where(ApiKey.id == key_id, ApiKey.revoked_at.is_(None), active)
        )
        if old is None:
            raise TenantError("active API key not found")
        return _store_key(
            session,
            org_id=org_id,
            app_id=old.app_id,
            name=old.name,
            scopes=old.scopes,
            lifetime=None if old.expires_at is None else old.expires_at - old.created_at,
        )


async def revoke_api_key(factory: SessionFactory, org_id: UUID, key_id: UUID) -> None:
    """Revoke a key. Revoking again keeps the original revocation time."""
    async with tenant_session(factory, org_id) as session:
        revoked = await session.scalar(
            update(ApiKey)
            .where(ApiKey.id == key_id)
            .values(revoked_at=func.coalesce(ApiKey.revoked_at, func.now()))
            .returning(ApiKey.id)
        )
        if revoked is None:
            raise TenantError("API key not found")


async def find_api_key(session: AsyncSession, parsed: ParsedKey, raw: str) -> VerifiedKey | None:
    """Return the key's identity, or ``None`` if unknown, revoked or expired.

    ``session`` must be restricted to ``parsed.org_id``. Database errors propagate,
    so a check that cannot run never accepts a key.
    """
    presented = hash_api_key(raw)
    stale = or_(
        ApiKey.last_used_at.is_(None),
        ApiKey.last_used_at < func.now() - LAST_USED_RESOLUTION,
    )
    candidates = await session.execute(
        select(ApiKey, stale).where(
            ApiKey.key_prefix == parsed.prefix,
            ApiKey.revoked_at.is_(None),
            or_(ApiKey.expires_at.is_(None), ApiKey.expires_at > func.now()),
        )
    )
    for key, is_stale in candidates:
        if not hmac.compare_digest(key.key_hash, presented):
            continue
        # Not on every request: that costs a round trip to change nothing.
        if is_stale:
            await session.execute(
                update(ApiKey).where(ApiKey.id == key.id, stale).values(last_used_at=func.now())
            )
        return VerifiedKey(
            key_id=key.id, org_id=key.org_id, app_id=key.app_id, scopes=tuple(key.scopes)
        )
    return None


async def verify_api_key(factory: SessionFactory, raw: str) -> VerifiedKey | None:
    """Look up a presented key in a transaction of its own. See ``find_api_key``."""
    parsed = parse_api_key(raw)
    if parsed is None:
        return None
    async with tenant_session(factory, parsed.org_id) as session:
        return await find_api_key(session, parsed, raw)
    presented = hash_api_key(raw)
    stale = or_(
        ApiKey.last_used_at.is_(None),
        ApiKey.last_used_at < func.now() - LAST_USED_RESOLUTION,
    )
    async with tenant_session(factory, parsed.org_id) as session:
        candidates = await session.execute(
            select(ApiKey, stale).where(
                ApiKey.key_prefix == parsed.prefix,
                ApiKey.revoked_at.is_(None),
                or_(ApiKey.expires_at.is_(None), ApiKey.expires_at > func.now()),
            )
        )
        for key, is_stale in candidates:
            if not hmac.compare_digest(key.key_hash, presented):
                continue
            # Not on every request: that costs a round trip to change nothing.
            if is_stale:
                await session.execute(
                    update(ApiKey).where(ApiKey.id == key.id, stale).values(last_used_at=func.now())
                )
            return VerifiedKey(
                key_id=key.id, org_id=key.org_id, app_id=key.app_id, scopes=tuple(key.scopes)
            )
    return None
