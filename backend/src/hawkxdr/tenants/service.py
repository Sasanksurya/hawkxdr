"""Tenant administration and API key verification.

Every operation runs in a transaction scoped to one organization.
"""

import hmac
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from uuid import UUID, uuid4

from sqlalchemy import ColumnElement, func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.core import actors
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import ApiKey, Application, Organization
from hawkxdr.core.db.session import tenant_session
from hawkxdr.tenants.keys import ParsedKey, generate_api_key, hash_api_key, parse_api_key

# Limits how often a busy key rewrites its row.
LAST_USED_RESOLUTION = timedelta(minutes=1)


class TenantError(Exception):
    """An administrative operation was refused."""


MAX_ACTOR_LENGTH = 200


def clean_actor(actor: str) -> str:
    """Return the self-declared name of who is making a change, or refuse it."""
    actor = actor.strip()
    if not actor or len(actor) > MAX_ACTOR_LENGTH or not actor.isprintable():
        raise TenantError(f"actor must be 1 to {MAX_ACTOR_LENGTH} printable characters")
    return actor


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


async def revoke_api_key_in(session: AsyncSession, key_id: UUID, revoked_by: str) -> None:
    """Revoke a key inside the caller's transaction.

    Revoking again keeps the first time and the first revoker.

    ``revoked_by`` is ``actors.operator_actor(...)`` (verified) or ``actors.cli_actor(...)``
    (self-declared); any other text is refused.
    """
    try:
        actors.require_revoker(revoked_by)
    except ValueError as error:
        raise TenantError(str(error)) from None
    revoked = await session.scalar(
        update(ApiKey)
        .where(ApiKey.id == key_id)
        .values(
            revoked_at=func.coalesce(ApiKey.revoked_at, func.now()),
            revoked_by=func.coalesce(ApiKey.revoked_by, revoked_by),
        )
        .returning(ApiKey.id)
    )
    if revoked is None:
        raise TenantError("API key not found")


async def revoke_api_key(factory: SessionFactory, org_id: UUID, key_id: UUID, actor: str) -> None:
    """Revoke a key from the admin command line. The actor is self-declared, never verified.

    Revoking again keeps the original revocation time and revoker.
    """
    revoked_by = actors.cli_actor(clean_actor(actor))
    async with tenant_session(factory, org_id) as session:
        await revoke_api_key_in(session, key_id, revoked_by)


def active_key_clause() -> ColumnElement[bool]:
    """Return the condition for a usable key: not revoked and not expired (database clock).

    ``find_api_key`` and the executor's verify step both use it.
    """
    return ApiKey.revoked_at.is_(None) & or_(
        ApiKey.expires_at.is_(None), ApiKey.expires_at > func.now()
    )


async def key_is_active(session: AsyncSession, key_id: UUID) -> bool:
    """Whether API authentication would still accept the key with this ID (it checks the hash)."""
    found = await session.scalar(select(ApiKey.id).where(ApiKey.id == key_id, active_key_clause()))
    return found is not None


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
        select(ApiKey, stale).where(ApiKey.key_prefix == parsed.prefix, active_key_clause())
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
