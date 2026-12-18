"""Alert destinations: add, list, switch, remove, and load for sending.

The URL and the signing key are encrypted with the master key. The context binds each
ciphertext to its organization, destination and field, so one copied to another row, or
from the URL column to the key column, does not decrypt.
"""

from dataclasses import dataclass, field
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError

from hawkxdr.alerts.ssrf import Target
from hawkxdr.alerts.webhook_signing import generate_signing_key
from hawkxdr.core.crypto import DecryptionError, SecretBox
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import AlertDestination
from hawkxdr.core.db.session import tenant_session
from hawkxdr.guard.base import Severity
from hawkxdr.tenants.service import TenantError

URL_FIELD = "url"
KEY_FIELD = "signing_key"


class DestinationSecretError(Exception):
    """A stored secret could not be decrypted. Carries no secret and no URL."""


def context(org_id: UUID, destination_id: UUID, field_name: str) -> str:
    """Return the authenticated context of one encrypted field."""
    return f"hawkxdr:alert-destination:{org_id}:{destination_id}:{field_name}"


@dataclass(frozen=True, slots=True)
class Added:
    """A new destination. The signing key exists only here."""

    destination_id: UUID
    signing_key: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class Secrets:
    """A destination's decrypted secrets."""

    url: str = field(repr=False)
    signing_key: str | None = field(repr=False)


def decrypt(box: SecretBox, row: AlertDestination) -> Secrets:
    """Decrypt a destination's URL and key, or raise :class:`DestinationSecretError`."""
    try:
        url = box.decrypt(
            row.url_ciphertext, context(row.org_id, row.id, URL_FIELD), row.master_key_version
        ).decode()
        key = (
            None
            if row.signing_key_ciphertext is None
            else box.decrypt(
                row.signing_key_ciphertext,
                context(row.org_id, row.id, KEY_FIELD),
                row.master_key_version,
            ).decode()
        )
    except (DecryptionError, UnicodeDecodeError):
        raise DestinationSecretError from None
    return Secrets(url, key)


async def add(
    factory: SessionFactory,
    box: SecretBox,
    org_id: UUID,
    *,
    name: str,
    kind: str,
    target: Target,
    url: str,
    min_severity: Severity | None,
) -> Added:
    """Store a destination. ``target`` is the checked ``url``. A webhook gets a new key."""
    destination_id = uuid4()
    key = generate_signing_key() if kind == "webhook" else None
    row = AlertDestination(
        id=destination_id,
        org_id=org_id,
        name=name,
        kind=kind,
        min_severity=min_severity.value if min_severity else None,
        url_host=target.host,
        url_ciphertext=box.encrypt(url.encode(), context(org_id, destination_id, URL_FIELD)),
        signing_key_ciphertext=None
        if key is None
        else box.encrypt(key.encode(), context(org_id, destination_id, KEY_FIELD)),
        master_key_version=box.version,
    )
    try:
        async with tenant_session(factory, org_id) as session:
            session.add(row)
    except IntegrityError:
        raise TenantError("organization not found or name already used") from None
    return Added(destination_id, key)


async def list_destinations(factory: SessionFactory, org_id: UUID) -> list[dict[str, Any]]:
    """Return destinations without their URL, path or key. Only the host is shown."""
    async with tenant_session(factory, org_id) as session:
        rows = await session.scalars(
            select(AlertDestination).order_by(AlertDestination.created_at, AlertDestination.id)
        )
        return [
            {
                "id": str(row.id),
                "name": row.name,
                "kind": row.kind,
                "enabled": row.enabled,
                "min_severity": row.min_severity,
                "host": row.url_host,
                "created_at": row.created_at.isoformat(),
            }
            for row in rows
        ]


async def set_enabled(
    factory: SessionFactory, org_id: UUID, destination_id: UUID, enabled: bool
) -> None:
    """Switch a destination on or off."""
    async with tenant_session(factory, org_id) as session:
        found = await session.scalar(
            update(AlertDestination)
            .where(AlertDestination.id == destination_id)
            .values(enabled=enabled)
            .returning(AlertDestination.id)
        )
    if found is None:
        raise TenantError("destination not found")


async def remove(factory: SessionFactory, org_id: UUID, destination_id: UUID) -> None:
    """Delete a destination and its secrets. Its delivery records stay."""
    async with tenant_session(factory, org_id) as session:
        found = await session.scalar(
            delete(AlertDestination)
            .where(AlertDestination.id == destination_id)
            .returning(AlertDestination.id)
        )
    if found is None:
        raise TenantError("destination not found")


async def load(factory: SessionFactory, org_id: UUID, destination_id: UUID) -> AlertDestination:
    """Return one destination row, or raise :class:`TenantError`."""
    async with tenant_session(factory, org_id) as session:
        row = await session.get(AlertDestination, destination_id)
    if row is None:
        raise TenantError("destination not found")
    return row
