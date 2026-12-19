"""Read and change an organization's guard settings."""

from dataclasses import asdict, replace
from typing import Any
from uuid import UUID

import structlog
from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import (
    GuardSettingsChange,
    Organization,
    TenantGuardSettingsRecord,
)
from hawkxdr.core.db.session import tenant_session
from hawkxdr.guard.base import Enforcement, FailMode, TenantGuardSettings
from hawkxdr.tenants.service import TenantError, clean_actor

log = structlog.get_logger(__name__)


def _to_settings(record: TenantGuardSettingsRecord) -> TenantGuardSettings:
    # An unknown value raises, so a check fails rather than guess.
    return TenantGuardSettings(
        enforcement=Enforcement(record.enforcement),
        fail_mode=FailMode(record.fail_mode),
        dry_run=record.dry_run,
        kill_switch=record.kill_switch,
    )


async def load(factory: SessionFactory, org_id: UUID) -> TenantGuardSettings:
    """Return the stored settings, or the defaults when none were ever set."""
    async with tenant_session(factory, org_id) as session:
        record = await session.get(TenantGuardSettingsRecord, org_id)
        return TenantGuardSettings() if record is None else _to_settings(record)


async def _require_organization(session: AsyncSession, org_id: UUID) -> None:
    if await session.scalar(select(Organization.id).where(Organization.id == org_id)) is None:
        raise TenantError("organization not found")


async def show(factory: SessionFactory, org_id: UUID) -> TenantGuardSettings:
    """Like ``load``, but refuse an organization that does not exist."""
    async with tenant_session(factory, org_id) as session:
        await _require_organization(session, org_id)
    return await load(factory, org_id)


async def change_in(
    session: AsyncSession,
    org_id: UUID,
    actor: str,
    *,
    enforcement: Enforcement | None = None,
    fail_mode: FailMode | None = None,
    dry_run: bool | None = None,
    kill_switch: bool | None = None,
) -> tuple[TenantGuardSettings, dict[str, Any]]:
    """Apply the given fields inside the caller's transaction; return the new settings and changes.

    ``None`` leaves a field as is. The history row is written in the same transaction. The
    caller logs ``guard_settings_changed`` after its commit. ``changes`` is empty when nothing
    differed (nothing is written then).
    """
    actor = clean_actor(actor)
    requested: dict[str, Any] = {
        name: value
        for name, value in (
            ("enforcement", enforcement),
            ("fail_mode", fail_mode),
            ("dry_run", dry_run),
            ("kill_switch", kill_switch),
        )
        if value is not None
    }
    if not requested:
        raise TenantError("nothing to change")

    await _require_organization(session, org_id)
    await session.execute(
        insert(TenantGuardSettingsRecord).values(org_id=org_id).on_conflict_do_nothing()
    )
    # Locked, so concurrent changes are recorded one after the other.
    record = await session.scalar(
        select(TenantGuardSettingsRecord)
        .where(TenantGuardSettingsRecord.org_id == org_id)
        .with_for_update()
    )
    assert record is not None  # noqa: S101 - inserted above if it was missing
    before = _to_settings(record)
    after = replace(before, **requested)
    old, new = asdict(before), asdict(after)
    changes = {name: {"from": old[name], "to": new[name]} for name in old if old[name] != new[name]}
    if changes:
        await session.execute(
            update(TenantGuardSettingsRecord)
            .where(TenantGuardSettingsRecord.org_id == org_id)
            .values(**requested)
        )
        session.add(GuardSettingsChange(org_id=org_id, actor=actor, changes=changes))
    return after, changes


async def change(
    factory: SessionFactory,
    org_id: UUID,
    actor: str,
    *,
    enforcement: Enforcement | None = None,
    fail_mode: FailMode | None = None,
    dry_run: bool | None = None,
    kill_switch: bool | None = None,
) -> TenantGuardSettings:
    """Apply the given fields, recording who changed what. ``None`` leaves a field as is.

    The history row is written in the same transaction as the change.
    """
    async with tenant_session(factory, org_id) as session:
        after, changes = await change_in(
            session,
            org_id,
            actor,
            enforcement=enforcement,
            fail_mode=fail_mode,
            dry_run=dry_run,
            kill_switch=kill_switch,
        )

    if changes:
        # After the commit, so the log never reports a change that did not happen.
        log.warning(
            "guard_settings_changed", org_id=str(org_id), actor=clean_actor(actor), changes=changes
        )
    return after
