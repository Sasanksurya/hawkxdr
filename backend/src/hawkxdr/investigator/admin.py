"""Switch the investigator on or off for an organization and set its limits."""

from uuid import UUID

import structlog
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import InvestigatorTenantSettings, Organization
from hawkxdr.core.db.session import tenant_session
from hawkxdr.tenants.service import TenantError, clean_actor

log = structlog.get_logger(__name__)


async def change(
    factory: SessionFactory,
    org_id: UUID,
    actor: str,
    *,
    enabled: bool | None = None,
    daily_tokens: int | None = None,
    hourly_requests: int | None = None,
    clear_limits: bool = False,
) -> None:
    """Apply the given fields. ``None`` leaves one as it is; ``clear_limits`` restores defaults.

    Turning it on lets masked incident data of this organization go to the configured model
    provider. The change is logged with the organization and the actor, and no content.
    """
    actor = clean_actor(actor)
    values: dict[str, object] = {}
    if enabled is not None:
        values["enabled"] = enabled
    if clear_limits:
        if daily_tokens is not None or hourly_requests is not None:
            raise TenantError("--clear-limits cannot be combined with a limit")
        values |= {"daily_token_budget": None, "hourly_request_limit": None}
    if daily_tokens is not None:
        values["daily_token_budget"] = daily_tokens
    if hourly_requests is not None:
        values["hourly_request_limit"] = hourly_requests
    if not values:
        raise TenantError("nothing to change")
    async with tenant_session(factory, org_id) as session:
        found = await session.scalar(select(Organization.id).where(Organization.id == org_id))
        if found is None:
            raise TenantError("organization not found")
        await session.execute(
            insert(InvestigatorTenantSettings)
            .values(org_id=org_id, **values)
            .on_conflict_do_update(index_elements=[InvestigatorTenantSettings.org_id], set_=values)
        )
    log.info(
        "investigator_settings_changed", org_id=str(org_id), actor=actor, fields=sorted(values)
    )
