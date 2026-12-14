"""Tenant-scoped transactions."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import UUID

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.core.db.engine import SessionFactory

ORG_SETTING = "app.current_org_id"


@asynccontextmanager
async def tenant_session(factory: SessionFactory, org_id: UUID) -> AsyncIterator[AsyncSession]:
    """Open one transaction restricted by row-level security to ``org_id``.

    The setting is transaction-local (``SET LOCAL`` semantics), so it never
    leaks to the next user of the connection. The transaction commits when the
    block exits normally and rolls back on error. Do not commit inside the block.
    """
    async with factory() as session, session.begin():
        # set_config(..., true) is SET LOCAL that accepts a bound parameter.
        await session.execute(
            text("SELECT set_config(:name, :value, true)"),
            {"name": ORG_SETTING, "value": str(org_id)},
        )
        yield session
