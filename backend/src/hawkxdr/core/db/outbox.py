"""The one question the API may ask about every tenant's outbox."""

from sqlalchemy import func, select

from hawkxdr.core.db.engine import SessionFactory


async def unpublished_count(factory: SessionFactory, up_to: int) -> int:
    """Count rows waiting for the relay, across tenants, stopping at ``up_to``.

    Row-level security hides other tenants from ``hawkxdr_app``, so a definer
    function does the counting and returns nothing but the number.
    """
    async with factory() as session:
        result = await session.execute(select(func.public.unpublished_outbox_count(up_to)))
        return int(result.scalar_one())
