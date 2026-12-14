"""Monthly partitions of ``events`` and ``guard_decisions``. Requires the owner role."""

from sqlalchemy import pool, text
from sqlalchemy.ext.asyncio import create_async_engine

MONTHS_AHEAD = 3


async def ensure_partitions(owner_url: str, months_ahead: int = MONTHS_AHEAD) -> None:
    """Create any missing partition from the current month to ``months_ahead``."""
    engine = create_async_engine(owner_url, poolclass=pool.NullPool, hide_parameters=True)
    try:
        async with engine.begin() as connection:
            await connection.execute(
                text("SELECT public.ensure_partitions(:n)"), {"n": months_ahead}
            )
    finally:
        await engine.dispose()
