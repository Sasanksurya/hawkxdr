"""Alembic environment. Runs as the schema owner (MIGRATION_DATABASE_URL)."""

import asyncio

from alembic import context
from sqlalchemy import Connection, pool, text
from sqlalchemy.ext.asyncio import create_async_engine

from hawkxdr.core.db.models import Base
from hawkxdr.core.db.partitions import MONTHS_AHEAD
from hawkxdr.core.logging import configure_logging
from hawkxdr.core.settings import MigrationSettings


def _run(connection: Connection) -> None:
    context.configure(connection=connection, target_metadata=Base.metadata)
    with context.begin_transaction():
        context.run_migrations()
        # Every upgrade run tops up the events partitions, even with no new revision.
        function = "public.ensure_events_partitions(integer)"
        if connection.scalar(text("SELECT to_regprocedure(:f) IS NOT NULL"), {"f": function}):
            connection.execute(
                text("SELECT public.ensure_events_partitions(:n)"), {"n": MONTHS_AHEAD}
            )


async def _main() -> None:
    url = MigrationSettings().migration_database_url.get_secret_value()
    engine = create_async_engine(url, poolclass=pool.NullPool)
    async with engine.connect() as connection:
        await connection.run_sync(_run)
        await connection.commit()
    await engine.dispose()


configure_logging()
asyncio.run(_main())
