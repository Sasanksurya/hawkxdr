"""Partition management, triggers and migration consistency."""

from collections.abc import AsyncIterator
from typing import Any
from uuid import uuid4

import pytest
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import Connection, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import Base, Organization
from hawkxdr.core.db.session import tenant_session
from tests.conftest import Postgres, Tenant, alembic


@pytest.fixture
async def owner(postgres: Postgres) -> AsyncIterator[AsyncEngine]:
    engine = create_async_engine(postgres.owner_url)
    yield engine
    await engine.dispose()


async def _partitions(engine: AsyncEngine) -> set[str]:
    async with engine.connect() as connection:
        names = await connection.scalars(
            text(
                "SELECT inhrelid::regclass::text FROM pg_inherits "
                "WHERE inhparent = 'public.events'::regclass"
            )
        )
        return set(names)


async def test_migration_creates_current_and_future_months(owner: AsyncEngine) -> None:
    async with owner.connect() as connection:
        expected = await connection.scalars(
            text(
                "SELECT 'events_' || to_char(date_trunc('month', now() AT TIME ZONE 'UTC') "
                '+ make_interval(months => n), \'"y"YYYY"m"MM\') FROM generate_series(0, 3) n'
            )
        )
        wanted = set(expected)
    assert wanted <= await _partitions(owner)


async def test_partition_function_is_idempotent_and_secured(
    owner: AsyncEngine, engine: AsyncEngine
) -> None:
    async with owner.begin() as connection:
        for _ in range(2):
            name = await connection.scalar(
                text("SELECT public.create_events_partition('2031-12-15')")
            )
            assert name == "events_y2031m12"
        bounds = await connection.scalar(
            text("SELECT pg_get_expr(relpartbound, oid) FROM pg_class WHERE relname = :n"),
            {"n": name},
        )
    assert "2031-12-01" in bounds
    assert "2032-01-01" in bounds
    assert name in await _partitions(owner)
    async with engine.connect() as connection:
        with pytest.raises(DBAPIError, match="permission denied"):
            await connection.execute(text("SELECT * FROM events_y2031m12"))


async def test_partition_cannot_be_queried_directly(
    engine: AsyncEngine, owner: AsyncEngine
) -> None:
    partition = min(await _partitions(owner))
    async with engine.connect() as connection:
        with pytest.raises(DBAPIError, match="permission denied"):
            await connection.execute(text(f"SELECT * FROM {partition}"))


async def test_updated_at_advances(factory: SessionFactory, tenant: Tenant) -> None:
    async with tenant_session(factory, tenant.org_id) as session:
        organization = await session.get_one(Organization, tenant.org_id)
        organization.name = uuid4().hex
    async with tenant_session(factory, tenant.org_id) as session:
        organization = await session.get_one(Organization, tenant.org_id)
        assert organization.updated_at > organization.created_at


def _differences(connection: Connection) -> list[Any]:
    def include(obj: object, name: str | None, type_: str, *_: object) -> bool:
        return not (type_ == "table" and name is not None and name.startswith("events_y"))

    context = MigrationContext.configure(connection, opts={"include_object": include})
    return list(compare_metadata(context, Base.metadata))


async def test_models_match_migrations(owner: AsyncEngine) -> None:
    async with owner.connect() as connection:
        assert await connection.run_sync(_differences) == []


async def test_downgrade_and_upgrade_round_trip(postgres: Postgres) -> None:
    database = f"roundtrip_{uuid4().hex}"
    admin = create_async_engine(postgres.superuser_url, isolation_level="AUTOCOMMIT")
    try:
        async with admin.connect() as connection:
            await connection.execute(text(f"CREATE DATABASE {database} OWNER hawkxdr_owner"))
        superuser = create_async_engine(
            postgres.url("postgres", postgres.superuser_password, database)
        )
        async with superuser.begin() as connection:
            await connection.execute(text("ALTER SCHEMA public OWNER TO hawkxdr_owner"))
        await superuser.dispose()
        url = postgres.url("hawkxdr_owner", postgres.owner_password, database)
        for command in (("upgrade", "head"), ("downgrade", "base"), ("upgrade", "head")):
            alembic(url, *command)
    finally:
        await admin.dispose()
