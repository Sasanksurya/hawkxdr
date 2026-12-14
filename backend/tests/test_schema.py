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
from tests.conftest import Postgres, Tenant, alembic, scratch_database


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


async def test_guard_decisions_are_partitioned_like_events(
    engine: AsyncEngine, owner: AsyncEngine
) -> None:
    async with owner.begin() as connection:
        await connection.execute(text("SELECT public.ensure_partitions(3)"))
        partitions = list(
            await connection.scalars(
                text(
                    "SELECT inhrelid::regclass::text FROM pg_inherits "
                    "WHERE inhparent = 'public.guard_decisions'::regclass"
                )
            )
        )
    assert len(partitions) >= 4
    async with engine.connect() as connection:
        with pytest.raises(DBAPIError, match="permission denied"):
            await connection.execute(text(f"SELECT * FROM {min(partitions)}"))
    async with engine.connect() as connection:
        with pytest.raises(DBAPIError, match="permission denied"):
            await connection.execute(text("SELECT public.ensure_partitions(1)"))


async def test_updated_at_advances(factory: SessionFactory, tenant: Tenant) -> None:
    async with tenant_session(factory, tenant.org_id) as session:
        organization = await session.get_one(Organization, tenant.org_id)
        organization.name = uuid4().hex
    async with tenant_session(factory, tenant.org_id) as session:
        organization = await session.get_one(Organization, tenant.org_id)
        assert organization.updated_at > organization.created_at


def _differences(connection: Connection) -> list[Any]:
    def include(obj: object, name: str | None, type_: str, *_: object) -> bool:
        partitions = ("events_y", "guard_decisions_y")
        return not (type_ == "table" and name is not None and name.startswith(partitions))

    context = MigrationContext.configure(connection, opts={"include_object": include})
    return list(compare_metadata(context, Base.metadata))


async def test_models_match_migrations(owner: AsyncEngine) -> None:
    async with owner.connect() as connection:
        assert await connection.run_sync(_differences) == []


async def test_downgrade_and_upgrade_round_trip(postgres: Postgres) -> None:
    async with scratch_database(postgres) as database:
        url = postgres.url("hawkxdr_owner", postgres.owner_password, database)
        for command in (("upgrade", "head"), ("downgrade", "base"), ("upgrade", "head")):
            alembic(url, *command)


async def test_upgrade_backfills_existing_decisions(postgres: Postgres) -> None:
    """Rows written before 0006 get their action as the decided one, despite forced RLS."""
    async with scratch_database(postgres) as database:
        url = postgres.url("hawkxdr_owner", postgres.owner_password, database)
        alembic(url, "upgrade", "0005")
        superuser = create_async_engine(
            postgres.url("postgres", postgres.superuser_password, database)
        )
        try:
            org_id, app_id = uuid4(), uuid4()
            ids = {"org": org_id, "app": app_id}
            async with superuser.begin() as connection:
                for statement in (
                    "INSERT INTO organizations (id, name) VALUES (:org, 'o')",
                    "INSERT INTO applications (id, org_id, name) VALUES (:app, :org, 'a')",
                    "INSERT INTO guard_decisions (org_id, app_id, stage, action, engine_error, "
                    "matches, content_sha256, content_length) "
                    "VALUES (:org, :app, 'input', 'block', false, '[]', 'h', 1)",
                ):
                    await connection.execute(text(statement), ids)
            alembic(url, "upgrade", "head")
            async with superuser.connect() as connection:
                row = (
                    await connection.execute(
                        text(
                            "SELECT action, decided_action, enforcement, dry_run, bypassed "
                            "FROM guard_decisions"
                        )
                    )
                ).one()
                forced = await connection.scalar(
                    text(
                        "SELECT relforcerowsecurity FROM pg_class "
                        "WHERE oid = 'public.guard_decisions'::regclass"
                    )
                )
        finally:
            await superuser.dispose()
    assert tuple(row) == ("block", "block", "block", False, False)
    assert forced


async def test_incidents_from_before_evidence_are_unavailable(postgres: Postgres) -> None:
    async with scratch_database(postgres) as database:
        url = postgres.url("hawkxdr_owner", postgres.owner_password, database)
        alembic(url, "upgrade", "0007")
        superuser = create_async_engine(
            postgres.url("postgres", postgres.superuser_password, database)
        )
        try:
            org_id = uuid4()
            insert = (
                "INSERT INTO incidents (org_id, rule_id, correlation_key, title, severity, "
                "first_seen, last_seen, item_count, active) "
                "VALUES (:org, 'r', :key, 't', 'low', now(), now(), 1, false)"
            )
            async with superuser.begin() as connection:
                await connection.execute(
                    text("INSERT INTO organizations (id, name) VALUES (:org, 'o')"), {"org": org_id}
                )
                await connection.execute(text(insert), {"org": org_id, "key": "old"})
            alembic(url, "upgrade", "head")
            async with superuser.begin() as connection:
                await connection.execute(text(insert), {"org": org_id, "key": "new"})
                rows = await connection.execute(
                    text("SELECT correlation_key, evidence_status FROM incidents ORDER BY 1")
                )
                statuses = [tuple(row) for row in rows]
        finally:
            await superuser.dispose()
    assert statuses == [("new", "pending"), ("old", "unavailable")]
