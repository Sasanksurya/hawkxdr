"""Tenant isolation, enforced by Postgres for the runtime role."""

from collections.abc import AsyncIterator
from uuid import UUID, uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from hawkxdr.core.db.engine import SessionFactory, create_engine, create_session_factory
from hawkxdr.core.db.models import Base, Event, EventKey
from hawkxdr.core.db.session import tenant_session
from hawkxdr.core.settings import DatabaseSettings
from tests.conftest import Postgres, Tenant

# Tables that hold no tenant data: one platform-wide counter, with no ID in it.
PLATFORM_TABLES = {"investigator_global_usage"}
# Tables the runtime role has no access to at all: the retention role writes them
# (stage 6d, ``tests/test_retention.py``).
NO_APP_ACCESS = {"retention_log"}
# Derived from the models, so a new table is covered (or fails) automatically.
TABLES = sorted(set(Base.metadata.tables) - PLATFORM_TABLES - NO_APP_ACCESS)
# What the runtime role may not do at all, so that history cannot be rewritten or
# settings removed without a record of it.
NO_UPDATE = {
    "guard_settings_changes",
    "incident_items",
    "incident_evidence",
    "correlation_signals",
    "mcp_tool_changes",
    "mcp_gateway_events",
    "investigations",
    "approval_records",
    "executions",
    "audit_chain",
}
# Tables where only these columns may be updated, whatever the row.
# The column a test may name where a table has no ``updated_at``.
UPDATE_ONLY = {
    "agent_tokens": "revoked_at",
    "investigations": "result_code",
    "operators": "disabled_at",
    "operator_tokens": "revoked_at",
    "approvals": "consumed_at",
    "approval_records": "reason",
    "executions": "outcome",
    "audit_chain": "link_hash",
}
NO_DELETE = {
    # Deleted only by the retention role (stage 6d).
    "events",
    "event_keys",
    "event_processing",
    "guard_decisions",
    "agent_tokens",
    "mcp_tool_changes",
    "mcp_gateway_events",
    "alert_deliveries",
    "guard_settings_changes",
    "tenant_guard_settings",
    "incidents",
    "incident_items",
    "incident_evidence",
    "investigations",
    "operators",
    "operator_tokens",
    "approvals",
    "approval_records",
    "executions",
    "audit_chain",
    "investigator_tenant_settings",
    "investigator_usage",
    "investigation_claims",
}


async def assert_refused(factory: SessionFactory, org_id: UUID, statement: str) -> None:
    with pytest.raises(DBAPIError, match="permission denied"):
        async with tenant_session(factory, org_id) as session:
            await session.execute(text(statement))


def org_column(table: str) -> str:
    return "id" if table == "organizations" else "org_id"


@pytest.mark.parametrize("table", TABLES)
async def test_select_sees_only_own_rows(
    factory: SessionFactory, tenant: Tenant, other_tenant: Tenant, table: str
) -> None:
    async with tenant_session(factory, tenant.org_id) as session:
        owners = await session.scalars(text(f"SELECT DISTINCT {org_column(table)} FROM {table}"))
        assert list(owners) == [tenant.org_id]


@pytest.mark.parametrize("table", TABLES)
async def test_cannot_update_or_delete_other_tenant(
    factory: SessionFactory, tenant: Tenant, other_tenant: Tenant, table: str
) -> None:
    where = f"WHERE {org_column(table)} = :org"
    victim = {"org": other_tenant.org_id}
    async with tenant_session(factory, tenant.org_id) as session:
        if table not in NO_UPDATE:
            column = UPDATE_ONLY.get(table, "updated_at")
            update = f"UPDATE {table} SET {column} = now() {where} RETURNING 1"
            assert (await session.execute(text(update), victim)).all() == []
        if table not in NO_DELETE:
            delete = f"DELETE FROM {table} {where} RETURNING 1"
            assert (await session.execute(text(delete), victim)).all() == []
    if table in NO_UPDATE or table in UPDATE_ONLY:
        await assert_refused(factory, tenant.org_id, f"UPDATE {table} SET org_id = org_id")
    if table in NO_DELETE:
        await assert_refused(factory, tenant.org_id, f"DELETE FROM {table}")
    async with tenant_session(factory, other_tenant.org_id) as session:
        assert await session.scalar(text(f"SELECT count(*) FROM {table}")) >= 1


@pytest.mark.parametrize("table", TABLES)
async def test_cannot_move_own_rows_to_other_tenant(
    factory: SessionFactory, tenant: Tenant, other_tenant: Tenant, table: str
) -> None:
    refusal = "permission denied" if table in NO_UPDATE | set(UPDATE_ONLY) else "row-level security"
    with pytest.raises(DBAPIError, match=refusal):
        async with tenant_session(factory, tenant.org_id) as session:
            await session.execute(
                text(f"UPDATE {table} SET {org_column(table)} = :org"),
                {"org": other_tenant.org_id},
            )


async def test_cannot_insert_for_other_tenant(
    factory: SessionFactory, tenant: Tenant, other_tenant: Tenant
) -> None:
    with pytest.raises(DBAPIError, match="row-level security"):
        async with tenant_session(factory, tenant.org_id) as session:
            session.add(
                Event(
                    org_id=other_tenant.org_id,
                    app_id=other_tenant.app_id,
                    event_id=uuid4().hex,
                    type="t",
                    payload={},
                )
            )


async def test_cannot_reference_other_tenants_application(
    factory: SessionFactory, tenant: Tenant, other_tenant: Tenant
) -> None:
    with pytest.raises(IntegrityError, match="fk_event_keys_org_id_app_id"):
        async with tenant_session(factory, tenant.org_id) as session:
            session.add(
                EventKey(org_id=tenant.org_id, app_id=other_tenant.app_id, event_id=uuid4().hex)
            )


async def test_event_id_is_unique_per_application(factory: SessionFactory, tenant: Tenant) -> None:
    key = {"org_id": tenant.org_id, "app_id": tenant.app_id, "event_id": "duplicate"}
    async with tenant_session(factory, tenant.org_id) as session:
        session.add(EventKey(**key))
    with pytest.raises(IntegrityError, match="pk_event_keys"):
        async with tenant_session(factory, tenant.org_id) as session:
            session.add(EventKey(**key))


@pytest.mark.parametrize("table", TABLES)
@pytest.mark.parametrize("value", [None, ""], ids=["unset", "empty"])
async def test_no_org_setting_means_no_rows(
    factory: SessionFactory, tenant: Tenant, table: str, value: str | None
) -> None:
    async with factory() as session, session.begin():
        if value is not None:
            await session.execute(text("SELECT set_config('app.current_org_id', '', true)"))
        assert await session.scalar(text(f"SELECT count(*) FROM {table}")) == 0
        if table not in NO_DELETE:
            deleted = await session.execute(text(f"DELETE FROM {table} RETURNING 1"))
            assert deleted.all() == []


async def test_setting_does_not_outlive_the_transaction(
    database_settings: DatabaseSettings, tenant: Tenant
) -> None:
    single = create_engine(database_settings.model_copy(update={"db_pool_size": 1}))
    factory = create_session_factory(single)
    try:
        async with tenant_session(factory, tenant.org_id) as session:
            first = await session.scalar(text("SELECT pg_backend_pid()"))
        async with factory() as session, session.begin():
            assert await session.scalar(text("SELECT pg_backend_pid()")) == first
            assert await session.scalar(text("SELECT count(*) FROM organizations")) == 0
    finally:
        await single.dispose()


async def test_runtime_role_has_no_way_around_rls(engine: AsyncEngine) -> None:
    async with engine.connect() as connection:
        role = (
            await connection.execute(
                text(
                    "SELECT current_user, rolsuper, rolbypassrls, rolcreaterole, "
                    "pg_has_role(current_user, 'hawkxdr_owner', 'MEMBER') "
                    "FROM pg_roles WHERE rolname = current_user"
                )
            )
        ).one()
        assert tuple(role) == ("hawkxdr_app", False, False, False, False)
        owned = await connection.scalar(
            text(
                "SELECT count(*) FROM pg_class c JOIN pg_roles r ON r.oid = c.relowner "
                "WHERE r.rolname = current_user"
            )
        )
        assert owned == 0


@pytest.mark.parametrize(
    "statement",
    [
        "ALTER TABLE events DISABLE ROW LEVEL SECURITY",
        "DROP POLICY tenant_isolation ON events",
        "ALTER ROLE hawkxdr_app BYPASSRLS",
        "SET ROLE hawkxdr_owner",
        "CREATE TABLE public.intruder (id int)",
        "TRUNCATE events",
        "SELECT public.ensure_events_partitions(1)",
    ],
)
async def test_runtime_role_cannot_change_security(engine: AsyncEngine, statement: str) -> None:
    async with engine.connect() as connection:
        with pytest.raises(DBAPIError, match=r"(?i)permission|must be|denied"):
            await connection.execute(text(statement))


async def test_row_security_off_is_refused(factory: SessionFactory, tenant: Tenant) -> None:
    with pytest.raises(DBAPIError, match="row-level security"):
        async with tenant_session(factory, tenant.org_id) as session:
            await session.execute(text("SET LOCAL row_security = off"))
            await session.execute(text("SELECT * FROM events"))


async def test_every_table_forces_rls(engine: AsyncEngine) -> None:
    async with engine.connect() as connection:
        rows = await connection.execute(
            text(
                "SELECT relname, relrowsecurity AND relforcerowsecurity, relispartition "
                "FROM pg_class WHERE relnamespace = 'public'::regnamespace "
                "AND relkind IN ('r', 'p') AND relname <> 'alembic_version'"
            )
        )
        tables = rows.all()
    assert [name for name, forced, _ in tables if not forced] == []
    assert sorted(name for name, _, partition in tables if not partition) == sorted(
        [*TABLES, *PLATFORM_TABLES, *NO_APP_ACCESS]
    )


@pytest.fixture
async def relay_engine(postgres: Postgres) -> AsyncIterator[AsyncEngine]:
    engine = create_async_engine(postgres.relay_url)
    yield engine
    await engine.dispose()


async def test_relay_role_has_no_way_around_rls(relay_engine: AsyncEngine) -> None:
    async with relay_engine.connect() as connection:
        role = (
            await connection.execute(
                text(
                    "SELECT current_user, rolsuper, rolbypassrls, rolcreaterole, "
                    "pg_has_role(current_user, 'hawkxdr_owner', 'MEMBER'), "
                    "pg_has_role(current_user, 'hawkxdr_app', 'MEMBER') "
                    "FROM pg_roles WHERE rolname = current_user"
                )
            )
        ).one()
    assert tuple(role) == ("hawkxdr_relay", False, False, False, False, False)


async def test_relay_role_reads_and_marks_every_tenants_outbox(
    relay_engine: AsyncEngine, tenant: Tenant, other_tenant: Tenant
) -> None:
    both = {"orgs": [tenant.org_id, other_tenant.org_id]}
    async with relay_engine.connect() as connection, connection.begin() as transaction:
        marked = await connection.scalars(
            text(
                "UPDATE outbox SET published_at = now(), attempts = attempts + 1 "
                "WHERE org_id = ANY(:orgs) RETURNING org_id"
            ),
            both,
        )
        assert set(marked) == set(both["orgs"])
        await transaction.rollback()


@pytest.mark.parametrize("table", [name for name in TABLES if name != "outbox"])
@pytest.mark.parametrize(
    "statement",
    ["SELECT 1 FROM {table}", "DELETE FROM {table}", "UPDATE {table} SET updated_at = now()"],
)
async def test_relay_role_cannot_touch_other_tables(
    relay_engine: AsyncEngine, table: str, statement: str
) -> None:
    async with relay_engine.connect() as connection:
        with pytest.raises(DBAPIError, match="permission denied"):
            column = UPDATE_ONLY.get(table, "updated_at")
            await connection.execute(
                text(statement.format(table=table).replace("updated_at", column))
            )


@pytest.mark.parametrize(
    "statement",
    [
        "INSERT INTO outbox (org_id, topic, payload) VALUES (gen_random_uuid(), 't', '{}')",
        "UPDATE outbox SET payload = '{}'",
        "UPDATE outbox SET org_id = gen_random_uuid()",
        "UPDATE outbox SET topic = 'x'",
        "TRUNCATE outbox",
        "CREATE TABLE public.intruder (id int)",
        "SET ROLE hawkxdr_app",
    ],
)
async def test_relay_role_can_only_publish(relay_engine: AsyncEngine, statement: str) -> None:
    async with relay_engine.connect() as connection:
        with pytest.raises(DBAPIError, match=r"(?i)permission|denied"):
            await connection.execute(text(statement))


async def test_relay_role_cannot_delete_unpublished_rows(
    relay_engine: AsyncEngine, factory: SessionFactory, tenant: Tenant
) -> None:
    async with relay_engine.begin() as connection:
        deleted = await connection.execute(
            text("DELETE FROM outbox WHERE org_id = :org RETURNING 1"), {"org": tenant.org_id}
        )
        assert deleted.all() == []
    async with tenant_session(factory, tenant.org_id) as session:
        assert await session.scalar(text("SELECT count(*) FROM outbox")) == 1
