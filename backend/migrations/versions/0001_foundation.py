"""Multi-tenant foundation: tables, partitions, row-level security, grants.

Revision ID: 0001
Revises:
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | None = None
depends_on: str | None = None

APP_ROLE = "hawkxdr_app"
# table -> column that identifies the tenant
TENANT_TABLES = {
    "organizations": "id",
    "applications": "org_id",
    "api_keys": "org_id",
    "events": "org_id",
    "event_keys": "org_id",
    "outbox": "org_id",
}


def _id() -> sa.Column[object]:
    return sa.Column(
        "id", postgresql.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False
    )


def _timestamps() -> list[sa.Column[object]]:
    return [
        sa.Column(name, sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False)
        for name in ("created_at", "updated_at")
    ]


def _uuid(name: str) -> sa.Column[object]:
    return sa.Column(name, postgresql.UUID(), nullable=False)


def _time(name: str) -> sa.Column[object]:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=True)


def _org_fk(table: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name=f"fk_{table}_org_id")


def _app_fk(table: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(
        ["org_id", "app_id"],
        ["applications.org_id", "applications.id"],
        name=f"fk_{table}_org_id_app_id",
    )


def _create_tables() -> None:
    op.create_table(
        "organizations",
        _id(),
        sa.Column("name", sa.String(200), nullable=False),
        *_timestamps(),
        sa.PrimaryKeyConstraint("id", name="pk_organizations"),
    )
    op.create_table(
        "applications",
        _id(),
        _uuid("org_id"),
        sa.Column("name", sa.String(200), nullable=False),
        *_timestamps(),
        sa.PrimaryKeyConstraint("id", name="pk_applications"),
        _org_fk("applications"),
        sa.UniqueConstraint("org_id", "id", name="uq_applications_org_id_id"),
        sa.UniqueConstraint("org_id", "name", name="uq_applications_org_id_name"),
    )
    op.create_table(
        "api_keys",
        _id(),
        _uuid("org_id"),
        _uuid("app_id"),
        sa.Column("name", sa.String(200), nullable=False),
        sa.Column("key_prefix", sa.String(16), nullable=False),
        sa.Column("key_hash", sa.String(64), nullable=False),
        sa.Column(
            "scopes", postgresql.ARRAY(sa.Text()), server_default=sa.text("'{}'"), nullable=False
        ),
        _time("last_used_at"),
        _time("expires_at"),
        _time("revoked_at"),
        *_timestamps(),
        sa.PrimaryKeyConstraint("id", name="pk_api_keys"),
        _org_fk("api_keys"),
        _app_fk("api_keys"),
    )
    op.create_index("ix_api_keys_key_prefix", "api_keys", ["key_prefix"])
    op.create_index("ix_api_keys_org_id_app_id", "api_keys", ["org_id", "app_id"])

    op.create_table(
        "events",
        _id(),
        sa.Column(
            "received_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        _uuid("org_id"),
        _uuid("app_id"),
        sa.Column("event_id", sa.String(200), nullable=False),
        sa.Column("type", sa.String(200), nullable=False),
        sa.Column("payload", postgresql.JSONB(), nullable=False),
        *_timestamps(),
        sa.PrimaryKeyConstraint("id", "received_at", name="pk_events"),
        _org_fk("events"),
        _app_fk("events"),
        postgresql_partition_by="RANGE (received_at)",
    )
    op.create_index(
        "ix_events_org_id_app_id_received_at", "events", ["org_id", "app_id", "received_at"]
    )
    op.create_index(
        "ix_events_org_id_type_received_at", "events", ["org_id", "type", "received_at"]
    )
    op.create_index("ix_events_app_id_event_id", "events", ["app_id", "event_id"])

    op.create_table(
        "event_keys",
        _uuid("app_id"),
        sa.Column("event_id", sa.String(200), nullable=False),
        _uuid("org_id"),
        sa.Column(
            "received_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        *_timestamps(),
        sa.PrimaryKeyConstraint("app_id", "event_id", name="pk_event_keys"),
        _org_fk("event_keys"),
        _app_fk("event_keys"),
    )
    op.create_index("ix_event_keys_org_id_app_id", "event_keys", ["org_id", "app_id"])

    op.create_table(
        "outbox",
        _id(),
        _uuid("org_id"),
        sa.Column("topic", sa.String(200), nullable=False),
        sa.Column("payload", postgresql.JSONB(), nullable=False),
        sa.Column("attempts", sa.Integer(), server_default=sa.text("0"), nullable=False),
        _time("published_at"),
        *_timestamps(),
        sa.PrimaryKeyConstraint("id", name="pk_outbox"),
        _org_fk("outbox"),
    )
    op.create_index(
        "ix_outbox_unpublished",
        "outbox",
        ["created_at"],
        postgresql_where=sa.text("published_at IS NULL"),
    )
    op.create_index("ix_outbox_org_id_created_at", "outbox", ["org_id", "created_at"])


def _secure_tables() -> None:
    op.execute(
        """
        CREATE FUNCTION public.set_updated_at() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            NEW.updated_at := now();
            RETURN NEW;
        END
        $$
        """
    )
    for table, column in TENANT_TABLES.items():
        # NULLIF: after SET LOCAL ends, the setting reads back as '' rather than NULL.
        # Either way the comparison is NULL and no row is visible.
        match = f"{column} = NULLIF(current_setting('app.current_org_id', true), '')::uuid"
        op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY tenant_isolation ON public.{table} USING ({match}) WITH CHECK ({match})"
        )
        op.execute(
            f"CREATE TRIGGER set_updated_at BEFORE UPDATE ON public.{table} "
            "FOR EACH ROW EXECUTE FUNCTION public.set_updated_at()"
        )
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON public.{table} TO {APP_ROLE}")


def _create_partition_functions() -> None:
    # A partition queried directly ignores the parent's policy, so each one gets
    # forced RLS with no policy (deny all) and no grants.
    op.execute(
        """
        CREATE FUNCTION public.create_events_partition(month date) RETURNS text
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        DECLARE
            first_day timestamp := date_trunc('month', month::timestamp);
            partition text := 'events_' || to_char(first_day, '"y"YYYY"m"MM');
        BEGIN
            PERFORM pg_advisory_xact_lock(hashtext('hawkxdr.events_partitions'));
            IF to_regclass('public.' || partition) IS NULL THEN
                EXECUTE format(
                    'CREATE TABLE public.%I PARTITION OF public.events '
                    'FOR VALUES FROM (%L) TO (%L)',
                    partition,
                    first_day AT TIME ZONE 'UTC',
                    (first_day + interval '1 month') AT TIME ZONE 'UTC'
                );
                EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', partition);
                EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', partition);
            END IF;
            RETURN partition;
        END
        $$
        """
    )
    op.execute(
        """
        CREATE FUNCTION public.ensure_events_partitions(months_ahead integer) RETURNS void
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            FOR offset_months IN 0..months_ahead LOOP
                PERFORM public.create_events_partition(
                    (date_trunc('month', now() AT TIME ZONE 'UTC')
                        + make_interval(months => offset_months))::date
                );
            END LOOP;
        END
        $$
        """
    )
    for signature in ("create_events_partition(date)", "ensure_events_partitions(integer)"):
        op.execute(f"REVOKE EXECUTE ON FUNCTION public.{signature} FROM PUBLIC")


def upgrade() -> None:
    _create_tables()
    _secure_tables()
    _create_partition_functions()


def downgrade() -> None:
    op.execute("DROP FUNCTION public.ensure_events_partitions(integer)")
    op.execute("DROP FUNCTION public.create_events_partition(date)")
    for table in reversed(TENANT_TABLES):
        op.drop_table(table)
    op.execute("DROP FUNCTION public.set_updated_at()")
