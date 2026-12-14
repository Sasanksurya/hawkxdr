"""Guard decisions: a monthly partitioned tenant table.

Revision ID: 0005
Revises: 0004
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | None = None
depends_on: str | None = None

APP_ROLE = "hawkxdr_app"
TABLE = "guard_decisions"


def _time(name: str) -> sa.Column[object]:
    return sa.Column(name, sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False)


def _create_table() -> None:
    op.create_table(
        TABLE,
        sa.Column(
            "id", postgresql.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        _time("created_at"),
        _time("updated_at"),
        sa.Column("org_id", postgresql.UUID(), nullable=False),
        sa.Column("app_id", postgresql.UUID(), nullable=False),
        sa.Column("stage", sa.String(16), nullable=False),
        sa.Column("action", sa.String(16), nullable=False),
        sa.Column("engine_error", sa.Boolean(), nullable=False),
        sa.Column("matches", postgresql.JSONB(), nullable=False),
        sa.Column("content_sha256", sa.String(64), nullable=False),
        sa.Column("content_length", sa.Integer(), nullable=False),
        sa.Column("tool_name", sa.String(200), nullable=True),
        sa.Column("session_id", sa.String(200), nullable=True),
        sa.Column("actor_id", sa.String(200), nullable=True),
        sa.PrimaryKeyConstraint("id", "created_at", name=f"pk_{TABLE}"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name=f"fk_{TABLE}_org_id"),
        sa.ForeignKeyConstraint(
            ["org_id", "app_id"],
            ["applications.org_id", "applications.id"],
            name=f"fk_{TABLE}_org_id_app_id",
        ),
        postgresql_partition_by="RANGE (created_at)",
    )
    op.create_index(
        f"ix_{TABLE}_org_id_app_id_created_at", TABLE, ["org_id", "app_id", "created_at"]
    )
    op.create_index(
        f"ix_{TABLE}_org_id_action_created_at", TABLE, ["org_id", "action", "created_at"]
    )


def _secure_table() -> None:
    match = "org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"
    op.execute(f"ALTER TABLE public.{TABLE} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE public.{TABLE} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON public.{TABLE} USING ({match}) WITH CHECK ({match})"
    )
    op.execute(
        f"CREATE TRIGGER set_updated_at BEFORE UPDATE ON public.{TABLE} "
        "FOR EACH ROW EXECUTE FUNCTION public.set_updated_at()"
    )
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON public.{TABLE} TO {APP_ROLE}")


def _create_partition_functions() -> None:
    # As in 0001, each partition gets forced RLS with no policy and no grants.
    op.execute(
        """
        CREATE FUNCTION public.create_monthly_partition(parent text, month date) RETURNS text
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        DECLARE
            first_day timestamp := date_trunc('month', month::timestamp);
            partition text := parent || '_' || to_char(first_day, '"y"YYYY"m"MM');
        BEGIN
            PERFORM pg_advisory_xact_lock(hashtext('hawkxdr.partitions.' || parent));
            IF to_regclass('public.' || partition) IS NULL THEN
                EXECUTE format(
                    'CREATE TABLE public.%I PARTITION OF public.%I '
                    'FOR VALUES FROM (%L) TO (%L)',
                    partition,
                    parent,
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
        CREATE FUNCTION public.ensure_partitions(months_ahead integer) RETURNS void
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            PERFORM public.ensure_events_partitions(months_ahead);
            FOR offset_months IN 0..months_ahead LOOP
                PERFORM public.create_monthly_partition(
                    'guard_decisions',
                    (date_trunc('month', now() AT TIME ZONE 'UTC')
                        + make_interval(months => offset_months))::date
                );
            END LOOP;
        END
        $$
        """
    )
    for signature in ("create_monthly_partition(text, date)", "ensure_partitions(integer)"):
        op.execute(f"REVOKE EXECUTE ON FUNCTION public.{signature} FROM PUBLIC")


def upgrade() -> None:
    _create_table()
    _secure_table()
    _create_partition_functions()
    op.execute("SELECT public.ensure_partitions(3)")


def downgrade() -> None:
    op.execute("DROP FUNCTION public.ensure_partitions(integer)")
    op.execute("DROP FUNCTION public.create_monthly_partition(text, date)")
    op.drop_table(TABLE)
