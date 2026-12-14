"""Event processing ledger, and the outbox relay's cross-tenant access to ``outbox``.

Requires the ``hawkxdr_relay`` role, created by ``deploy/postgres/init-roles.sh``.

Revision ID: 0003
Revises: 0002
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | None = None
depends_on: str | None = None

TABLE = "event_processing"
RELAY_ROLE = "hawkxdr_relay"


def _time(name: str) -> sa.Column[object]:
    return sa.Column(name, sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False)


def _create_event_processing() -> None:
    op.create_table(
        TABLE,
        sa.Column("org_id", postgresql.UUID(), nullable=False),
        sa.Column("event_row_id", postgresql.UUID(), nullable=False),
        _time("processed_at"),
        _time("created_at"),
        _time("updated_at"),
        sa.PrimaryKeyConstraint("org_id", "event_row_id", name=f"pk_{TABLE}"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name=f"fk_{TABLE}_org_id"),
    )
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
    op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON public.{TABLE} TO hawkxdr_app")


def _grant_relay() -> None:
    op.execute(f"GRANT USAGE ON SCHEMA public TO {RELAY_ROLE}")
    op.execute(f"GRANT SELECT, DELETE ON public.outbox TO {RELAY_ROLE}")
    op.execute(f"GRANT UPDATE (published_at, attempts) ON public.outbox TO {RELAY_ROLE}")
    op.execute(
        f"CREATE POLICY relay_select ON public.outbox FOR SELECT TO {RELAY_ROLE} USING (true)"
    )
    op.execute(
        f"CREATE POLICY relay_update ON public.outbox FOR UPDATE TO {RELAY_ROLE} "
        "USING (true) WITH CHECK (true)"
    )
    # Retention only: an unpublished message cannot be deleted, even by a bug.
    op.execute(
        f"CREATE POLICY relay_delete ON public.outbox FOR DELETE TO {RELAY_ROLE} "
        "USING (published_at IS NOT NULL)"
    )


def upgrade() -> None:
    _create_event_processing()
    op.create_index(
        "ix_outbox_published",
        "outbox",
        ["published_at"],
        postgresql_where=sa.text("published_at IS NOT NULL"),
    )
    _grant_relay()


def downgrade() -> None:
    for policy in ("relay_select", "relay_update", "relay_delete"):
        op.execute(f"DROP POLICY {policy} ON public.outbox")
    op.execute(f"REVOKE ALL ON public.outbox FROM {RELAY_ROLE}")
    op.execute(f"REVOKE UPDATE (published_at, attempts) ON public.outbox FROM {RELAY_ROLE}")
    op.execute(f"REVOKE USAGE ON SCHEMA public FROM {RELAY_ROLE}")
    op.drop_index("ix_outbox_published", "outbox")
    op.drop_table(TABLE)
