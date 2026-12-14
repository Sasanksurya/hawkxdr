"""Per-tenant guard settings, their change history, and how each decision was reached.

Revision ID: 0006
Revises: 0005
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | None = None
depends_on: str | None = None

APP_ROLE = "hawkxdr_app"
SETTINGS = "tenant_guard_settings"
CHANGES = "guard_settings_changes"
DECISIONS = "guard_decisions"


def _time(name: str) -> sa.Column[object]:
    return sa.Column(name, sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False)


def _flag(name: str) -> sa.Column[object]:
    return sa.Column(name, sa.Boolean(), server_default=sa.false(), nullable=False)


def _isolate(table: str, grants: str) -> None:
    match = "org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"
    op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON public.{table} USING ({match}) WITH CHECK ({match})"
    )
    op.execute(f"GRANT {grants} ON public.{table} TO {APP_ROLE}")


def _create_settings() -> None:
    op.create_table(
        SETTINGS,
        sa.Column("org_id", postgresql.UUID(), nullable=False),
        sa.Column("enforcement", sa.String(16), server_default="block", nullable=False),
        sa.Column("fail_mode", sa.String(8), server_default="closed", nullable=False),
        _flag("dry_run"),
        _flag("kill_switch"),
        _time("created_at"),
        _time("updated_at"),
        sa.PrimaryKeyConstraint("org_id", name=f"pk_{SETTINGS}"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name=f"fk_{SETTINGS}_org_id"),
        sa.CheckConstraint(
            "enforcement IN ('block', 'alert_only')", name=f"ck_{SETTINGS}_enforcement"
        ),
        sa.CheckConstraint("fail_mode IN ('closed', 'open')", name=f"ck_{SETTINGS}_fail_mode"),
    )
    _isolate(SETTINGS, "SELECT, INSERT, UPDATE")
    op.execute(
        f"CREATE TRIGGER set_updated_at BEFORE UPDATE ON public.{SETTINGS} "
        "FOR EACH ROW EXECUTE FUNCTION public.set_updated_at()"
    )


def _create_changes() -> None:
    op.create_table(
        CHANGES,
        sa.Column(
            "id", postgresql.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column("org_id", postgresql.UUID(), nullable=False),
        sa.Column("actor", sa.String(200), nullable=False),
        sa.Column("changes", postgresql.JSONB(), nullable=False),
        _time("created_at"),
        _time("updated_at"),
        sa.PrimaryKeyConstraint("id", name=f"pk_{CHANGES}"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name=f"fk_{CHANGES}_org_id"),
    )
    op.create_index(f"ix_{CHANGES}_org_id_created_at", CHANGES, ["org_id", "created_at"])
    # No UPDATE or DELETE: the runtime role cannot rewrite the history.
    _isolate(CHANGES, "SELECT, INSERT")


def _extend_decisions() -> None:
    op.add_column(DECISIONS, sa.Column("decided_action", sa.String(16), nullable=True))
    op.add_column(
        DECISIONS,
        sa.Column("enforcement", sa.String(16), server_default="block", nullable=False),
    )
    op.add_column(DECISIONS, _flag("dry_run"))
    op.add_column(DECISIONS, _flag("bypassed"))
    # The owner is under forced RLS too, and would otherwise update no rows.
    op.execute(f"ALTER TABLE public.{DECISIONS} NO FORCE ROW LEVEL SECURITY")
    op.execute(f"UPDATE public.{DECISIONS} SET decided_action = action")  # noqa: S608 - constant
    op.execute(f"ALTER TABLE public.{DECISIONS} FORCE ROW LEVEL SECURITY")
    op.alter_column(DECISIONS, "decided_action", nullable=False)


def upgrade() -> None:
    _create_settings()
    _create_changes()
    _extend_decisions()


def downgrade() -> None:
    for column in ("bypassed", "dry_run", "enforcement", "decided_action"):
        op.drop_column(DECISIONS, column)
    op.drop_table(CHANGES)
    op.drop_table(SETTINGS)
