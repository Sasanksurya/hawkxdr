"""Denied MCP gateway calls, as events for correlation. Allowed calls are not recorded.

Revision ID: 0012
Revises: 0011
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0012"
down_revision: str | None = "0011"
branch_labels: str | None = None
depends_on: str | None = None

APP_ROLE = "hawkxdr_app"
TABLE = "mcp_gateway_events"
ITEMS = "incident_items"
SIGNALS = "correlation_signals"
EVIDENCE = "incident_evidence"
OLD = "item_type IN ('event', 'guard_decision')"
NEW = "item_type IN ('event', 'guard_decision', 'gateway_denial')"


def upgrade() -> None:
    op.create_table(
        TABLE,
        sa.Column(
            "id", postgresql.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column("org_id", postgresql.UUID(), nullable=False),
        sa.Column("app_id", postgresql.UUID(), nullable=False),
        sa.Column("token_id", postgresql.UUID(), nullable=False),
        sa.Column("server", sa.String(100), nullable=False),
        sa.Column("tool", sa.String(128), nullable=False),
        sa.Column("reason", sa.String(40), nullable=False),
        sa.Column("argument_bytes", sa.Integer(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.PrimaryKeyConstraint("id", name=f"pk_{TABLE}"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name=f"fk_{TABLE}_org_id"),
        sa.ForeignKeyConstraint(
            ["org_id", "app_id"],
            ["applications.org_id", "applications.id"],
            name=f"fk_{TABLE}_org_id_app_id",
        ),
        sa.CheckConstraint("reason ~ '^[a-z0-9_]{1,40}$'", name=f"ck_{TABLE}_reason"),
        comment="Denied gateway calls: reason code, names and sizes. Never content.",
    )
    op.create_index(f"ix_{TABLE}_org_id_created_at", TABLE, ["org_id", "created_at"])
    match = "org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"
    op.execute(f"ALTER TABLE public.{TABLE} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE public.{TABLE} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON public.{TABLE} USING ({match}) WITH CHECK ({match})"
    )
    # Append-only for the runtime role.
    op.execute(f"GRANT SELECT, INSERT ON public.{TABLE} TO {APP_ROLE}")
    for table in (ITEMS, SIGNALS, EVIDENCE):
        op.drop_constraint(f"ck_{table}_item_type", table)
        op.create_check_constraint(f"ck_{table}_item_type", table, NEW)


def downgrade() -> None:
    for table in (ITEMS, SIGNALS, EVIDENCE):
        # The table names are the constants above.
        op.execute(f"DELETE FROM {table} WHERE item_type = 'gateway_denial'")  # noqa: S608
        op.drop_constraint(f"ck_{table}_item_type", table)
        op.create_check_constraint(f"ck_{table}_item_type", table, OLD)
    op.drop_table(TABLE)
