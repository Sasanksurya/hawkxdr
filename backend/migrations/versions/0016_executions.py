"""Executions of approvals, and the records of what happened after (stage 6b).

Revision ID: 0016
Revises: 0015
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0016"
down_revision: str | None = "0015"
branch_labels: str | None = None
depends_on: str | None = None

APP_ROLE = "hawkxdr_app"
ACTIONS = "'revoke_agent_tokens', 'block_mcp_tool', 'disable_api_key', 'enable_guard_block_mode'"
KINDS = "'agent_token', 'app_tokens', 'mcp_tool', 'org', 'api_key'"
HEX64 = "'^[0-9a-f]{64}$'"
MATCH = "org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"
OLD_KINDS = "'approved', 'denied', 'consumed'"
NEW_KINDS = (
    "'approved', 'denied', 'consumed', 'executed', 'verify_passed', 'verify_failed', "
    "'alert_sent', 'alert_failed'"
)


def upgrade() -> None:
    op.create_table(
        "executions",
        sa.Column(
            "id", postgresql.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column("org_id", postgresql.UUID(), nullable=False),
        sa.Column("approval_id", postgresql.UUID(), nullable=False),
        sa.Column("investigation_id", postgresql.UUID(), nullable=False),
        sa.Column("incident_id", postgresql.UUID(), nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("target_kind", sa.String(16), nullable=False),
        sa.Column("target_id", postgresql.UUID(), nullable=False),
        sa.Column("outcome", sa.String(32), nullable=False),
        sa.Column("approved_snapshot_sha256", sa.String(64), nullable=False),
        sa.Column("executed_snapshot_sha256", sa.String(64), nullable=False),
        sa.Column("result", postgresql.JSONB(), nullable=False),
        sa.Column("operator_id", postgresql.UUID(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.PrimaryKeyConstraint("id", name="pk_executions"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name="fk_executions_org_id"),
        sa.ForeignKeyConstraint(
            ["org_id", "approval_id"],
            ["approvals.org_id", "approvals.id"],
            name="fk_executions_org_id_approval_id",
        ),
        sa.ForeignKeyConstraint(
            ["org_id", "operator_id"],
            ["operators.org_id", "operators.id"],
            name="fk_executions_org_id_operator_id",
        ),
        sa.UniqueConstraint("org_id", "id", name="uq_executions_org_id_id"),
        sa.UniqueConstraint("org_id", "approval_id", name="uq_executions_org_id_approval_id"),
        sa.CheckConstraint(f"action IN ({ACTIONS})", name="ck_executions_action"),
        sa.CheckConstraint(f"target_kind IN ({KINDS})", name="ck_executions_target_kind"),
        sa.CheckConstraint(
            "outcome IN ('applied', 'noop_already_reached')", name="ck_executions_outcome"
        ),
        sa.CheckConstraint(
            f"approved_snapshot_sha256 ~ {HEX64} AND executed_snapshot_sha256 ~ {HEX64}",
            name="ck_executions_hashes",
        ),
        comment="One execution per approval. Append-only. The first result is the only one.",
    )
    op.create_index(
        "ix_executions_org_id_investigation_id", "executions", ["org_id", "investigation_id"]
    )
    op.execute("ALTER TABLE public.executions ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE public.executions FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON public.executions USING ({MATCH}) WITH CHECK ({MATCH})"
    )
    op.execute(f"GRANT SELECT, INSERT ON public.executions TO {APP_ROLE}")

    op.alter_column("approval_records", "kind", type_=sa.String(16), existing_nullable=False)
    op.add_column("approval_records", sa.Column("execution_id", postgresql.UUID(), nullable=True))
    op.add_column("approval_records", sa.Column("outcome", sa.String(32), nullable=True))
    op.add_column("approval_records", sa.Column("detail", postgresql.JSONB(), nullable=True))
    op.drop_constraint("ck_approval_records_kind", "approval_records", type_="check")
    op.create_check_constraint(
        "ck_approval_records_kind", "approval_records", f"kind IN ({NEW_KINDS})"
    )
    # The later kinds belong to an execution; the earlier ones never have one.
    op.create_check_constraint(
        "ck_approval_records_execution",
        "approval_records",
        f"(kind IN ({OLD_KINDS})) = (execution_id IS NULL)",
    )
    op.create_foreign_key(
        "fk_approval_records_org_id_execution_id",
        "approval_records",
        "executions",
        ["org_id", "execution_id"],
        ["org_id", "id"],
    )
    op.create_index(
        "uq_approval_records_verify",
        "approval_records",
        ["org_id", "approval_id"],
        unique=True,
        postgresql_where=sa.text("kind IN ('verify_passed', 'verify_failed')"),
    )
    op.create_index(
        "uq_approval_records_alert",
        "approval_records",
        ["org_id", "approval_id"],
        unique=True,
        postgresql_where=sa.text("kind IN ('alert_sent', 'alert_failed')"),
    )


def downgrade() -> None:
    op.drop_index("uq_approval_records_alert", "approval_records")
    op.drop_index("uq_approval_records_verify", "approval_records")
    op.execute(f"DELETE FROM approval_records WHERE kind NOT IN ({OLD_KINDS})")  # noqa: S608 - constants
    op.drop_constraint(
        "fk_approval_records_org_id_execution_id", "approval_records", type_="foreignkey"
    )
    op.drop_constraint("ck_approval_records_execution", "approval_records", type_="check")
    op.drop_constraint("ck_approval_records_kind", "approval_records", type_="check")
    op.create_check_constraint(
        "ck_approval_records_kind", "approval_records", f"kind IN ({OLD_KINDS})"
    )
    op.drop_column("approval_records", "detail")
    op.drop_column("approval_records", "outcome")
    op.drop_column("approval_records", "execution_id")
    op.alter_column("approval_records", "kind", type_=sa.String(8), existing_nullable=False)
    op.drop_table("executions")
