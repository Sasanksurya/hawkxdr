"""Results of the AI investigator, append-only.

Revision ID: 0013
Revises: 0012
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0013"
down_revision: str | None = "0012"
branch_labels: str | None = None
depends_on: str | None = None

APP_ROLE = "hawkxdr_app"
TABLE = "investigations"
ACTIONS = (
    "'no_action', 'monitor', 'revoke_agent_tokens', 'block_mcp_tool', "
    "'disable_api_key', 'enable_guard_block_mode', 'escalate_to_human'"
)


def upgrade() -> None:
    op.create_table(
        TABLE,
        sa.Column(
            "id", postgresql.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column("org_id", postgresql.UUID(), nullable=False),
        sa.Column("incident_id", postgresql.UUID(), nullable=False),
        sa.Column("prompt_version", sa.String(40), nullable=False),
        sa.Column("prompt_sha256", sa.String(64), nullable=False),
        sa.Column("model_name", sa.String(100), nullable=False),
        sa.Column("model_version", sa.String(100), nullable=False),
        sa.Column("incident_severity", sa.String(8), nullable=False),
        sa.Column("incident_item_count", sa.Integer(), nullable=False),
        sa.Column("report", postgresql.JSONB(), nullable=True),
        sa.Column("model_action", sa.String(32), nullable=True),
        sa.Column("recommended_action", sa.String(32), nullable=False),
        sa.Column("target", postgresql.JSONB(), nullable=True),
        sa.Column(
            "needs_human_target", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
        sa.Column("status", sa.String(9), nullable=False),
        sa.Column("result_code", sa.String(40), nullable=False),
        sa.Column("input_tokens", sa.Integer(), nullable=False),
        sa.Column("output_tokens", sa.Integer(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.PrimaryKeyConstraint("id", name=f"pk_{TABLE}"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name=f"fk_{TABLE}_org_id"),
        sa.ForeignKeyConstraint(
            ["org_id", "incident_id"],
            ["incidents.org_id", "incidents.id"],
            name=f"fk_{TABLE}_org_id_incident_id",
        ),
        sa.UniqueConstraint(
            "org_id",
            "incident_id",
            "prompt_version",
            "incident_severity",
            name="uq_investigations_key",
        ),
        sa.CheckConstraint(f"recommended_action IN ({ACTIONS})", name=f"ck_{TABLE}_action"),
        sa.CheckConstraint(
            f"model_action IS NULL OR model_action IN ({ACTIONS})", name=f"ck_{TABLE}_model_action"
        ),
        sa.CheckConstraint("status IN ('completed', 'rejected')", name=f"ck_{TABLE}_status"),
        sa.CheckConstraint("result_code ~ '^[a-z0-9_]{1,40}$'", name=f"ck_{TABLE}_result_code"),
        sa.CheckConstraint(
            "target IS NULL OR (target->>'kind' IN ('agent_token', 'app_tokens', 'mcp_tool', 'org')"
            " AND jsonb_typeof(target->'id') = 'string')",
            name=f"ck_{TABLE}_target",
        ),
        sa.CheckConstraint(
            "NOT (needs_human_target AND target IS NOT NULL)", name=f"ck_{TABLE}_target_or_human"
        ),
        sa.CheckConstraint("input_tokens >= 0 AND output_tokens >= 0", name=f"ck_{TABLE}_tokens"),
        comment="AI investigator results. Report text is untrusted model output.",
    )
    op.create_index(f"ix_{TABLE}_org_id_incident_id", TABLE, ["org_id", "incident_id"])
    match = "org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"
    op.execute(f"ALTER TABLE public.{TABLE} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE public.{TABLE} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON public.{TABLE} USING ({match}) WITH CHECK ({match})"
    )
    # Append-only: a result is never changed or removed by the runtime role.
    op.execute(f"GRANT SELECT, INSERT ON public.{TABLE} TO {APP_ROLE}")


def downgrade() -> None:
    op.drop_table(TABLE)
