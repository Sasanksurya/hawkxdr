"""Operators, operator tokens, approvals and the append-only approval records.

Revision ID: 0015
Revises: 0014
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0015"
down_revision: str | None = "0014"
branch_labels: str | None = None
depends_on: str | None = None

APP_ROLE = "hawkxdr_app"
ACTIONS = "'revoke_agent_tokens', 'block_mcp_tool', 'disable_api_key', 'enable_guard_block_mode'"
KINDS = "'agent_token', 'app_tokens', 'mcp_tool', 'org', 'api_key'"
HEX64 = "'^[0-9a-f]{64}$'"
MATCH = "org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"
TABLES = ("operators", "operator_tokens", "approvals", "approval_records")


def _id() -> sa.Column[object]:
    return sa.Column(
        "id", postgresql.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False
    )


def _created() -> sa.Column[object]:
    return sa.Column(
        "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
    )


def _isolate(table: str, grants: str) -> None:
    op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON public.{table} USING ({MATCH}) WITH CHECK ({MATCH})"
    )
    op.execute(f"GRANT {grants} ON public.{table} TO {APP_ROLE}")


def upgrade() -> None:
    # An approval's investigation must belong to the same organization (composite key).
    op.create_unique_constraint("uq_investigations_org_id_id", "investigations", ["org_id", "id"])

    op.create_table(
        "operators",
        _id(),
        sa.Column("org_id", postgresql.UUID(), nullable=False),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("role", sa.String(8), nullable=False),
        sa.Column("created_by", sa.String(200), nullable=False),
        sa.Column("disabled_at", sa.DateTime(timezone=True), nullable=True),
        _created(),
        sa.PrimaryKeyConstraint("id", name="pk_operators"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name="fk_operators_org_id"),
        sa.UniqueConstraint("org_id", "id", name="uq_operators_org_id_id"),
        sa.CheckConstraint("role IN ('viewer', 'approver')", name="ck_operators_role"),
        sa.CheckConstraint("name ~ '^[A-Za-z0-9 ._@+-]{1,100}$'", name="ck_operators_name"),
        comment="People who may read or decide approvals. The role never changes.",
    )
    op.create_index(
        "uq_operators_active_name",
        "operators",
        ["org_id", "name"],
        unique=True,
        postgresql_where=sa.text("disabled_at IS NULL"),
    )

    op.create_table(
        "operator_tokens",
        _id(),
        sa.Column("org_id", postgresql.UUID(), nullable=False),
        sa.Column("operator_id", postgresql.UUID(), nullable=False),
        sa.Column("token_prefix", sa.String(16), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.String(200), nullable=False),
        _created(),
        sa.PrimaryKeyConstraint("id", name="pk_operator_tokens"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name="fk_operator_tokens_org_id"),
        sa.ForeignKeyConstraint(
            ["org_id", "operator_id"],
            ["operators.org_id", "operators.id"],
            name="fk_operator_tokens_org_id_operator_id",
        ),
        sa.UniqueConstraint("token_hash", name="uq_operator_tokens_token_hash"),
        sa.CheckConstraint(f"token_hash ~ {HEX64}", name="ck_operator_tokens_hash"),
        comment="Operator tokens. Only a keyed hash is stored. Rows are never deleted.",
    )
    op.create_index(
        "ix_operator_tokens_org_id_operator_id", "operator_tokens", ["org_id", "operator_id"]
    )

    op.create_table(
        "approvals",
        _id(),
        sa.Column("org_id", postgresql.UUID(), nullable=False),
        sa.Column("investigation_id", postgresql.UUID(), nullable=False),
        sa.Column("incident_id", postgresql.UUID(), nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("target_kind", sa.String(16), nullable=False),
        sa.Column("target_id", postgresql.UUID(), nullable=False),
        sa.Column("snapshot", postgresql.JSONB(), nullable=False),
        sa.Column("snapshot_sha256", sa.String(64), nullable=False),
        sa.Column("token_prefix", sa.String(16), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        sa.Column("operator_id", postgresql.UUID(), nullable=False),
        sa.Column(
            "issued_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("state", sa.String(8), server_default=sa.text("'active'"), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("consumed_by", postgresql.UUID(), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_approvals"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name="fk_approvals_org_id"),
        sa.ForeignKeyConstraint(
            ["org_id", "investigation_id"],
            ["investigations.org_id", "investigations.id"],
            name="fk_approvals_org_id_investigation_id",
        ),
        sa.ForeignKeyConstraint(
            ["org_id", "operator_id"],
            ["operators.org_id", "operators.id"],
            name="fk_approvals_org_id_operator_id",
        ),
        sa.UniqueConstraint("org_id", "id", name="uq_approvals_org_id_id"),
        sa.UniqueConstraint("token_hash", name="uq_approvals_token_hash"),
        sa.CheckConstraint(f"action IN ({ACTIONS})", name="ck_approvals_action"),
        sa.CheckConstraint(f"target_kind IN ({KINDS})", name="ck_approvals_target_kind"),
        sa.CheckConstraint(f"token_hash ~ {HEX64}", name="ck_approvals_hash"),
        sa.CheckConstraint(f"snapshot_sha256 ~ {HEX64}", name="ck_approvals_snapshot_hash"),
        sa.CheckConstraint("expires_at > issued_at", name="ck_approvals_expiry"),
        sa.CheckConstraint(
            "state IN ('active', 'consumed', 'revoked', 'expired')", name="ck_approvals_state"
        ),
        sa.CheckConstraint(
            "(state = 'consumed') = (consumed_at IS NOT NULL AND consumed_by IS NOT NULL)",
            name="ck_approvals_consumed",
        ),
        comment="Single-use approval tokens, each bound to one investigation, action and target.",
    )
    op.create_index(
        "uq_approvals_active",
        "approvals",
        ["org_id", "investigation_id"],
        unique=True,
        postgresql_where=sa.text("state = 'active'"),
    )
    op.create_index(
        "ix_approvals_org_id_investigation_id", "approvals", ["org_id", "investigation_id"]
    )

    op.create_table(
        "approval_records",
        _id(),
        sa.Column("seq", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column("org_id", postgresql.UUID(), nullable=False),
        sa.Column("kind", sa.String(8), nullable=False),
        sa.Column("operator_id", postgresql.UUID(), nullable=False),
        sa.Column("operator_name", sa.String(100), nullable=False),
        sa.Column("operator_role", sa.String(8), nullable=False),
        sa.Column("investigation_id", postgresql.UUID(), nullable=False),
        sa.Column("incident_id", postgresql.UUID(), nullable=False),
        sa.Column("approval_id", postgresql.UUID(), nullable=True),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("target_kind", sa.String(16), nullable=True),
        sa.Column("target_id", postgresql.UUID(), nullable=True),
        sa.Column("snapshot_sha256", sa.String(64), nullable=True),
        sa.Column("investigation_hash", sa.String(64), nullable=False),
        sa.Column("reason", sa.Text(), nullable=True),
        sa.Column("schema_version", sa.Integer(), nullable=False),
        sa.Column("content_hash", sa.String(64), nullable=False),
        _created(),
        sa.PrimaryKeyConstraint("id", name="pk_approval_records"),
        sa.ForeignKeyConstraint(
            ["org_id"], ["organizations.id"], name="fk_approval_records_org_id"
        ),
        sa.ForeignKeyConstraint(
            ["org_id", "operator_id"],
            ["operators.org_id", "operators.id"],
            name="fk_approval_records_org_id_operator_id",
        ),
        sa.ForeignKeyConstraint(
            ["org_id", "investigation_id"],
            ["investigations.org_id", "investigations.id"],
            name="fk_approval_records_org_id_investigation_id",
        ),
        sa.ForeignKeyConstraint(
            ["org_id", "approval_id"],
            ["approvals.org_id", "approvals.id"],
            name="fk_approval_records_org_id_approval_id",
        ),
        sa.CheckConstraint(
            "kind IN ('approved', 'denied', 'consumed')", name="ck_approval_records_kind"
        ),
        sa.CheckConstraint(f"action IN ({ACTIONS})", name="ck_approval_records_action"),
        sa.CheckConstraint(
            f"target_kind IS NULL OR target_kind IN ({KINDS})", name="ck_approval_records_target"
        ),
        sa.CheckConstraint(
            "operator_role IN ('viewer', 'approver')", name="ck_approval_records_role"
        ),
        sa.CheckConstraint(
            "reason IS NULL OR char_length(reason) BETWEEN 1 AND 500",
            name="ck_approval_records_reason",
        ),
        sa.CheckConstraint(
            "kind = 'denied' OR (approval_id IS NOT NULL AND target_kind IS NOT NULL"
            " AND target_id IS NOT NULL AND snapshot_sha256 IS NOT NULL)",
            name="ck_approval_records_bound",
        ),
        sa.CheckConstraint(
            f"content_hash ~ {HEX64} AND investigation_hash ~ {HEX64}",
            name="ck_approval_records_hashes",
        ),
        comment="Append-only approval, denial and consumption records. Reason is untrusted text.",
    )
    op.create_index(
        "uq_approval_records_denied",
        "approval_records",
        ["org_id", "investigation_id"],
        unique=True,
        postgresql_where=sa.text("kind = 'denied'"),
    )
    op.create_index(
        "uq_approval_records_once",
        "approval_records",
        ["org_id", "approval_id", "kind"],
        unique=True,
        postgresql_where=sa.text("approval_id IS NOT NULL"),
    )
    op.create_index(
        "ix_approval_records_org_id_investigation_id",
        "approval_records",
        ["org_id", "investigation_id"],
    )

    _isolate("operators", "SELECT, INSERT, UPDATE (disabled_at)")
    _isolate("operator_tokens", "SELECT, INSERT, UPDATE (revoked_at, last_used_at)")
    _isolate("approvals", "SELECT, INSERT, UPDATE (state, consumed_at, consumed_by)")
    _isolate("approval_records", "SELECT, INSERT")


def downgrade() -> None:
    for table in reversed(TABLES):
        op.drop_table(table)
    op.drop_constraint("uq_investigations_org_id_id", "investigations", type_="unique")
