"""MCP registry: servers, the tools they offer (pinned), and an append-only change log.

Revision ID: 0010
Revises: 0009
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0010"
down_revision: str | None = "0009"
branch_labels: str | None = None
depends_on: str | None = None

APP_ROLE = "hawkxdr_app"
SERVERS = "mcp_servers"
TOOLS = "mcp_tools"
CHANGES = "mcp_tool_changes"
STATUSES = "('approved', 'pending_review', 'blocked')"
KINDS = "('added', 'changed', 'approved', 'blocked', 'rescanned', 'removed')"
# ASCII only, so a lookalike name cannot stand in for an approved one.
NAME = "'^[A-Za-z0-9_.-]{1,%d}$'"


def _time(name: str) -> sa.Column[object]:
    return sa.Column(name, sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False)


def _uuid_pk() -> sa.Column[object]:
    return sa.Column(
        "id", postgresql.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False
    )


def _isolate(table: str, grants: str, *, updated_at: bool) -> None:
    match = "org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"
    op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON public.{table} USING ({match}) WITH CHECK ({match})"
    )
    op.execute(f"GRANT {grants} ON public.{table} TO {APP_ROLE}")
    if updated_at:
        op.execute(
            f"CREATE TRIGGER set_updated_at BEFORE UPDATE ON public.{table} "
            "FOR EACH ROW EXECUTE FUNCTION public.set_updated_at()"
        )


def upgrade() -> None:
    op.create_table(
        SERVERS,
        _uuid_pk(),
        sa.Column("org_id", postgresql.UUID(), nullable=False),
        sa.Column("app_id", postgresql.UUID(), nullable=False),
        sa.Column("name", sa.String(100), nullable=False),
        _time("created_at"),
        _time("updated_at"),
        sa.PrimaryKeyConstraint("id", name=f"pk_{SERVERS}"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name=f"fk_{SERVERS}_org_id"),
        sa.ForeignKeyConstraint(
            ["org_id", "app_id"],
            ["applications.org_id", "applications.id"],
            name=f"fk_{SERVERS}_org_id_app_id",
        ),
        sa.UniqueConstraint("org_id", "id", name=f"uq_{SERVERS}_org_id_id"),
        sa.UniqueConstraint("app_id", "name", name=f"uq_{SERVERS}_app_id_name"),
        sa.CheckConstraint(f"name ~ {NAME % 100}", name=f"ck_{SERVERS}_name"),
        comment="Upstream MCP servers one application may use. Holds no URL or secret.",
    )
    _isolate(SERVERS, "SELECT, INSERT, UPDATE, DELETE", updated_at=True)

    op.create_table(
        TOOLS,
        _uuid_pk(),
        sa.Column("org_id", postgresql.UUID(), nullable=False),
        sa.Column("server_id", postgresql.UUID(), nullable=False),
        sa.Column("name", sa.String(128), nullable=False),
        # Untrusted data from the server: stored, hashed and scanned, never interpreted.
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("description_hash", sa.String(64), nullable=False),
        sa.Column("input_schema", postgresql.JSONB(), nullable=False),
        sa.Column("schema_hash", sa.String(64), nullable=False),
        sa.Column("status", sa.String(14), server_default="pending_review", nullable=False),
        sa.Column("flagged", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column(
            "flag_rule_ids",
            postgresql.ARRAY(sa.Text()),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column(
            "other_rule_ids",
            postgresql.ARRAY(sa.Text()),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column("approved_by", sa.String(200), nullable=True),
        sa.Column("approved_at", sa.DateTime(timezone=True), nullable=True),
        _time("created_at"),
        _time("updated_at"),
        sa.PrimaryKeyConstraint("id", name=f"pk_{TOOLS}"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name=f"fk_{TOOLS}_org_id"),
        sa.ForeignKeyConstraint(
            ["org_id", "server_id"],
            [f"{SERVERS}.org_id", f"{SERVERS}.id"],
            name=f"fk_{TOOLS}_org_id_server_id",
        ),
        sa.UniqueConstraint("server_id", "name", name=f"uq_{TOOLS}_server_id_name"),
        sa.CheckConstraint(f"status IN {STATUSES}", name=f"ck_{TOOLS}_status"),
        sa.CheckConstraint(f"name ~ {NAME % 128}", name=f"ck_{TOOLS}_name"),
        sa.CheckConstraint("char_length(description) <= 4000", name=f"ck_{TOOLS}_description"),
        sa.CheckConstraint(
            "char_length(description_hash) = 64 AND char_length(schema_hash) = 64",
            name=f"ck_{TOOLS}_hashes",
        ),
        # Poisoned or unscanned content can never be approved, whatever the code does.
        sa.CheckConstraint("status <> 'approved' OR NOT flagged", name=f"ck_{TOOLS}_approved"),
        sa.CheckConstraint(
            "(status = 'approved') = (approved_at IS NOT NULL AND approved_by IS NOT NULL)",
            name=f"ck_{TOOLS}_approval",
        ),
        comment="Tools a server offers, as pinned. Content is untrusted data, never instructions.",
    )
    op.create_index(f"ix_{TOOLS}_org_id_server_id", TOOLS, ["org_id", "server_id"])
    _isolate(TOOLS, "SELECT, INSERT, UPDATE, DELETE", updated_at=True)

    op.create_table(
        CHANGES,
        _uuid_pk(),
        sa.Column("org_id", postgresql.UUID(), nullable=False),
        # No foreign keys: the record outlives the tool and its server.
        sa.Column("server_id", postgresql.UUID(), nullable=False),
        sa.Column("tool_id", postgresql.UUID(), nullable=False),
        sa.Column("tool_name", sa.String(128), nullable=False),
        sa.Column("kind", sa.String(9), nullable=False),
        sa.Column("old_description_hash", sa.String(64), nullable=True),
        sa.Column("new_description_hash", sa.String(64), nullable=True),
        sa.Column("old_schema_hash", sa.String(64), nullable=True),
        sa.Column("new_schema_hash", sa.String(64), nullable=True),
        sa.Column("old_status", sa.String(14), nullable=True),
        sa.Column("new_status", sa.String(14), nullable=True),
        sa.Column(
            "flag_rule_ids",
            postgresql.ARRAY(sa.Text()),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column(
            "other_rule_ids",
            postgresql.ARRAY(sa.Text()),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column("actor", sa.String(200), nullable=False),
        _time("created_at"),
        _time("updated_at"),
        sa.PrimaryKeyConstraint("id", name=f"pk_{CHANGES}"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name=f"fk_{CHANGES}_org_id"),
        sa.CheckConstraint(f"kind IN {KINDS}", name=f"ck_{CHANGES}_kind"),
        comment="Every change to a tool: hashes, statuses, rule IDs. Never the text.",
    )
    op.create_index(f"ix_{CHANGES}_org_id_tool_id", CHANGES, ["org_id", "tool_id"])
    # No UPDATE or DELETE: it is the record of what changed (so no updated_at trigger).
    _isolate(CHANGES, "SELECT, INSERT", updated_at=False)


def downgrade() -> None:
    op.drop_table(CHANGES)
    op.drop_table(TOOLS)
    op.drop_table(SERVERS)
