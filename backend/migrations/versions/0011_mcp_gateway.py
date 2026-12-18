"""Upstream connections for MCP servers (encrypted) and short-lived agent tokens.

Revision ID: 0011
Revises: 0010
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0011"
down_revision: str | None = "0010"
branch_labels: str | None = None
depends_on: str | None = None

APP_ROLE = "hawkxdr_app"
SERVERS = "mcp_servers"
TOKENS = "agent_tokens"
# The gateway splits "<server>__<tool>" on the first "__". A server name with "__" in it, or
# one ending in "_" (which would make "a___b" ambiguous), could be read as another server.
UNAMBIGUOUS = "name !~ '__' AND name !~ '_$'"


def _time(name: str) -> sa.Column[object]:
    return sa.Column(name, sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False)


def upgrade() -> None:
    # A rename would change names agents already use, so refuse and let a person decide.
    # Row-level security is forced even for the owner: switch it off for the count only.
    op.execute(f"ALTER TABLE public.{SERVERS} NO FORCE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE public.{SERVERS} DISABLE ROW LEVEL SECURITY")
    ambiguous = op.get_bind().execute(
        sa.text(f"SELECT count(*) FROM {SERVERS} WHERE NOT ({UNAMBIGUOUS})")  # noqa: S608
    )
    count = ambiguous.scalar_one()
    op.execute(f"ALTER TABLE public.{SERVERS} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE public.{SERVERS} FORCE ROW LEVEL SECURITY")
    if count:
        raise RuntimeError(
            f"{count} row(s) of mcp_servers have a name containing '__' or ending in '_': "
            "remove those servers with `hawkxdr-admin mcp-server-remove` and add them again "
            "under a clear name, then run the migration again"
        )
    op.add_column(SERVERS, sa.Column("url_host", sa.String(255), nullable=True))
    op.add_column(SERVERS, sa.Column("url_ciphertext", sa.LargeBinary(), nullable=True))
    op.add_column(SERVERS, sa.Column("auth_header_name", sa.String(64), nullable=True))
    op.add_column(SERVERS, sa.Column("auth_ciphertext", sa.LargeBinary(), nullable=True))
    op.add_column(SERVERS, sa.Column("master_key_version", sa.Integer(), nullable=True))
    op.create_check_constraint(f"ck_{SERVERS}_name_unambiguous", SERVERS, UNAMBIGUOUS)
    op.create_check_constraint(
        f"ck_{SERVERS}_connection",
        SERVERS,
        "(url_ciphertext IS NULL) = (url_host IS NULL) "
        "AND (url_ciphertext IS NULL) = (master_key_version IS NULL) "
        "AND (auth_ciphertext IS NULL) = (auth_header_name IS NULL) "
        "AND (auth_ciphertext IS NULL OR url_ciphertext IS NOT NULL)",
    )
    op.execute(
        f"COMMENT ON TABLE {SERVERS} IS "
        "'Upstream MCP servers one application may use. URL and auth value encrypted.'"
    )

    op.create_table(
        TOKENS,
        sa.Column(
            "id", postgresql.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column("org_id", postgresql.UUID(), nullable=False),
        sa.Column("app_id", postgresql.UUID(), nullable=False),
        sa.Column("token_prefix", sa.String(16), nullable=False),
        sa.Column("token_hash", sa.String(64), nullable=False),
        # "<server>__<tool>" pairs, each approved when the token was issued.
        sa.Column("tools", postgresql.ARRAY(sa.Text()), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.String(200), nullable=False),
        _time("created_at"),
        sa.PrimaryKeyConstraint("id", name=f"pk_{TOKENS}"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name=f"fk_{TOKENS}_org_id"),
        sa.ForeignKeyConstraint(
            ["org_id", "app_id"],
            ["applications.org_id", "applications.id"],
            name=f"fk_{TOKENS}_org_id_app_id",
        ),
        sa.UniqueConstraint("token_hash", name=f"uq_{TOKENS}_token_hash"),
        sa.CheckConstraint("char_length(token_hash) = 64", name=f"ck_{TOKENS}_hash"),
        sa.CheckConstraint("cardinality(tools) BETWEEN 1 AND 100", name=f"ck_{TOKENS}_tools"),
        sa.CheckConstraint("expires_at > created_at", name=f"ck_{TOKENS}_expiry"),
        comment="Agent tokens. Only a hash is stored. Rows are never deleted.",
    )
    op.create_index(f"ix_{TOKENS}_org_id_app_id", TOKENS, ["org_id", "app_id"])
    match = "org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"
    op.execute(f"ALTER TABLE public.{TOKENS} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE public.{TOKENS} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON public.{TOKENS} USING ({match}) WITH CHECK ({match})"
    )
    # No DELETE, and UPDATE only on the two columns that change after issue.
    op.execute(f"GRANT SELECT, INSERT ON public.{TOKENS} TO {APP_ROLE}")
    op.execute(f"GRANT UPDATE (revoked_at, last_used_at) ON public.{TOKENS} TO {APP_ROLE}")


def downgrade() -> None:
    op.drop_table(TOKENS)
    op.drop_constraint(f"ck_{SERVERS}_connection", SERVERS)
    op.drop_constraint(f"ck_{SERVERS}_name_unambiguous", SERVERS)
    for column in (
        "master_key_version",
        "auth_ciphertext",
        "auth_header_name",
        "url_ciphertext",
        "url_host",
    ):
        op.drop_column(SERVERS, column)
