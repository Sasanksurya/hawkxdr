"""Per-application request-signing secrets, under forced row-level security.

Revision ID: 0002
Revises: 0001
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | None = None
depends_on: str | None = None

TABLE = "app_signing_secrets"


def upgrade() -> None:
    op.create_table(
        TABLE,
        sa.Column("key_id", sa.String(64), nullable=False),
        sa.Column("org_id", postgresql.UUID(), nullable=False),
        sa.Column("app_id", postgresql.UUID(), nullable=False),
        sa.Column("encrypted_secret", sa.LargeBinary(), nullable=False),
        sa.Column("master_key_version", sa.Integer(), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.PrimaryKeyConstraint("key_id", name=f"pk_{TABLE}"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name=f"fk_{TABLE}_org_id"),
        sa.ForeignKeyConstraint(
            ["org_id", "app_id"],
            ["applications.org_id", "applications.id"],
            name=f"fk_{TABLE}_org_id_app_id",
        ),
    )
    op.create_index(f"ix_{TABLE}_org_id_app_id", TABLE, ["org_id", "app_id"])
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


def downgrade() -> None:
    op.drop_table(TABLE)
