"""Per-tenant investigator switch and limits, usage counters and per-investigation claims.

Revision ID: 0014
Revises: 0013
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0014"
down_revision: str | None = "0013"
branch_labels: str | None = None
depends_on: str | None = None

APP_ROLE = "hawkxdr_app"
SETTINGS = "investigator_tenant_settings"
USAGE = "investigator_usage"
GLOBAL = "investigator_global_usage"
CLAIMS = "investigation_claims"


def _time(name: str) -> sa.Column[object]:
    return sa.Column(name, sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False)


def _isolate(table: str) -> None:
    match = "org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"
    op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON public.{table} USING ({match}) WITH CHECK ({match})"
    )
    # Never deleted by the runtime role.
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON public.{table} TO {APP_ROLE}")
    op.execute(
        f"CREATE TRIGGER set_updated_at BEFORE UPDATE ON public.{table} "
        "FOR EACH ROW EXECUTE FUNCTION public.set_updated_at()"
    )


def upgrade() -> None:
    op.create_table(
        SETTINGS,
        sa.Column("org_id", postgresql.UUID(), nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default=sa.false(), nullable=False),
        # Empty means the environment default.
        sa.Column("daily_token_budget", sa.BigInteger(), nullable=True),
        sa.Column("hourly_request_limit", sa.Integer(), nullable=True),
        _time("created_at"),
        _time("updated_at"),
        sa.PrimaryKeyConstraint("org_id", name=f"pk_{SETTINGS}"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name=f"fk_{SETTINGS}_org_id"),
        sa.CheckConstraint(
            "daily_token_budget IS NULL OR daily_token_budget >= 0", name=f"ck_{SETTINGS}_tokens"
        ),
        sa.CheckConstraint(
            "hourly_request_limit IS NULL OR hourly_request_limit >= 0",
            name=f"ck_{SETTINGS}_requests",
        ),
        comment="Whether masked incident data may be sent to an AI model, and the limits.",
    )
    _isolate(SETTINGS)

    op.create_table(
        USAGE,
        sa.Column("org_id", postgresql.UUID(), nullable=False),
        sa.Column("bucket_kind", sa.String(4), nullable=False),
        sa.Column("bucket_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("tokens", sa.BigInteger(), server_default="0", nullable=False),
        sa.Column("requests", sa.Integer(), server_default="0", nullable=False),
        _time("created_at"),
        _time("updated_at"),
        sa.PrimaryKeyConstraint("org_id", "bucket_kind", "bucket_start", name=f"pk_{USAGE}"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name=f"fk_{USAGE}_org_id"),
        sa.CheckConstraint("bucket_kind IN ('hour', 'day')", name=f"ck_{USAGE}_kind"),
        sa.CheckConstraint("tokens >= 0 AND requests >= 0", name=f"ck_{USAGE}_counts"),
        comment="Model tokens and requests used per organization and hour or day (UTC).",
    )
    _isolate(USAGE)

    # Not tenant data: one counter for the whole platform, a safety net. It holds no ID.
    op.create_table(
        GLOBAL,
        sa.Column("day", sa.Date(), nullable=False),
        sa.Column("tokens", sa.BigInteger(), server_default="0", nullable=False),
        _time("updated_at"),
        sa.PrimaryKeyConstraint("day", name=f"pk_{GLOBAL}"),
        sa.CheckConstraint("tokens >= 0", name=f"ck_{GLOBAL}_tokens"),
        comment="Model tokens used by all organizations per day (UTC).",
    )
    # Rows are shared by design, but RLS stays forced like on every table: the policy is explicit.
    op.execute(f"ALTER TABLE public.{GLOBAL} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE public.{GLOBAL} FORCE ROW LEVEL SECURITY")
    op.execute(f"CREATE POLICY platform_counter ON public.{GLOBAL} USING (true) WITH CHECK (true)")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON public.{GLOBAL} TO {APP_ROLE}")

    op.create_table(
        CLAIMS,
        sa.Column("org_id", postgresql.UUID(), nullable=False),
        sa.Column("incident_id", postgresql.UUID(), nullable=False),
        sa.Column("prompt_version", sa.String(40), nullable=False),
        sa.Column("incident_severity", sa.String(8), nullable=False),
        # Model attempts started, so retries of a failing model are bounded across workers.
        sa.Column("attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("lease_until", sa.DateTime(timezone=True), nullable=False),
        _time("created_at"),
        _time("updated_at"),
        sa.PrimaryKeyConstraint(
            "org_id",
            "incident_id",
            "prompt_version",
            "incident_severity",
            name=f"pk_{CLAIMS}",
        ),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name=f"fk_{CLAIMS}_org_id"),
        sa.ForeignKeyConstraint(
            ["org_id", "incident_id"],
            ["incidents.org_id", "incidents.id"],
            name=f"fk_{CLAIMS}_org_id_incident_id",
        ),
        sa.CheckConstraint("attempts >= 0", name=f"ck_{CLAIMS}_attempts"),
        comment="Which worker may call the model for an investigation, and how often it did.",
    )
    _isolate(CLAIMS)


def downgrade() -> None:
    for table in (CLAIMS, GLOBAL, USAGE, SETTINGS):
        op.drop_table(table)
