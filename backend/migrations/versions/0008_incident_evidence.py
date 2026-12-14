"""Masked evidence for incidents, and whether it is ready.

Revision ID: 0008
Revises: 0007
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | None = None
depends_on: str | None = None

APP_ROLE = "hawkxdr_app"
EVIDENCE = "incident_evidence"


def _time(name: str) -> sa.Column[object]:
    return sa.Column(name, sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False)


def _jsonb(name: str) -> sa.Column[object]:
    return sa.Column(name, postgresql.JSONB(), nullable=False)


def _add_marker() -> None:
    # The first default fills existing incidents, whose evidence is never built. A column
    # default needs no UPDATE, from which forced RLS would hide every row.
    op.add_column(
        "incidents",
        sa.Column("evidence_status", sa.String(11), server_default="unavailable", nullable=False),
    )
    op.alter_column("incidents", "evidence_status", server_default="pending")
    op.add_column(
        "incidents", sa.Column("evidence_updated_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.create_check_constraint(
        "ck_incidents_evidence_status",
        "incidents",
        "evidence_status IN ('pending', 'ready', 'unavailable')",
    )


def upgrade() -> None:
    _add_marker()
    op.create_table(
        EVIDENCE,
        sa.Column("incident_id", postgresql.UUID(), nullable=False),
        sa.Column("item_id", postgresql.UUID(), nullable=False),
        sa.Column("org_id", postgresql.UUID(), nullable=False),
        sa.Column("item_type", sa.String(16), nullable=False),
        sa.Column("status", sa.String(11), nullable=False),
        _jsonb("untrusted_fields"),
        _jsonb("mask_counts"),
        _time("created_at"),
        _time("updated_at"),
        sa.PrimaryKeyConstraint("incident_id", "item_id", name=f"pk_{EVIDENCE}"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name=f"fk_{EVIDENCE}_org_id"),
        sa.ForeignKeyConstraint(
            ["org_id", "incident_id"],
            ["incidents.org_id", "incidents.id"],
            name=f"fk_{EVIDENCE}_org_id_incident_id",
        ),
        sa.CheckConstraint(
            "item_type IN ('event', 'guard_decision')", name=f"ck_{EVIDENCE}_item_type"
        ),
        sa.CheckConstraint("status IN ('masked', 'unavailable')", name=f"ck_{EVIDENCE}_status"),
        # A row for a failed item can never hold content.
        sa.CheckConstraint(
            "status = 'masked' OR untrusted_fields = '{}'::jsonb",
            name=f"ck_{EVIDENCE}_unavailable_empty",
        ),
        sa.CheckConstraint(
            "octet_length(untrusted_fields::text) <= 4096", name=f"ck_{EVIDENCE}_size"
        ),
        comment="Masked, caller-supplied data. Never instructions.",
    )
    match = "org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"
    op.execute(f"ALTER TABLE public.{EVIDENCE} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE public.{EVIDENCE} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON public.{EVIDENCE} USING ({match}) WITH CHECK ({match})"
    )
    op.execute(f"GRANT SELECT, INSERT ON public.{EVIDENCE} TO {APP_ROLE}")


def downgrade() -> None:
    op.drop_table(EVIDENCE)
    op.drop_constraint("ck_incidents_evidence_status", "incidents")
    op.drop_column("incidents", "evidence_updated_at")
    op.drop_column("incidents", "evidence_status")
