"""Alert destinations (with encrypted secrets) and one delivery record per alert.

Revision ID: 0009
Revises: 0008
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0009"
down_revision: str | None = "0008"
branch_labels: str | None = None
depends_on: str | None = None

APP_ROLE = "hawkxdr_app"
DESTINATIONS = "alert_destinations"
DELIVERIES = "alert_deliveries"
SEVERITIES = "('low', 'medium', 'high', 'critical')"


def _time(name: str) -> sa.Column[object]:
    return sa.Column(name, sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False)


def _isolate(table: str, grants: str) -> None:
    match = "org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"
    op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON public.{table} USING ({match}) WITH CHECK ({match})"
    )
    op.execute(f"GRANT {grants} ON public.{table} TO {APP_ROLE}")
    op.execute(
        f"CREATE TRIGGER set_updated_at BEFORE UPDATE ON public.{table} "
        "FOR EACH ROW EXECUTE FUNCTION public.set_updated_at()"
    )


def upgrade() -> None:
    op.create_table(
        DESTINATIONS,
        sa.Column(
            "id", postgresql.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column("org_id", postgresql.UUID(), nullable=False),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("kind", sa.String(7), nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("min_severity", sa.String(8), nullable=True),
        # The only part of the URL that is kept in the clear, so `list` can show it.
        sa.Column("url_host", sa.String(255), nullable=False),
        sa.Column("url_ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("signing_key_ciphertext", sa.LargeBinary(), nullable=True),
        sa.Column("master_key_version", sa.Integer(), nullable=False),
        _time("created_at"),
        _time("updated_at"),
        sa.PrimaryKeyConstraint("id", name=f"pk_{DESTINATIONS}"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name=f"fk_{DESTINATIONS}_org_id"),
        sa.UniqueConstraint("org_id", "name", name=f"uq_{DESTINATIONS}_org_id_name"),
        sa.CheckConstraint("kind IN ('slack', 'webhook')", name=f"ck_{DESTINATIONS}_kind"),
        sa.CheckConstraint(
            f"min_severity IS NULL OR min_severity IN {SEVERITIES}",
            name=f"ck_{DESTINATIONS}_min_severity",
        ),
        # Only a generic webhook is signed.
        sa.CheckConstraint(
            "(kind = 'webhook') = (signing_key_ciphertext IS NOT NULL)",
            name=f"ck_{DESTINATIONS}_signing_key",
        ),
        comment="Where alerts go. The URL and signing key are encrypted, bound to org and ID.",
    )
    _isolate(DESTINATIONS, "SELECT, INSERT, UPDATE, DELETE")

    op.create_table(
        DELIVERIES,
        sa.Column(
            "id", postgresql.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column("org_id", postgresql.UUID(), nullable=False),
        # No foreign key: removing a destination keeps what was sent to it.
        sa.Column("destination_id", postgresql.UUID(), nullable=False),
        sa.Column("incident_id", postgresql.UUID(), nullable=False),
        sa.Column("severity", sa.String(8), nullable=False),
        sa.Column("kind", sa.String(9), nullable=False),
        sa.Column("status", sa.String(7), server_default="claimed", nullable=False),
        sa.Column("attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("lease_until", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_status_code", sa.Integer(), nullable=True),
        sa.Column("last_error", sa.String(40), nullable=True),
        sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True),
        _time("created_at"),
        _time("updated_at"),
        sa.PrimaryKeyConstraint("id", name=f"pk_{DELIVERIES}"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name=f"fk_{DELIVERIES}_org_id"),
        sa.ForeignKeyConstraint(
            ["org_id", "incident_id"],
            ["incidents.org_id", "incidents.id"],
            name=f"fk_{DELIVERIES}_org_id_incident_id",
        ),
        # One alert per destination, incident and severity: the idempotency key.
        sa.UniqueConstraint(
            "destination_id", "incident_id", "severity", name=f"uq_{DELIVERIES}_alert"
        ),
        sa.CheckConstraint(f"severity IN {SEVERITIES}", name=f"ck_{DELIVERIES}_severity"),
        sa.CheckConstraint("kind IN ('opened', 'escalated')", name=f"ck_{DELIVERIES}_kind"),
        sa.CheckConstraint("status IN ('claimed', 'sent', 'dead')", name=f"ck_{DELIVERIES}_status"),
        comment="One row per alert. The ID is the delivery ID that receivers deduplicate on.",
    )
    op.create_index(f"ix_{DELIVERIES}_org_id_incident_id", DELIVERIES, ["org_id", "incident_id"])
    # No DELETE: what was sent is a record.
    _isolate(DELIVERIES, "SELECT, INSERT, UPDATE")


def downgrade() -> None:
    op.drop_table(DELIVERIES)
    op.drop_table(DESTINATIONS)
