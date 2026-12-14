"""Incidents, the items that make them, and items counted toward a threshold.

Revision ID: 0007
Revises: 0006
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | None = None
depends_on: str | None = None

APP_ROLE = "hawkxdr_app"
INCIDENTS = "incidents"
ITEMS = "incident_items"
SIGNALS = "correlation_signals"
SEVERITIES = "severity IN ('low', 'medium', 'high', 'critical')"
ITEM_TYPES = "item_type IN ('event', 'guard_decision')"


def _uuid(name: str, nullable: bool = False) -> sa.Column[object]:
    return sa.Column(name, postgresql.UUID(), nullable=nullable)


def _time(name: str) -> sa.Column[object]:
    return sa.Column(name, sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False)


def _at(name: str, nullable: bool = False) -> sa.Column[object]:
    return sa.Column(name, sa.DateTime(timezone=True), nullable=nullable)


def _text(name: str, length: int, nullable: bool = False) -> sa.Column[object]:
    return sa.Column(name, sa.String(length), nullable=nullable)


def _tags() -> sa.Column[object]:
    return sa.Column(
        "tags", postgresql.ARRAY(sa.Text()), server_default=sa.text("'{}'"), nullable=False
    )


def _org_and_app(table: str) -> tuple[sa.ForeignKeyConstraint, sa.ForeignKeyConstraint]:
    return (
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name=f"fk_{table}_org_id"),
        sa.ForeignKeyConstraint(
            ["org_id", "app_id"],
            ["applications.org_id", "applications.id"],
            name=f"fk_{table}_org_id_app_id",
        ),
    )


def _isolate(table: str, grants: str) -> None:
    match = "org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"
    op.execute(f"ALTER TABLE public.{table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE public.{table} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON public.{table} USING ({match}) WITH CHECK ({match})"
    )
    op.execute(f"GRANT {grants} ON public.{table} TO {APP_ROLE}")


def _create_incidents() -> None:
    op.create_table(
        INCIDENTS,
        sa.Column(
            "id", postgresql.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        _uuid("org_id"),
        _uuid("app_id", nullable=True),
        _text("rule_id", 100),
        _text("correlation_key", 250),
        _text("title", 200),
        _text("severity", 8),
        sa.Column("status", sa.String(16), server_default="open", nullable=False),
        sa.Column("active", sa.Boolean(), server_default=sa.true(), nullable=False),
        _at("first_seen"),
        _at("last_seen"),
        sa.Column("item_count", sa.Integer(), nullable=False),
        _tags(),
        _text("acknowledged_by", 200, nullable=True),
        _at("acknowledged_at", nullable=True),
        _text("resolved_by", 200, nullable=True),
        _at("resolved_at", nullable=True),
        _time("created_at"),
        _time("updated_at"),
        sa.PrimaryKeyConstraint("id", name=f"pk_{INCIDENTS}"),
        sa.UniqueConstraint("org_id", "id", name=f"uq_{INCIDENTS}_org_id_id"),
        *_org_and_app(INCIDENTS),
        sa.CheckConstraint(SEVERITIES, name=f"ck_{INCIDENTS}_severity"),
        sa.CheckConstraint(
            "status IN ('open', 'acknowledged', 'resolved')", name=f"ck_{INCIDENTS}_status"
        ),
        sa.CheckConstraint(
            "status <> 'resolved' OR NOT active", name=f"ck_{INCIDENTS}_resolved_inactive"
        ),
    )
    # The guarantee behind "one incident": only one may take new items for a key.
    op.create_index(
        f"uq_{INCIDENTS}_active_key",
        INCIDENTS,
        ["org_id", "app_id", "rule_id", "correlation_key"],
        unique=True,
        postgresql_where=sa.text("active"),
        postgresql_nulls_not_distinct=True,
    )
    op.create_index(f"ix_{INCIDENTS}_key", INCIDENTS, ["org_id", "rule_id", "correlation_key"])
    op.create_index(f"ix_{INCIDENTS}_org_id_last_seen", INCIDENTS, ["org_id", "last_seen"])
    _isolate(INCIDENTS, "SELECT, INSERT, UPDATE")
    op.execute(
        f"CREATE TRIGGER set_updated_at BEFORE UPDATE ON public.{INCIDENTS} "
        "FOR EACH ROW EXECUTE FUNCTION public.set_updated_at()"
    )


def _create_items() -> None:
    op.create_table(
        ITEMS,
        _uuid("incident_id"),
        _uuid("item_id"),
        _uuid("org_id"),
        _text("rule_id", 100),
        _text("item_type", 16),
        _text("label", 200),
        _at("seen_at"),
        _time("created_at"),
        _time("updated_at"),
        sa.PrimaryKeyConstraint("incident_id", "item_id", name=f"pk_{ITEMS}"),
        # An item belongs to at most one incident of a rule.
        sa.UniqueConstraint("org_id", "rule_id", "item_id", name=f"uq_{ITEMS}_org_id_rule_item"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name=f"fk_{ITEMS}_org_id"),
        sa.ForeignKeyConstraint(
            ["org_id", "incident_id"],
            ["incidents.org_id", "incidents.id"],
            name=f"fk_{ITEMS}_org_id_incident_id",
        ),
        sa.CheckConstraint(ITEM_TYPES, name=f"ck_{ITEMS}_item_type"),
    )
    _isolate(ITEMS, "SELECT, INSERT")


def _create_signals() -> None:
    op.create_table(
        SIGNALS,
        _uuid("org_id"),
        _uuid("app_id"),
        _text("rule_id", 100),
        _text("correlation_key", 250),
        _uuid("item_id"),
        _text("item_type", 16),
        _text("label", 200),
        _at("seen_at"),
        _text("severity", 8),
        _tags(),
        _time("created_at"),
        _time("updated_at"),
        sa.PrimaryKeyConstraint(
            "org_id", "app_id", "rule_id", "correlation_key", "item_id", name=f"pk_{SIGNALS}"
        ),
        *_org_and_app(SIGNALS),
        sa.CheckConstraint(ITEM_TYPES, name=f"ck_{SIGNALS}_item_type"),
        sa.CheckConstraint(SEVERITIES, name=f"ck_{SIGNALS}_severity"),
    )
    op.create_index(f"ix_{SIGNALS}_item", SIGNALS, ["org_id", "rule_id", "item_id"])
    _isolate(SIGNALS, "SELECT, INSERT, DELETE")


def upgrade() -> None:
    _create_incidents()
    _create_items()
    _create_signals()


def downgrade() -> None:
    for table in (SIGNALS, ITEMS, INCIDENTS):
        op.drop_table(table)
