"""Pruning and retention: the retention role, its limits, and its log (stage 6d).

``hawkxdr_retention`` (made by ``deploy/postgres/init-roles.sh``) is the only role that prunes.
It works one organization at a time under row-level security, reads only the columns the hold
checks need, and is held by the database to a minimum age and to the holds themselves, whatever
the code asks. ``hawkxdr_app`` loses ``DELETE`` on the four tables only retention deletes from.

Revision ID: 0018
Revises: 0017
"""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0018"
down_revision: str | None = "0017"
branch_labels: str | None = None
depends_on: str | None = None

APP_ROLE = "hawkxdr_app"
ROLE = "hawkxdr_retention"
LOG = "retention_log"
MATCH = "org_id = NULLIF(current_setting('app.current_org_id', true), '')::uuid"
# The same text as ``core.actors.CLI_PATTERN``; a test compares them.
CLI_PATTERN = r"^cli:[^\n\r]{1,200} \(self-declared\)$"

# ``hawkxdr_app`` had these from migrations 0001, 0003 and 0005. ``downgrade`` gives them back.
APP_DELETE_REVOKED = ("events", "event_keys", "event_processing", "guard_decisions")

# The youngest a row can be and still be deleted, in days. The same numbers bound the settings
# (``core.settings``); a test compares them.
MIN_EVENT_DAYS = 7
MIN_INCIDENT_DAYS = 30
MIN_TOKEN_DAYS = 7
MIN_TOOL_CHANGE_DAYS = 90

# Table: (columns the role may read, a column it may "update" only so that it can lock rows).
ACCESS: dict[str, tuple[str, str]] = {
    "events": ("id, received_at, org_id, app_id, event_id", "updated_at"),
    "event_keys": ("app_id, event_id, org_id, received_at", "updated_at"),
    "event_processing": ("org_id, event_row_id, processed_at", "updated_at"),
    "guard_decisions": ("id, created_at, org_id", "updated_at"),
    "mcp_gateway_events": ("id, created_at, org_id, app_id, token_id, server, tool", "updated_at"),
    "correlation_signals": (
        "org_id, app_id, rule_id, correlation_key, item_id, seen_at",
        "updated_at",
    ),
    "incidents": (
        "id, org_id, status, resolved_at, last_seen, correlation_key",
        "updated_at",
    ),
    "incident_items": ("incident_id, item_id, org_id, item_type", "updated_at"),
    "incident_evidence": ("incident_id, item_id, org_id", "updated_at"),
    "investigations": ("id, org_id, incident_id", "org_id"),
    "investigation_claims": (
        "org_id, incident_id, prompt_version, incident_severity",
        "updated_at",
    ),
    "alert_deliveries": ("id, org_id, incident_id", "updated_at"),
    "agent_tokens": ("id, org_id, expires_at", "org_id"),
    "operator_tokens": ("id, org_id, expires_at", "org_id"),
    "mcp_tool_changes": ("id, org_id, tool_id, tool_name, created_at", "org_id"),
}
# Read for the holds, never deleted by this role.
HOLD_READS = {
    "approvals": "org_id, incident_id, investigation_id, target_kind, target_id, snapshot",
    "approval_records": "org_id, incident_id, investigation_id",
    "executions": "org_id, incident_id, investigation_id",
}


def _older(column: str, days: int) -> str:
    return f"{column} < now() - interval '{days} days'"


def _processed(table: str) -> str:
    return (
        "EXISTS (SELECT 1 FROM public.event_processing p "
        f"WHERE p.org_id = {table}.org_id AND p.event_row_id = {table}.id)"
    )


def _unreferenced(table: str) -> str:
    return (
        "NOT EXISTS (SELECT 1 FROM public.incident_items i "
        f"WHERE i.org_id = {table}.org_id AND i.item_id = {table}.id)"
    )


def _raw(table: str, column: str) -> str:
    return (
        f"{_older(f'{table}.{column}', MIN_EVENT_DAYS)} AND {_processed(table)} "
        f"AND {_unreferenced(table)}"
    )


def _decided(table: str, incident: str) -> str:
    """No approval, record or execution of this incident, directly or by its investigations."""
    return (
        f"NOT EXISTS (SELECT 1 FROM public.{table} d WHERE d.org_id = {incident}.org_id "
        f"AND (d.incident_id = {incident}.id OR d.investigation_id IN "
        "(SELECT v.id FROM public.investigations v "
        f"WHERE v.org_id = {incident}.org_id AND v.incident_id = {incident}.id)))"
    )


def _prunable_incident(incident: str) -> str:
    return (
        f"{incident}.status = 'resolved' "
        f"AND {_older(f'{incident}.resolved_at', MIN_INCIDENT_DAYS)} "
        f"AND {_decided('approvals', incident)} "
        f"AND {_decided('approval_records', incident)} "
        f"AND {_decided('executions', incident)}"
    )


def _child_of_prunable(table: str) -> str:
    return (
        "EXISTS (SELECT 1 FROM public.incidents x "
        f"WHERE x.org_id = {table}.org_id AND x.id = {table}.incident_id "
        f"AND {_prunable_incident('x')})"
    )


# What the database lets the role delete. ``hawkxdr.retention`` asks for the same or for less.
DELETABLE: dict[str, str] = {
    "events": _raw("events", "received_at"),
    "guard_decisions": _raw("guard_decisions", "created_at"),
    "mcp_gateway_events": _raw("mcp_gateway_events", "created_at"),
    "event_keys": (
        f"{_older('event_keys.received_at', MIN_EVENT_DAYS)} AND NOT EXISTS "
        "(SELECT 1 FROM public.events e WHERE e.org_id = event_keys.org_id "
        "AND e.app_id = event_keys.app_id AND e.event_id = event_keys.event_id)"
    ),
    "event_processing": " AND ".join(
        [_older("event_processing.processed_at", MIN_EVENT_DAYS)]
        + [
            f"NOT EXISTS (SELECT 1 FROM public.{raw} r "
            "WHERE r.org_id = event_processing.org_id AND r.id = event_processing.event_row_id)"
            for raw in ("events", "guard_decisions", "mcp_gateway_events")
        ]
    ),
    "correlation_signals": _older("correlation_signals.seen_at", MIN_EVENT_DAYS),
    "incidents": _prunable_incident("incidents"),
    **{
        table: _child_of_prunable(table)
        for table in (
            "incident_items",
            "incident_evidence",
            "investigations",
            "investigation_claims",
            "alert_deliveries",
        )
    },
    "agent_tokens": (
        f"{_older('agent_tokens.expires_at', MIN_TOKEN_DAYS)} "
        "AND NOT EXISTS (SELECT 1 FROM public.approvals a WHERE a.org_id = agent_tokens.org_id "
        "AND ((a.target_kind = 'agent_token' AND a.target_id = agent_tokens.id) "
        "OR coalesce(a.snapshot -> 'token_ids' ? agent_tokens.id::text, false))) "
        "AND NOT EXISTS (SELECT 1 FROM public.mcp_gateway_events g "
        "WHERE g.org_id = agent_tokens.org_id AND g.token_id = agent_tokens.id) "
        "AND NOT EXISTS (SELECT 1 FROM public.incidents x WHERE x.org_id = agent_tokens.org_id "
        "AND x.correlation_key = 'token:' || agent_tokens.id::text)"
    ),
    "operator_tokens": _older("operator_tokens.expires_at", MIN_TOKEN_DAYS),
    "mcp_tool_changes": (
        f"{_older('mcp_tool_changes.created_at', MIN_TOOL_CHANGE_DAYS)} "
        "AND NOT EXISTS (SELECT 1 FROM public.approvals a "
        "WHERE a.org_id = mcp_tool_changes.org_id AND a.target_kind = 'mcp_tool' "
        "AND a.target_id = mcp_tool_changes.tool_id) "
        "AND NOT EXISTS (SELECT 1 FROM public.incident_items i "
        "JOIN public.mcp_gateway_events g ON g.org_id = i.org_id AND g.id = i.item_id "
        "WHERE i.org_id = mcp_tool_changes.org_id AND g.tool = mcp_tool_changes.tool_name)"
    ),
}


def _create_log() -> None:
    op.create_table(
        LOG,
        sa.Column(
            "id", postgresql.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column("org_id", postgresql.UUID(), nullable=False),
        sa.Column("run_id", postgresql.UUID(), nullable=False),
        sa.Column("as_of", sa.DateTime(timezone=True), nullable=False),
        sa.Column("settings", postgresql.JSONB(), nullable=False),
        sa.Column("counts", postgresql.JSONB(), nullable=False),
        sa.Column("actor", sa.String(300), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.PrimaryKeyConstraint("id", name=f"pk_{LOG}"),
        sa.ForeignKeyConstraint(["org_id"], ["organizations.id"], name=f"fk_{LOG}_org_id"),
        sa.CheckConstraint(f"actor ~ '{CLI_PATTERN}'", name=f"ck_{LOG}_actor"),
        comment="What each retention batch deleted. Append-only, not tamper-proof.",
    )
    op.create_index(f"ix_{LOG}_org_id_created_at", LOG, ["org_id", "created_at"])
    op.execute(f"ALTER TABLE public.{LOG} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE public.{LOG} FORCE ROW LEVEL SECURITY")
    op.execute(
        f"CREATE POLICY tenant_isolation ON public.{LOG} USING ({MATCH}) WITH CHECK ({MATCH})"
    )
    op.execute(f"GRANT INSERT ON public.{LOG} TO {ROLE}")


def upgrade() -> None:
    op.create_index("ix_incident_items_org_id_item_id", "incident_items", ["org_id", "item_id"])
    op.create_index("ix_event_keys_org_id_received_at", "event_keys", ["org_id", "received_at"])
    op.create_index(
        "ix_event_processing_org_id_processed_at", "event_processing", ["org_id", "processed_at"]
    )
    op.create_index(
        "ix_mcp_gateway_events_org_id_token_id", "mcp_gateway_events", ["org_id", "token_id"]
    )

    # USAGE on the schema comes from init-roles.sh with the role, so it is not granted here.
    op.execute(f"GRANT SELECT (id) ON public.organizations TO {ROLE}")
    # To list organizations for ``--all``; the column grant limits what is seen to their IDs.
    op.execute(
        f"CREATE POLICY retention_list ON public.organizations FOR SELECT TO {ROLE} USING (true)"
    )
    for table, columns in HOLD_READS.items():
        op.execute(f"GRANT SELECT ({columns}) ON public.{table} TO {ROLE}")
    for table, (columns, lock_column) in ACCESS.items():
        op.execute(f"GRANT SELECT ({columns}), DELETE ON public.{table} TO {ROLE}")
        # SELECT ... FOR UPDATE SKIP LOCKED needs UPDATE on some column. The policy below lets
        # the role lock a row and refuses every new version of one.
        op.execute(f"GRANT UPDATE ({lock_column}) ON public.{table} TO {ROLE}")
        op.execute(
            f"CREATE POLICY retention_no_update ON public.{table} AS RESTRICTIVE FOR UPDATE "
            f"TO {ROLE} USING (true) WITH CHECK (false)"
        )
        op.execute(
            f"CREATE POLICY retention_delete ON public.{table} AS RESTRICTIVE FOR DELETE "
            f"TO {ROLE} USING ({DELETABLE[table]})"
        )
    _create_log()

    for table in APP_DELETE_REVOKED:
        op.execute(f"REVOKE DELETE ON public.{table} FROM {APP_ROLE}")


def downgrade() -> None:
    for table in APP_DELETE_REVOKED:
        op.execute(f"GRANT DELETE ON public.{table} TO {APP_ROLE}")

    op.drop_table(LOG)
    # Every policy first: they refer to columns of other tables.
    for table in ACCESS:
        op.execute(f"DROP POLICY retention_delete ON public.{table}")
        op.execute(f"DROP POLICY retention_no_update ON public.{table}")
    for table, (columns, lock_column) in ACCESS.items():
        op.execute(f"REVOKE UPDATE ({lock_column}) ON public.{table} FROM {ROLE}")
        op.execute(f"REVOKE SELECT ({columns}), DELETE ON public.{table} FROM {ROLE}")
    for table, columns in HOLD_READS.items():
        op.execute(f"REVOKE SELECT ({columns}) ON public.{table} FROM {ROLE}")
    op.execute("DROP POLICY retention_list ON public.organizations")
    op.execute(f"REVOKE SELECT (id) ON public.organizations FROM {ROLE}")

    op.drop_index("ix_mcp_gateway_events_org_id_token_id", "mcp_gateway_events")
    op.drop_index("ix_event_processing_org_id_processed_at", "event_processing")
    op.drop_index("ix_event_keys_org_id_received_at", "event_keys")
    op.drop_index("ix_incident_items_org_id_item_id", "incident_items")
