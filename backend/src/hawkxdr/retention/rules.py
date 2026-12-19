"""What each prunable table's rows age by, and what holds an old row back.

Every predicate is SQL over the alias ``t`` with the parameters ``:org`` and ``:<category>_cutoff``.
The dry run and the apply use the same rules. The one difference is what "kept" means for a row
that another row refers to: a dry run has deleted nothing, so it asks whether the referring row
would survive (``applying=False``); an apply runs in dependency order, so what still exists is
kept (``applying=True``). The database holds the retention role to a minimum age and to the same
holds (migration 0018).
"""

from collections.abc import Callable
from dataclasses import dataclass

# Categories: each has one period and one cutoff.
EVENTS = "events"
EVENT_KEYS = "event_keys"
INCIDENTS = "incidents"
TOKENS = "tokens"
TOOL_CHANGES = "tool_changes"


@dataclass(frozen=True)
class Context:
    """What the predicates depend on: the categories with a period, and dry run or apply."""

    enabled: frozenset[str]
    applying: bool


@dataclass(frozen=True)
class Table:
    """One table whose old rows are deleted in batches."""

    name: str
    category: str
    keys: tuple[str, ...]
    age: str
    """The column a row's age is counted from."""
    holds: Callable[[Context], tuple[tuple[str, str], ...]]
    """``(reason, predicate)`` pairs: an old row is deleted only if no predicate is true."""


def _no_holds(_: Context) -> tuple[tuple[str, str], ...]:
    return ()


def _decided(table: str, incident: str) -> str:
    """No approval, record or execution of this incident, directly or by its investigations."""
    return (
        f"NOT EXISTS (SELECT 1 FROM public.{table} d WHERE d.org_id = {incident}.org_id "
        f"AND (d.incident_id = {incident}.id OR d.investigation_id IN "
        "(SELECT v.id FROM public.investigations v "
        f"WHERE v.org_id = {incident}.org_id AND v.incident_id = {incident}.id)))"
    )


def undecided(incident: str) -> str:
    """No person ever decided anything about this incident."""
    return " AND ".join(
        _decided(table, incident) for table in ("approvals", "approval_records", "executions")
    )


def releasable(incident: str) -> str:
    """Whether the incident aliased ``incident`` is old enough and held by nothing."""
    return (
        f"coalesce({incident}.status = 'resolved' "
        f"AND {incident}.resolved_at < :{INCIDENTS}_cutoff AND {undecided(incident)}, false)"
    )


def _incident_kept(context: Context, incident: str) -> str:
    """Whether an incident row that exists will still exist after this run."""
    if context.applying or INCIDENTS not in context.enabled:
        return "true"
    return f"NOT {releasable(incident)}"


def _referenced(context: Context, row: str) -> str:
    """Whether a kept incident refers to the raw row aliased ``row``."""
    return (
        "EXISTS (SELECT 1 FROM public.incident_items i "
        "JOIN public.incidents x ON x.org_id = i.org_id AND x.id = i.incident_id "
        f"WHERE i.org_id = {row}.org_id AND i.item_id = {row}.id "
        f"AND {_incident_kept(context, 'x')})"
    )


def _unprocessed(row: str) -> str:
    return (
        "NOT EXISTS (SELECT 1 FROM public.event_processing p "
        f"WHERE p.org_id = {row}.org_id AND p.event_row_id = {row}.id)"
    )


# The raw, per-item tables and the column each one ages by.
RAW = {"events": "received_at", "guard_decisions": "created_at", "mcp_gateway_events": "created_at"}


def _raw_kept(context: Context, table: str, row: str) -> str:
    """Whether a raw row that exists will still exist after this run."""
    if context.applying or EVENTS not in context.enabled:
        return "true"
    return (
        f"NOT coalesce({row}.{RAW[table]} < :{EVENTS}_cutoff AND NOT {_unprocessed(row)} "
        f"AND NOT {_referenced(context, row)}, false)"
    )


def _raw_holds(context: Context) -> tuple[tuple[str, str], ...]:
    # "unprocessed": no worker has seen it, so detection has not either.
    return (("incident", _referenced(context, "t")), ("unprocessed", _unprocessed("t")))


def _processing_holds(context: Context) -> tuple[tuple[str, str], ...]:
    kept = " OR ".join(
        f"EXISTS (SELECT 1 FROM public.{table} r WHERE r.org_id = t.org_id "
        f"AND r.id = t.event_row_id AND {_raw_kept(context, table, 'r')})"
        for table in RAW
    )
    return (("row_kept", f"({kept})"),)


def _key_holds(context: Context) -> tuple[tuple[str, str], ...]:
    return (
        (
            "event_kept",
            "EXISTS (SELECT 1 FROM public.events e WHERE e.org_id = t.org_id "
            "AND e.app_id = t.app_id AND e.event_id = t.event_id "
            f"AND {_raw_kept(context, 'events', 'e')})",
        ),
    )


def _agent_token_holds(context: Context) -> tuple[tuple[str, str], ...]:
    return (
        (
            "approval",
            "EXISTS (SELECT 1 FROM public.approvals a WHERE a.org_id = t.org_id "
            "AND ((a.target_kind = 'agent_token' AND a.target_id = t.id) "
            "OR coalesce(a.snapshot -> 'token_ids' ? t.id::text, false)))",
        ),
        (
            "gateway_denial",
            "EXISTS (SELECT 1 FROM public.mcp_gateway_events g WHERE g.org_id = t.org_id "
            f"AND g.token_id = t.id AND {_raw_kept(context, 'mcp_gateway_events', 'g')})",
        ),
        (
            "incident",
            "EXISTS (SELECT 1 FROM public.incidents x WHERE x.org_id = t.org_id "
            f"AND x.correlation_key = 'token:' || t.id::text AND {_incident_kept(context, 'x')})",
        ),
    )


def _tool_change_holds(context: Context) -> tuple[tuple[str, str], ...]:
    return (
        (
            "approval",
            "EXISTS (SELECT 1 FROM public.approvals a WHERE a.org_id = t.org_id "
            "AND a.target_kind = 'mcp_tool' AND a.target_id = t.tool_id)",
        ),
        (
            "incident",
            # By name: a kept denial may name a server that has since been removed.
            "EXISTS (SELECT 1 FROM public.incident_items i "
            "JOIN public.incidents x ON x.org_id = i.org_id AND x.id = i.incident_id "
            "JOIN public.mcp_gateway_events g ON g.org_id = i.org_id AND g.id = i.item_id "
            "WHERE i.org_id = t.org_id AND g.tool = t.tool_name "
            f"AND {_incident_kept(context, 'x')})",
        ),
    )


# In this order, so that a row is only deleted once nothing that needs it is left.
TABLES: tuple[Table, ...] = (
    *(
        Table(
            name,
            EVENTS,
            ("id", column) if name != "mcp_gateway_events" else ("id",),
            column,
            _raw_holds,
        )
        for name, column in RAW.items()
    ),
    Table(
        "correlation_signals",
        EVENTS,
        ("org_id", "app_id", "rule_id", "correlation_key", "item_id"),
        "seen_at",
        _no_holds,
    ),
    Table(
        "event_processing",
        EVENTS,
        ("org_id", "event_row_id"),
        "processed_at",
        _processing_holds,
    ),
    Table("event_keys", EVENT_KEYS, ("app_id", "event_id"), "received_at", _key_holds),
    Table("agent_tokens", TOKENS, ("id",), "expires_at", _agent_token_holds),
    Table("operator_tokens", TOKENS, ("id",), "expires_at", _no_holds),
    Table("mcp_tool_changes", TOOL_CHANGES, ("id",), "created_at", _tool_change_holds),
)

# Deleted with their incident, children first. ``incidents`` itself goes last.
INCIDENT_CHILDREN = (
    "incident_items",
    "incident_evidence",
    "alert_deliveries",
    "investigation_claims",
    "investigations",
)
