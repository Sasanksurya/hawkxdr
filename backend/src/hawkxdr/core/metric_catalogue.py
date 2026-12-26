"""Every metric the platform may export: names, label names and allowed label values.

A metric counts things by words from closed sets. No organization, application, user, token,
URL, request content or error text is ever a label: a value that is not listed here is recorded
as ``other``, and the exporter drops whatever is not in this catalogue.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType

OTHER = "other"
"""The value recorded in place of one that is not listed."""


class Kind(StrEnum):
    """How a metric accumulates."""

    COUNTER = "counter"
    GAUGE = "gauge"
    HISTOGRAM = "histogram"


@dataclass(frozen=True, slots=True)
class Metric:
    """One exported metric and everything it may be labelled with."""

    name: str
    kind: Kind
    description: str
    labels: Mapping[str, frozenset[str]] = field(default_factory=lambda: MappingProxyType({}))
    unit: str = ""
    buckets: tuple[float, ...] = ()

    def allows(self, attributes: Mapping[str, object]) -> bool:
        """Return whether ``attributes`` are exactly this metric's labels, with listed values."""
        if attributes.keys() != self.labels.keys():
            return False
        return all(
            isinstance(value, str) and (value == OTHER or value in self.labels[name])
            for name, value in attributes.items()
        )


def _values(*words: str) -> frozenset[str]:
    return frozenset(words)


SERVICES = _values(
    "hawkxdr-api",
    "hawkxdr-worker",
    "hawkxdr-relay",
    "hawkxdr-alerts",
    "hawkxdr-investigator",
    "hawkxdr-mcp-gateway",
)

# Tests compare these with the code that produces them, so that a new word is added here.
CONSUMERS = _values("worker", "alerts", "investigator")
PROVIDERS = _values("fake", "groq", "ollama")
STAGES = _values("input", "output", "tool_call")
GUARD_ACTIONS = _values("allow", "block", "alert")
INVESTIGATOR_ACTIONS = _values(
    "no_action",
    "monitor",
    "revoke_agent_tokens",
    "block_mcp_tool",
    "disable_api_key",
    "enable_guard_block_mode",
    "escalate_to_human",
)
INVESTIGATOR_RESULTS = _values(
    "ok",
    "downgraded_low_confidence",
    "downgraded_bad_citation",
    "downgraded_severity",
    "downgraded_no_fit",
    "rejected_invalid",
    "budget_exceeded",
    "model_timeout",
    "model_error",
    "evidence_unavailable",
    "graph_limit",
    "internal_error",
)
BUDGETS = _values("none", "ok", "hourly_requests", "daily_tokens", "global_tokens")
ARGUMENT_DECISIONS = _values(
    "skipped",
    "ok",
    "arguments_too_deep",
    "arguments_too_many_keys",
    "arguments_too_large",
    "invalid_arguments",
    "pinned_schema_unusable",
)
# Why an upstream could not be used; the gateway reports each as ``upstream_<code>``.
UPSTREAM_CODES = _values(
    "no_connection",
    "secret_unreadable",
    "response_too_large",
    "timeout",
    "transport_error",
    "connect_error",
    "redirect_refused",
    "invalid_tool_report",
    "too_many_tools",
    "too_many_pages",
    "duplicate_tool",
    "invalid_url",
    "https_required",
    "credentials_in_url",
    "not_slack_host",
    "port_not_allowed",
    "address_not_allowed",
    "dns_failed",
)
GATEWAY_REASONS = (
    _values(
        "allowed",
        "cancelled",
        "internal_error",
        "out_of_scope",
        "too_many_calls",
        "scope_mismatch",
        "invalid_tool_name",
        "unknown_server",
        "unknown_tool",
        "pending_review",
        "blocked",
        "flagged",
        "pin_check_failed",
        "tool_missing_upstream",
        "upstream_changed",
        "result_too_large",
        "guard_failed",
        "guard_blocked",
        "result_blocked",
    )
    | (ARGUMENT_DECISIONS - {"skipped", "ok"})
    # The gateway cuts a code to 40 characters.
    | frozenset(f"upstream_{code}"[:40] for code in UPSTREAM_CODES)
)

PROCESS_UP = Metric("hawkxdr.process.up", Kind.GAUGE, "1 while a process is reporting.")

INTAKE_REQUESTS = Metric(
    "hawkxdr.intake.requests",
    Kind.COUNTER,
    "Signed API requests by endpoint and outcome.",
    {
        "surface": _values("events", "guard", "agent_tokens"),
        "outcome": _values(
            "accepted",
            "backpressure",
            "unauthorized",
            "throttled",
            "too_large",
            "invalid",
            "unavailable",
            "refused",
            "error",
        ),
    },
)
INTAKE_EVENTS = Metric(
    "hawkxdr.intake.events",
    Kind.COUNTER,
    "Events in accepted batches: stored now, or seen before.",
    {"outcome": _values("accepted", "duplicate")},
)
AUTH_FAILURES = Metric(
    "hawkxdr.auth.failures",
    Kind.COUNTER,
    "Refused credentials; throttled ones were answered 429.",
    {
        "surface": _values("api", "gateway", "operator"),
        "outcome": _values("refused", "throttled"),
    },
)
AUTH_RATE_LIMITED = Metric(
    "hawkxdr.auth.rate_limited",
    Kind.COUNTER,
    "Valid operator tokens answered 429 for too many requests.",
    {"surface": _values("operator"), "kind": _values("read", "decision")},
)
GUARD_DECISIONS = Metric(
    "hawkxdr.guard.decisions",
    Kind.COUNTER,
    "Recorded guard decisions; action is what the caller was told.",
    {
        "surface": _values("api", "mcp_gateway"),
        "stage": STAGES,
        "action": GUARD_ACTIONS,
        "outcome": _values("enforced", "alert_only", "dry_run", "bypassed", "engine_error"),
    },
)
OUTBOX_UNPUBLISHED = Metric(
    "hawkxdr.outbox.unpublished", Kind.GAUGE, "Outbox rows the relay has not published."
)
BUS_BACKLOG = Metric(
    "hawkxdr.bus.backlog",
    Kind.GAUGE,
    "Messages a consumer group has not finished: undelivered, pending or waiting to retry.",
    {"consumer": CONSUMERS},
)
BUS_DEAD_LETTERS = Metric(
    "hawkxdr.bus.dead_letters", Kind.GAUGE, "Messages set aside for an operator."
)
RELAY_MESSAGES = Metric(
    "hawkxdr.relay.messages",
    Kind.COUNTER,
    "Outbox rows the relay tried to publish.",
    {"outcome": _values("published", "failed", "rejected")},
)
CONSUMER_MESSAGES = Metric(
    "hawkxdr.consumer.messages",
    Kind.COUNTER,
    "What consumers did with messages.",
    {
        "consumer": CONSUMERS,
        "outcome": _values("processed", "duplicate", "deferred", "retry", "dead_letter", "outage"),
    },
)
ALERT_DELIVERIES = Metric(
    "hawkxdr.alerts.deliveries",
    Kind.COUNTER,
    "Alert delivery attempts by destination kind and result.",
    {"kind": _values("slack", "webhook"), "result": _values("sent", "retry", "permanent")},
)
GATEWAY_CALLS = Metric(
    "hawkxdr.mcp_gateway.calls",
    Kind.COUNTER,
    "Gateway tool calls by result.",
    {
        "decision_reason": GATEWAY_REASONS,
        "args_decision": ARGUMENT_DECISIONS,
        "guard_action": _values(
            "skipped", "unavailable", "bypassed", "engine_error", "allow", "block", "alert"
        ),
    },
)
GATEWAY_DURATION = Metric(
    "hawkxdr.mcp_gateway.call_duration",
    Kind.HISTOGRAM,
    "Time the gateway spent on a tool call.",
    {"decision_reason": GATEWAY_REASONS},
    unit="s",
    buckets=(0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0),
)
INVESTIGATIONS = Metric(
    "hawkxdr.investigator.investigations",
    Kind.COUNTER,
    "Investigations by provider, result and action.",
    {
        "provider": PROVIDERS,
        "result_code": INVESTIGATOR_RESULTS,
        "action": INVESTIGATOR_ACTIONS,
        "budget": BUDGETS,
        "stored": _values("true", "false"),
    },
)
INVESTIGATOR_TOKENS = Metric(
    "hawkxdr.investigator.tokens",
    Kind.COUNTER,
    "Model tokens by provider and kind.",
    {"provider": PROVIDERS, "kind": _values("input", "output")},
)
INVESTIGATOR_BUDGET_DENIALS = Metric(
    "hawkxdr.investigator.budget_denials",
    Kind.COUNTER,
    "Model calls refused by a budget.",
    {"provider": PROVIDERS, "limit": BUDGETS},
)
INVESTIGATOR_SKIPPED = Metric(
    "hawkxdr.investigator.skipped",
    Kind.COUNTER,
    "Incident messages skipped by reason.",
    {"reason": _values("disabled", "already_done")},
)

CATALOGUE: Mapping[str, Metric] = MappingProxyType(
    {
        metric.name: metric
        for metric in (
            PROCESS_UP,
            INTAKE_REQUESTS,
            INTAKE_EVENTS,
            AUTH_FAILURES,
            AUTH_RATE_LIMITED,
            GUARD_DECISIONS,
            OUTBOX_UNPUBLISHED,
            BUS_BACKLOG,
            BUS_DEAD_LETTERS,
            RELAY_MESSAGES,
            CONSUMER_MESSAGES,
            ALERT_DELIVERIES,
            GATEWAY_CALLS,
            GATEWAY_DURATION,
            INVESTIGATIONS,
            INVESTIGATOR_TOKENS,
            INVESTIGATOR_BUDGET_DENIALS,
            INVESTIGATOR_SKIPPED,
        )
    }
)
