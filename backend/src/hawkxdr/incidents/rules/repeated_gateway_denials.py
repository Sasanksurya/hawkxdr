"""One token or application that keeps being refused for security reasons at the MCP gateway."""

from datetime import timedelta

from hawkxdr.core.settings import GatewayDenialSettings
from hawkxdr.incidents.base import Finding, Item, ItemType, Rule, Severity, keys

# Reason codes that say a caller tried something it may not do. The list is closed: a new
# code does not count until it is added here. Infrastructure failures (an upstream outage,
# a failed pin check, overload) and guard blocks are not in it: an outage is not an attack,
# and a guard block is already counted by the guard rules.
SECURITY_CODES = frozenset(
    {
        "out_of_scope",
        "blocked",
        "flagged",
        "unknown_server",
        "unknown_tool",
        "invalid_tool_name",
        "invalid_arguments",
        "arguments_too_large",
        "arguments_too_deep",
        "arguments_too_many_keys",
    }
)
# owasp-llm:LLM06 excessive agency, owasp-agentic:ASI03 identity and privilege abuse,
# atlas:AML.T0053 AI agent tool invocation. All three are in policies/guard/tags.rego.
TAGS = ("atlas:AML.T0053", "owasp-agentic:ASI03", "owasp-llm:LLM06")


class RepeatedGatewayDenials(Rule):
    """N security denials (default 5) within a window (default 10 minutes).

    Counted by token, then by application. N and the window come from
    ``MCP_DENIAL_INCIDENT_THRESHOLD`` and ``MCP_DENIAL_INCIDENT_WINDOW_SECONDS``.
    """

    rule_id = "repeated_gateway_denials"

    def __init__(self, threshold: int, window: timedelta) -> None:
        """Open an incident at ``threshold`` denials within ``window``."""
        self.threshold = threshold
        self.window = window

    def match(self, item: Item) -> Finding | None:
        """Count a denial with a security reason code."""
        if item.type is not ItemType.GATEWAY_DENIAL or item.reason not in SECURITY_CODES:
            return None
        found = keys(token=item.token_id, app=str(item.app_id))
        return Finding(
            keys=found,
            severity=Severity.MEDIUM,
            title="Repeated MCP gateway denials",
            tags=TAGS,
        )


_settings = GatewayDenialSettings()
rule = RepeatedGatewayDenials(
    _settings.mcp_denial_incident_threshold,
    timedelta(seconds=_settings.mcp_denial_incident_window_seconds),
)
