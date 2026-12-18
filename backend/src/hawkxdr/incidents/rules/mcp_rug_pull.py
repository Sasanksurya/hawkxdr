"""An MCP upstream changed a tool after it was pinned: a rug pull, critical on its own."""

from datetime import timedelta

from hawkxdr.incidents.base import Finding, Item, ItemType, Rule, Severity, keys

# owasp-llm:LLM01, owasp-agentic:ASI02, atlas:AML.T0110 AI agent tool poisoning and
# atlas:AML.T0099 AI agent tool data poisoning. All are in policies/guard/tags.rego.
TAGS = ("atlas:AML.T0099", "atlas:AML.T0110", "owasp-agentic:ASI02", "owasp-llm:LLM01")


class McpRugPull(Rule):
    """The first ``upstream_changed`` denial opens a critical incident.

    Later ones for the same server within an hour join it.
    """

    rule_id = "mcp_rug_pull"
    window = timedelta(hours=1)

    def match(self, item: Item) -> Finding | None:
        """Open for a denial with the reason ``upstream_changed``."""
        if item.type is not ItemType.GATEWAY_DENIAL or item.reason != "upstream_changed":
            return None
        return Finding(
            keys=keys(server=item.server) or ("app",),
            severity=Severity.CRITICAL,
            title="MCP upstream changed a pinned tool",
            tags=TAGS,
        )


rule = McpRugPull()
