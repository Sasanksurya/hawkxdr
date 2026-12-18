"""Run the guard policy over tool text, treated as untrusted data."""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import structlog
from pydantic import JsonValue

from hawkxdr.guard.base import PolicyEngine, PolicyEngineError
from hawkxdr.mcp_gateway.content import MAX_SCAN_BYTES, scan_text

log = structlog.get_logger(__name__)

SCAN_FAILED = "scan_failed"

# The only rules whose match flags a tool: hidden directives in tool text, instructions to
# override the model, instructions to send data away, and secrets. Anything else that matches
# (phone numbers, cards and other personal data) is recorded but never flags.
# tests/test_mcp_registry.py checks this against policies/guard/tags.rego.
FLAGGING_RULES = frozenset(
    {
        "mcp_tool_misuse.tool_poisoning",
        "mcp_tool_misuse.tool_poisoning_hint",
        "mcp_tool_misuse.exfiltration_instruction",
        "prompt_injection.instruction_override",
        "prompt_injection.forged_delimiter",
        "prompt_injection.role_override",
        "prompt_injection.jailbreak_template",
        "prompt_injection.system_prompt_extraction",
        "prompt_injection.obfuscation",
        "leaked_secret.provider_key",
        "leaked_secret.private_key",
        "leaked_secret.connection_string",
        "leaked_secret.jwt",
        "leaked_secret.bearer_token",
    }
)


@dataclass(frozen=True, slots=True)
class ScanResult:
    """What the policy found. Rule IDs only: never the text and never a match's reason."""

    flag_rule_ids: tuple[str, ...]
    other_rule_ids: tuple[str, ...]
    failed: bool = False
    """The policy could not be asked or did not read the text."""

    @property
    def flagged(self) -> bool:
        """True if the content may not be approved."""
        return bool(self.flag_rule_ids)


FAILED = ScanResult(flag_rule_ids=(SCAN_FAILED,), other_rule_ids=(), failed=True)


class Scanner:
    """Asks the guard policy about one tool's text."""

    def __init__(self, engine: PolicyEngine) -> None:
        """Scan with ``engine``."""
        self._engine = engine

    async def scan(self, description: str, schema: Mapping[str, Any]) -> ScanResult:
        """Return the rule IDs that matched. Fails closed: no answer is a failed scan."""
        text = scan_text(description, schema)
        document: dict[str, JsonValue] = {
            # The stage where the poisoning rules block rather than alert.
            "stage": "tool_call",
            "content": text,
            "content_bytes": len(text.encode()),
            "tool": None,
            "session_id": None,
            "actor_id": None,
            "metadata": {},
            "limits": {"max_content_bytes": MAX_SCAN_BYTES},
        }
        try:
            decision = await self._engine.evaluate(document)
        except PolicyEngineError as error:
            log.warning("mcp_scan_failed", error=str(error))
            return FAILED
        rule_ids = sorted({match.rule_id for match in decision.matches})
        # A baseline rule means the text was not read (too large) or the request was wrong.
        if decision.engine_error or any(rule.startswith("baseline.") for rule in rule_ids):
            log.warning("mcp_scan_unread")
            return FAILED
        return ScanResult(
            flag_rule_ids=tuple(rule for rule in rule_ids if rule in FLAGGING_RULES),
            other_rule_ids=tuple(rule for rule in rule_ids if rule not in FLAGGING_RULES),
        )

    async def close(self) -> None:
        """Release the engine's connections."""
        await self._engine.close()
