"""Model providers. 5a has the interface and a deterministic fake; real providers come later.

A provider gets text and returns text with token counts. It is never given a tool, a secret
or a connection to anything: the model can only write words.
"""

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

_RULE = re.compile(r"^rule: ([a-z0-9_.]+)$", re.MULTILINE)
_IDS = re.compile(r"^evidence_item_ids: (.*)$", re.MULTILINE)


@dataclass(frozen=True, slots=True)
class ModelRequest:
    """What one model call receives."""

    system: str
    user: str


@dataclass(frozen=True, slots=True)
class ModelReply:
    """What one model call returns. The text is untrusted."""

    text: str
    input_tokens: int
    output_tokens: int


class ModelProvider(Protocol):
    """An async model. ``name`` and ``version`` are stored with every result."""

    name: str
    version: str

    async def complete(self, request: ModelRequest) -> ModelReply:
        """Answer one request, or raise. A raised error is never shown or stored."""
        ...


def estimate_tokens(text: str) -> int:
    """Return a rough count, one token per four characters. Only the fake provider uses it."""
    return -(-len(text) // 4)


# What the fake says for each rule: (attack, confidence, action).
_BY_RULE = {
    "repeated_guard_blocks": ("prompt_injection", "medium", "enable_guard_block_mode"),
    "critical_single_match": ("leaked_secrets", "medium", "escalate_to_human"),
    "brute_force_login": ("access_control", "medium", "disable_api_key"),
    "repeated_gateway_denials": ("access_control", "medium", "revoke_agent_tokens"),
    "mcp_rug_pull": ("tool_misuse", "high", "block_mcp_tool"),
}


def rule_based_reply(request: ModelRequest) -> str:
    """Return a valid report chosen from the rule in the header. It reads no evidence."""
    match = _RULE.search(request.user)
    attack, confidence, action = _BY_RULE.get(
        match.group(1) if match else "", ("unknown", "low", "escalate_to_human")
    )
    ids = _IDS.search(request.user)
    cited = [item for item in (ids.group(1).split(",") if ids else []) if item][:1]
    return json.dumps(
        {
            "summary": "Deterministic test report chosen from the rule of the incident.",
            "likely_attack": attack,
            "confidence": confidence,
            "reasoning": ["Chosen by rule name by the fake provider, not by analysis."],
            "recommended_action": action,
            "evidence_item_ids": cited,
        }
    )


class FakeProvider:
    """A model that answers by a function of the request. No network, no randomness."""

    name = "fake"
    version = "deterministic-1"

    def __init__(self, responder: Callable[[ModelRequest], str] = rule_based_reply) -> None:
        """Answer with ``responder``, which may also raise to simulate a failing model."""
        self._responder = responder
        self.calls = 0
        self.requests: list[ModelRequest] = []

    async def complete(self, request: ModelRequest) -> ModelReply:
        """Return the responder's text. Token counts are estimates of four characters each."""
        self.calls += 1
        self.requests.append(request)
        text = self._responder(request)
        return ModelReply(
            text,
            estimate_tokens(request.system) + estimate_tokens(request.user),
            estimate_tokens(text),
        )
