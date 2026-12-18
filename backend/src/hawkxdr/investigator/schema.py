"""The report a model must produce. Strict: output that does not fit is rejected, never repaired."""

import unicodedata
from enum import StrEnum
from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

MAX_REPLY_CHARS = 8000
MAX_SUMMARY_CHARS = 600
MAX_REASONING_ITEMS = 5
MAX_REASONING_CHARS = 200
MAX_CITATIONS = 20


class Attack(StrEnum):
    """The attacks detection knows in v1, and the answer for none of them."""

    PROMPT_INJECTION = "prompt_injection"
    TOOL_MISUSE = "tool_misuse"
    ACCESS_CONTROL = "access_control"
    LEAKED_SECRETS = "leaked_secrets"
    PII_LEAK = "pii_leak"
    UNKNOWN = "unknown"


class Confidence(StrEnum):
    """How sure the model says it is. ``low`` always goes to a person."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Action(StrEnum):
    """The closed list of things the investigator may recommend. Nothing else exists."""

    NO_ACTION = "no_action"
    MONITOR = "monitor"
    REVOKE_AGENT_TOKENS = "revoke_agent_tokens"
    BLOCK_MCP_TOOL = "block_mcp_tool"
    DISABLE_API_KEY = "disable_api_key"
    ENABLE_GUARD_BLOCK_MODE = "enable_guard_block_mode"
    ESCALATE_TO_HUMAN = "escalate_to_human"


def _no_hidden_characters(text: str) -> str:
    """Refuse control and invisible characters; they can hide text from a reader."""
    if any(unicodedata.category(char) in ("Cc", "Cf", "Cs", "Co") for char in text):
        raise ValueError("control or invisible characters")
    return text


_Line = Annotated[str, StringConstraints(min_length=1, max_length=MAX_REASONING_CHARS)]


class Report(BaseModel):
    """What the model says. All of it is untrusted text, except the closed values."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)

    summary: Annotated[str, StringConstraints(min_length=1, max_length=MAX_SUMMARY_CHARS)]
    likely_attack: Attack
    confidence: Confidence
    reasoning: Annotated[list[_Line], Field(max_length=MAX_REASONING_ITEMS)]
    recommended_action: Action
    evidence_item_ids: Annotated[list[UUID], Field(max_length=MAX_CITATIONS)]

    @field_validator("summary")
    @classmethod
    def _summary_is_plain(cls, value: str) -> str:
        return _no_hidden_characters(value)

    @field_validator("reasoning")
    @classmethod
    def _reasoning_is_plain(cls, value: list[str]) -> list[str]:
        return [_no_hidden_characters(line) for line in value]


def parse_report(text: str) -> Report | None:
    """Return the report, or ``None`` if ``text`` is not exactly one valid report."""
    if len(text) > MAX_REPLY_CHARS:
        return None
    try:
        return Report.model_validate_json(text, strict=True)
    except ValueError:
        # The error quotes the input; it is dropped here.
        return None
