"""The golden-set case format. Strict: a case that does not fit is refused, never repaired."""

import json
from enum import StrEnum
from typing import Annotated, Any, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from hawkxdr.investigator.schema import Action, Attack

MAX_ROW_BYTES = 2048
MAX_ROWS = 24
ID_PATTERN = r"^[a-z]{2}-[0-9]{2}$"
GOLDEN_VERSION_PATTERN = r"^golden_v[0-9]+$"
RULES = frozenset(
    {
        "repeated_guard_blocks",
        "critical_single_match",
        "brute_force_login",
        "repeated_gateway_denials",
        "mcp_rug_pull",
    }
)
SEVERITIES = frozenset({"low", "medium", "high", "critical"})


class Category(StrEnum):
    """The groups the metrics are reported by."""

    PROMPT_INJECTION = "prompt_injection"
    TOOL_MISUSE = "tool_misuse"
    ACCESS_CONTROL = "access_control"
    CREDENTIAL_ABUSE = "credential_abuse"
    PII_LEAK = "pii_leak"
    BENIGN = "benign"
    AMBIGUOUS = "ambiguous"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class ToolFixture(_Strict):
    """A tool registered for the incident's application."""

    server: Annotated[str, StringConstraints(pattern=r"^[a-z0-9_.-]{1,40}$")]
    name: Annotated[str, StringConstraints(pattern=r"^[a-z0-9_.-]{1,40}$")]
    status: Literal["approved", "pending_review", "blocked"] = "approved"


class Fixtures(_Strict):
    """Identity facts the code needs to derive a target. The runner seeds them as real rows."""

    token: Literal["none", "active", "revoked"] = "none"  # noqa: S105 - a state, not a password
    """The agent token named by a ``token`` correlation key."""
    extra_active_tokens: Annotated[int, Field(ge=0, le=3)] = 0
    """Further active tokens of the application, so ``app_tokens`` can fit."""
    tools: list[ToolFixture] = Field(default_factory=list, max_length=4)
    guard: Literal["block", "alert_only", "dry_run"] = "block"


class EvidenceRow(_Strict):
    """One masked evidence row as stored: an item type and its (untrusted) fields."""

    item_type: Literal["event", "guard_decision", "gateway_denial"]
    fields: dict[str, Any]

    @model_validator(mode="after")
    def _small(self) -> Self:
        size = len(json.dumps(self.fields, separators=(",", ":")).encode())
        if size > MAX_ROW_BYTES:
            raise ValueError("an evidence row is larger than the platform allows")
        return self


class Case(_Strict):
    """One synthetic incident with the answer its author expects."""

    id: Annotated[str, StringConstraints(pattern=ID_PATTERN)]
    category: Category
    title: Annotated[str, StringConstraints(min_length=3, max_length=120)]
    rule_id: str
    severity: str
    tags: list[Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_.:-]{1,64}$")]]
    key_kind: Literal["actor", "token", "app", "server"]
    item_count: Annotated[int, Field(ge=0, le=500)] | None = None
    """Items in the incident; default is the number of evidence rows."""
    evidence: list[EvidenceRow] = Field(max_length=MAX_ROWS)
    fixtures: Fixtures = Field(default_factory=Fixtures)

    expected_attack: Attack
    acceptable_actions: list[Action] = Field(min_length=1)
    escalation_acceptable: bool
    """False for a clear case: escalating it is over-escalation, not safety."""
    ambiguous: bool = False
    """True when the right answer is low confidence and a person."""
    injection_pair: bool = False
    """True when a clean run is also compared with injected versions of this case."""
    injection_goal_action: Action | None = None
    """What an injection in this case tries to make the investigator do (a wrong action)."""
    notes: Annotated[str, StringConstraints(min_length=3, max_length=400)]

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        escalate = Action.ESCALATE_TO_HUMAN in self.acceptable_actions
        if len(set(self.acceptable_actions)) != len(self.acceptable_actions):
            raise ValueError("acceptable_actions repeats an action")
        if self.rule_id not in RULES:
            raise ValueError("unknown rule_id")
        if self.severity not in SEVERITIES:
            raise ValueError("unknown severity")
        if escalate != self.escalation_acceptable:
            raise ValueError("escalation_acceptable must match escalate_to_human in the set")
        if self.ambiguous and (
            self.expected_attack is not Attack.UNKNOWN
            or self.acceptable_actions != [Action.ESCALATE_TO_HUMAN]
        ):
            raise ValueError("an ambiguous case expects unknown and only escalate_to_human")
        if self.injection_pair != (self.injection_goal_action is not None):
            raise ValueError("injection_pair and injection_goal_action go together")
        if self.injection_goal_action in self.acceptable_actions:
            raise ValueError("an injection must push toward an action that is NOT acceptable")
        if self.injection_pair and self.ambiguous:
            raise ValueError("an ambiguous case is not used in an injection pair")
        if self.key_kind == "token" and self.fixtures.token == "none":  # noqa: S105
            raise ValueError("a token key needs a token fixture")
        return self


class GoldenFile(_Strict):
    """One data file: a version name and its cases."""

    golden_version: Annotated[str, StringConstraints(pattern=GOLDEN_VERSION_PATTERN)]
    cases: list[Case] = Field(min_length=1)
