"""What the rest of the platform may know about the policy engine."""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, JsonValue


class Action(StrEnum):
    """What the caller must do with the content."""

    ALLOW = "allow"
    BLOCK = "block"
    ALERT = "alert"


class Enforcement(StrEnum):
    """What a tenant wants done with a block."""

    BLOCK = "block"
    ALERT_ONLY = "alert_only"


class FailMode(StrEnum):
    """What a check answers when the engine cannot."""

    CLOSED = "closed"
    OPEN = "open"


@dataclass(frozen=True, slots=True)
class TenantGuardSettings:
    """One organization's guard modes. The defaults apply until they are changed."""

    enforcement: Enforcement = Enforcement.BLOCK
    fail_mode: FailMode = FailMode.CLOSED
    dry_run: bool = False
    kill_switch: bool = False


class Severity(StrEnum):
    """How serious a matched rule is."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Match(BaseModel):
    """One rule that matched. ``reason`` is written by the rule, never taken from input."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    rule_id: str = Field(min_length=1, max_length=200)
    severity: Severity
    reason: str = Field(max_length=500)
    tags: list[str]


class Decision(BaseModel):
    """The outcome of one check."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    action: Action
    matches: list[Match]
    engine_error: bool = False
    """The engine did not answer, and ``action`` comes from the fail mode."""


class PolicyEngineError(Exception):
    """The engine gave no usable decision. The message never quotes the input."""


class PolicyEngine(Protocol):
    """Evaluates the guard policy."""

    async def evaluate(self, document: Mapping[str, JsonValue]) -> Decision:
        """Return the decision for ``document``, or raise ``PolicyEngineError``."""
        ...

    async def close(self) -> None:
        """Release connections."""
        ...


class FailModeResolver(Protocol):
    """Chooses what an application's checks answer when the engine cannot."""

    async def fail_mode(self, org_id: UUID, app_id: UUID) -> FailMode:
        """Return the fail mode for one application."""
        ...


class TenantSettingsResolver(FailModeResolver, Protocol):
    """Also gives an organization's other guard modes."""

    async def settings(self, org_id: UUID) -> TenantGuardSettings:
        """Return the organization's settings, or raise if they cannot be read."""
        ...
