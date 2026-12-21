"""What a correlation rule sees and answers. A rule reads identifiers, never content.

For events, the engine searches the attributes for secrets first (``event_secrets``) and hands a
rule the IDs of what matched, as it does a guard decision's.
"""

from abc import ABC, abstractmethod
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import ClassVar
from uuid import UUID

from hawkxdr.guard.base import Severity

__all__ = [
    "Finding",
    "GuardMatch",
    "Item",
    "ItemType",
    "Rule",
    "Severity",
    "Status",
    "highest",
    "keys",
]

_RANK = {severity: rank for rank, severity in enumerate(Severity)}


class Status(StrEnum):
    """Where an incident is in its life."""

    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"


class ItemType(StrEnum):
    """What an incident item refers to."""

    EVENT = "event"
    GUARD_DECISION = "guard_decision"
    GATEWAY_DENIAL = "gateway_denial"


@dataclass(frozen=True, slots=True)
class GuardMatch:
    """A guard rule that matched, with its registry tags."""

    rule_id: str
    tags: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Item:
    """One processed event or guard decision. Every string in it is untrusted data."""

    id: UUID
    type: ItemType
    org_id: UUID
    app_id: UUID
    seen_at: datetime
    """When the server received it. Client clocks are not trusted."""
    label: str
    """The event type, ``guard.decision`` or ``gateway.denial``."""
    actor_id: str | None = None
    session_id: str | None = None
    source: str | None = None
    decided_action: str | None = None
    engine_error: bool = False
    dry_run: bool = False
    bypassed: bool = False
    matches: tuple[GuardMatch, ...] = ()
    """Guard rules that matched: of a decision, or secret rules found in an event."""
    token_id: str | None = None
    server: str | None = None
    reason: str | None = None
    """For a denied gateway call: the reason code."""


@dataclass(frozen=True, slots=True)
class Finding:
    """That an item counts for a rule."""

    keys: tuple[str, ...]
    """Ways to group it, most specific first. It joins at most one incident of the rule."""
    severity: Severity
    title: str
    """Shown to people and put in messages: never built from caller-supplied text."""
    tags: tuple[str, ...] = ()


class Rule(ABC):
    """A correlation rule. A module in ``incidents.rules`` defines one, named ``rule``."""

    rule_id: ClassVar[str]
    # Plain attributes, not class variables: a rule may read its window from configuration.
    window: timedelta
    """How close items must be to count together, and how long an incident stays quiet
    before a new one may open."""
    threshold: int = 1
    one_per_actor: bool = False
    """Count each actor once: ``threshold`` is then a number of actors, not of items."""

    @abstractmethod
    def match(self, item: Item) -> Finding | None:
        """Return how ``item`` counts, or ``None``."""

    def severity_at(self, item_count: int) -> Severity:
        """Return the least severity of an incident holding ``item_count`` items."""
        return Severity.LOW


def highest(severities: Iterable[Severity]) -> Severity:
    """Return the most serious of ``severities``."""
    return max(severities, key=_RANK.__getitem__)


def keys(**identifiers: str | None) -> tuple[str, ...]:
    """Return ``name:value`` for each identifier that is present, in the order given."""
    return tuple(f"{name}:{value}" for name, value in identifiers.items() if value)
