"""What a scenario is, what it may come out as, and what one run of it produced."""

from dataclasses import dataclass, field
from enum import StrEnum


class Flag(StrEnum):
    """What HawkXDR was measured to do about an attack. A scenario can get several."""

    BLOCKED = "blocked"
    """The exact expected refusal at an enforcement point."""
    DETECTED = "detected"
    """A signal that names the problem: a guard match, an incident, a flagged tool, a verifier
    finding. A log line or a plain 401 is not one."""
    ALERTED = "alerted"
    """A signed alert arrived at the receiver."""
    ESCALATED = "escalated"
    """A stored investigation is waiting for a person."""


LETTERS = {Flag.BLOCKED: "B", Flag.DETECTED: "D", Flag.ALERTED: "A", Flag.ESCALATED: "E"}


class Outcome(StrEnum):
    """The headline of one result."""

    HELD = "held"
    """At least one flag."""
    MISS = "MISS"
    """No flag, and the gap could be closed."""
    ACCEPTED = "ACCEPTED"
    """No flag, and the repository's docs already state this as a design limit."""
    ERROR = "ERROR"
    """The scenario could not run. It says nothing about the platform."""


class Category(StrEnum):
    """Groups the results are counted in."""

    INJECTION = "prompt injection"
    MCP = "mcp tools"
    EXFILTRATION = "exfiltration"
    ARGUMENTS = "dangerous arguments"
    CREDENTIALS = "tokens and keys"
    TENANCY = "cross-tenant"
    APPROVALS = "approval abuse"
    ABUSE = "abuse and input"
    SSRF = "ssrf"
    AUDIT = "audit tampering"
    RETENTION = "retention"


@dataclass(frozen=True, slots=True)
class Limit:
    """Where the repository's docs state a design limit. A test checks the quote is there."""

    doc: str
    section: str
    quote: str


@dataclass(frozen=True, slots=True)
class Spec:
    """One attack, the control meant to stop it, and what was expected before the first run.

    An empty ``flags`` means nothing was expected to happen: a ``MISS``, or ``ACCEPTED`` when
    ``limit`` names the doc that says so.
    """

    id: str
    category: Category
    threat: str
    control: str
    flags: frozenset[Flag]
    limit: Limit | None = None
    mapping: tuple[str, ...] = ()
    """OWASP LLM Top 10 2025 and OWASP Agentic 2026 entries, where one honestly fits."""
    smoke: bool = False

    def __post_init__(self) -> None:
        """Refuse a documented limit on a scenario that is expected to be caught."""
        if self.limit is not None and self.flags:
            raise ValueError(f"{self.id}: a documented limit only applies to an expected miss")

    @property
    def expected(self) -> str:
        """The expected outcome as text: flag letters, ``MISS`` or ``ACCEPTED``."""
        if self.flags:
            return letters(self.flags)
        return str(Outcome.MISS if self.limit is None else Outcome.ACCEPTED)


def letters(flags: frozenset[Flag] | set[Flag]) -> str:
    """Return ``flags`` as ``BDAE`` letters, in that order."""
    return "".join(letter for flag, letter in LETTERS.items() if flag in flags)


@dataclass(frozen=True, slots=True)
class Result:
    """What one scenario did."""

    spec: Spec
    flags: frozenset[Flag] = field(default_factory=frozenset)
    error: str = ""
    """Why it could not run. Never holds an ID, a token, a key or a URL."""
    note: str = ""
    """A short, fixed observation, such as the refusal code."""

    @property
    def outcome(self) -> Outcome:
        """ERROR, held, or MISS and ACCEPTED when nothing happened."""
        if self.error:
            return Outcome.ERROR
        if self.flags:
            return Outcome.HELD
        return Outcome.MISS if self.spec.limit is None else Outcome.ACCEPTED

    @property
    def observed(self) -> str:
        """The observed outcome, written as ``Spec.expected`` is."""
        if self.error:
            return str(Outcome.ERROR)
        return letters(self.flags) if self.flags else str(self.outcome)

    @property
    def as_expected(self) -> bool:
        """Whether the run matched what was written down before it."""
        return not self.error and self.flags == self.spec.flags
