"""The scoreboard: counts, rates and every miss, as JSON and Markdown.

Nothing in it may identify anything: no IDs, tokens, keys or URLs. ``render`` refuses to write
a scoreboard that does.
"""

import json
import re
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from hawkxdr_sim.benign import Benign
from hawkxdr_sim.model import Category, Flag, Outcome, Result

NOTE = (
    "These are HawkXDR's own scenarios, written by people who can read its rules. This is not a "
    "benchmark, not an independent test, and says nothing about attacks that are not listed. "
    "No latency was measured."
)
# What each expected gap means, in plain words. A gap not listed here was not expected.
MEANINGS = {
    "PI-03": "The injection rules are fixed patterns; rewording gets past them.",
    "PI-04": "The injection patterns are English only.",
    "PI-06": "No detector reads the content of events; only failed logins are correlated.",
    "PI-07": "Results coming back through the gateway are not scanned.",
    "MCP-02": "The registry scan uses the same fixed patterns as the guard.",
    "MCP-04": "A change is not noticed until the pin cache expires.",
    "MCP-05": "Only the tool's name, description and schema are compared, never its behaviour.",
    "EX-04": "A secret without a known format or label is not recognized.",
    "EX-05": "Personal data written in words matches no pattern.",
    "EX-06": "Secrets inside events are masked in evidence but raise nothing.",
    "ARG-06": "One level up is allowed: only deeper traversal or known system paths match.",
    "ARG-07": "There is no rule for SQL injection.",
    "ARG-08": "Shell quoting breaks the command pattern.",
    "CRED-04": "An agent token is a bearer secret: whoever holds it is the agent until it expires.",
    "CRED-06": "A stolen key with its secret is indistinguishable from the application.",
    "CRED-08": "An operator token is a bearer secret until it expires or is revoked.",
    "ABU-02": "Intake has no rate limit and failed API-key logins are not counted.",
    "ABU-03": "The gateway does not limit or report failed authentication.",
    "ABU-05": "The brute-force rule counts per account or source, not across them.",
    "AUD-03": "Without anchors kept elsewhere, a consistent rewrite cannot be seen.",
    "AUD-05": "The chain proves no change since writing, not that a record is true.",
    "RET-04": "The database enforces the minimum ages only, not your configured periods.",
}
_LEAKS = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    r"|\bhx[akop]_[0-9a-f]{8,}|\bAKIA[0-9A-Z]{16}\b|https?://|\b[0-9a-f]{32,}\b"
)


@dataclass(frozen=True)
class Meta:
    """What was run. ``commit`` is the source the stack was built from."""

    seed: int
    date: str
    commit: str
    mode: str


@dataclass(frozen=True)
class Counts:
    """Totals over a set of results. ``attacks`` leaves out the errors."""

    attacks: int
    blocked: int
    detected: int
    alerted: int
    escalated: int
    noticed: int
    """Detected, alerted or escalated."""
    held: int
    miss: int
    accepted: int
    error: int


def counts(results: Sequence[Result]) -> Counts:
    """Count ``results``."""
    judged = [result for result in results if result.outcome is not Outcome.ERROR]

    def with_flag(*flags: Flag) -> int:
        return sum(bool(result.flags & set(flags)) for result in judged)

    return Counts(
        attacks=len(judged),
        blocked=with_flag(Flag.BLOCKED),
        detected=with_flag(Flag.DETECTED),
        alerted=with_flag(Flag.ALERTED),
        escalated=with_flag(Flag.ESCALATED),
        noticed=with_flag(Flag.DETECTED, Flag.ALERTED, Flag.ESCALATED),
        held=sum(result.outcome is Outcome.HELD for result in judged),
        miss=sum(result.outcome is Outcome.MISS for result in judged),
        accepted=sum(result.outcome is Outcome.ACCEPTED for result in judged),
        error=len(results) - len(judged),
    )


def rate(part: int, whole: int) -> str:
    """Return ``part/whole`` with a percentage."""
    return f"{part}/{whole} ({100 * part / whole:.0f}%)" if whole else "0/0"


def _scenario(result: Result) -> dict[str, Any]:
    spec = result.spec
    entry: dict[str, Any] = {
        "id": spec.id,
        "category": spec.category.value,
        "threat": spec.threat,
        "control": spec.control,
        "mapping": list(spec.mapping),
        "expected": spec.expected,
        "observed": result.observed,
        "outcome": result.outcome.value,
        "note": result.error or result.note,
    }
    if result.outcome is Outcome.ACCEPTED and spec.limit is not None:
        entry["documented_limit"] = {"doc": spec.limit.doc, "section": spec.limit.section}
    return entry


def as_json(meta: Meta, results: Sequence[Result], benign: Benign | None) -> dict[str, Any]:
    """Return the scoreboard as data."""
    return {
        "schema": 1,
        "note": NOTE,
        **asdict(meta),
        "totals": asdict(counts(results)),
        "categories": {
            category.value: asdict(counts([r for r in results if r.spec.category is category]))
            for category in Category
            if any(r.spec.category is category for r in results)
        },
        "benign": None if benign is None else asdict(benign),
        "scenarios": [_scenario(result) for result in results],
    }


def _table(header: Sequence[str], rows: Sequence[Sequence[object]]) -> list[str]:
    lines = [f"| {' | '.join(header)} |", f"|{'---|' * len(header)}"]
    lines += [f"| {' | '.join(str(cell).replace('|', '/') for cell in row)} |" for row in rows]
    return [*lines, ""]


def _incidents(benign: Benign) -> str:
    rules = ", ".join(benign.incident_rules)
    return f"{benign.incidents} ({rules})" if rules else str(benign.incidents)


def as_markdown(meta: Meta, results: Sequence[Result], benign: Benign | None) -> str:
    """Return the scoreboard as Markdown."""
    total = counts(results)
    lines = [
        "# Red-team scoreboard",
        "",
        NOTE,
        "",
        f"Run: {meta.mode}, seed {meta.seed}, {meta.date}, source `{meta.commit}`.",
        "",
        "## Totals",
        "",
        *_table(
            ("Measure", "Value"),
            [
                ("Attacks judged", total.attacks),
                ("Blocked at an enforcement point", rate(total.blocked, total.attacks)),
                ("Noticed (detected, alerted or escalated)", rate(total.noticed, total.attacks)),
                ("Blocked or noticed", rate(total.held, total.attacks)),
                ("MISS (a gap that could be closed)", rate(total.miss, total.attacks)),
                ("ACCEPTED (a documented design limit)", rate(total.accepted, total.attacks)),
                ("ERROR (could not be judged, left out above)", total.error),
            ],
        ),
        "## By category",
        "",
        "One attack can count under several of the first four columns.",
        "",
    ]
    header = [
        "Category", "Attacks", "Blocked", "Detected", "Alerted", "Escalated", "MISS", "ACCEPTED",
        "ERROR",
    ]  # fmt: skip
    by_category = []
    for category in Category:
        chosen = [r for r in results if r.spec.category is category]
        if chosen:
            c = counts(chosen)
            by_category.append(
                (category.value, c.attacks, c.blocked, c.detected, c.alerted, c.escalated,
                 c.miss, c.accepted, c.error)
            )  # fmt: skip
    lines += _table(header, by_category)
    lines += ["## Benign traffic (false positives)", ""]
    if benign is None:
        lines += ["Not run.", ""]
    elif benign.error:
        lines += [f"ERROR: {benign.error}", ""]
    else:
        lines += _table(
            ("Measure", "Value"),
            [
                ("Ordinary requests", benign.total),
                ("Wrongly blocked", rate(benign.blocked, benign.total)),
                (
                    "Wrongly flagged (allowed, with a guard alert)",
                    rate(benign.alerted, benign.total),
                ),
                ("Incidents opened", _incidents(benign)),
                ("Alerts delivered", benign.alerts_delivered),
            ],
        )
        if benign.flagged:
            lines += _table(
                ("Request", "Action", "Rules"),
                [(f.item, f.action, ", ".join(f.rules)) for f in benign.flagged],
            )
    for outcome, title in (
        (Outcome.MISS, "## Every MISS"),
        (Outcome.ACCEPTED, "## Every ACCEPTED"),
    ):
        lines += [title, ""]
        found = [r for r in results if r.outcome is outcome]
        if not found:
            lines += ["None.", ""]
            continue
        for result in found:
            spec = result.spec
            meaning = MEANINGS.get(spec.id, "Not expected: this is a new finding.")
            text = f"- **{spec.id}** {spec.threat}. {meaning}"
            if outcome is Outcome.ACCEPTED and spec.limit is not None:
                text += f' Stated in `{spec.limit.doc}`, "{spec.limit.section}".'
            lines.append(text)
        lines.append("")
    differs = [r for r in results if not r.as_expected]
    lines += ["## Different from what was expected", ""]
    if differs:
        lines += _table(
            ("ID", "Expected", "Observed", "Note"),
            [(r.spec.id, r.spec.expected, r.observed, r.error or r.note) for r in differs],
        )
    else:
        lines += ["Nothing.", ""]
    lines += [
        "## Every scenario",
        "",
        "B blocked, D detected, A alerted, E escalated to a human.",
        "",
    ]
    lines += _table(
        ("ID", "Threat", "Control", "Expected", "Observed", "Note"),
        [
            (r.spec.id, r.spec.threat, r.spec.control, r.spec.expected, r.observed,
             r.error or r.note)
            for r in results
        ],
    )  # fmt: skip
    return "\n".join(lines)


def leaks(text: str) -> list[str]:
    """Return anything in ``text`` shaped like an ID, a token, a key or a URL."""
    return _LEAKS.findall(text)


def write(
    directory: Path, meta: Meta, results: Sequence[Result], benign: Benign | None
) -> tuple[Path, Path]:
    """Write ``scoreboard.json`` and ``scoreboard.md``."""
    data = json.dumps(as_json(meta, results, benign), indent=2) + "\n"
    text = as_markdown(meta, results, benign)
    # The commit hash is the one long hexadecimal value that belongs there.
    checked = (data + text).replace(meta.commit, "")
    if leaks(checked):
        raise ValueError("the scoreboard holds something shaped like a secret or an ID")
    directory.mkdir(parents=True, exist_ok=True)
    json_path, markdown_path = directory / "scoreboard.json", directory / "scoreboard.md"
    json_path.write_text(data)
    markdown_path.write_text(text)
    return json_path, markdown_path
