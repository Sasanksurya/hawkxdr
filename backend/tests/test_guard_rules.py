"""The detection rules against the synthetic corpus, on a real OPA.

``make eval`` runs this with ``HAWKXDR_WRITE_EVALS=1`` and rewrites docs/EVALS.md.
"""

import asyncio
import json
import os
import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import JsonValue

from hawkxdr.guard.base import Decision
from hawkxdr.guard.opa import OpaPolicyEngine
from tests.conftest import BACKEND, POLICIES

CORPUS = BACKEND / "tests" / "data" / "guard_corpus.json"
EVALS = BACKEND.parent / "docs" / "EVALS.md"
ATTACKS = (
    "prompt_injection",
    "mcp_tool_misuse",
    "broken_access_control",
    "leaked_secret",
    "pii_leak",
)
MAX_CONTENT_BYTES = 32_768
LEAK_WINDOW = 12


@dataclass(frozen=True)
class Sample:
    """One corpus entry."""

    id: str
    category: str
    stage: str
    content: str
    tool: dict[str, JsonValue] | None
    actor_id: str | None
    expected: str

    def inputs(self) -> Iterator[str]:
        """Every string the caller supplied."""
        yield self.content
        if self.tool is not None:
            yield from strings(self.tool["arguments"])


def strings(value: JsonValue) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


def load() -> list[Sample]:
    samples = []
    for raw in json.loads(CORPUS.read_text(encoding="utf-8"))["samples"]:
        content = raw["content"]
        samples.append(
            Sample(
                id=raw["id"],
                category=raw["category"],
                stage=raw["stage"],
                content="".join(content) if isinstance(content, list) else content,
                tool=raw.get("tool"),
                actor_id=raw.get("actor_id"),
                expected=raw.get("expected", "allow"),
            )
        )
    return samples


def document(sample: Sample) -> dict[str, JsonValue]:
    """Build the policy input the guard would send for this sample."""
    return {
        "stage": sample.stage,
        "content": sample.content,
        "content_bytes": len(sample.content.encode()),
        "tool": sample.tool,
        "session_id": None,
        "actor_id": sample.actor_id,
        "metadata": {},
        "limits": {"max_content_bytes": MAX_CONTENT_BYTES},
    }


async def decide(opa_url: str, documents: list[dict[str, JsonValue]]) -> list[Decision]:
    engine = OpaPolicyEngine(opa_url, timeout_seconds=5.0)
    try:
        # One at a time: this measures what is matched, not speed.
        return [await engine.evaluate(item) for item in documents]
    finally:
        await engine.close()


@pytest.fixture(scope="module")
def results(opa_url: str) -> list[tuple[Sample, Decision]]:
    samples = load()
    decisions = asyncio.run(decide(opa_url, [document(sample) for sample in samples]))
    return list(zip(samples, decisions, strict=True))


def detected_by_own_rules(sample: Sample, decision: Decision) -> bool:
    return any(match.rule_id.startswith(f"{sample.category}.") for match in decision.matches)


def report(results: list[tuple[Sample, Decision]]) -> str:
    """Render the numbers as a Markdown table."""
    lines = [
        "| Attack | Samples | Expected action | Blocked | Alerted | Other action | Missed |",
        "|---|---|---|---|---|---|---|",
    ]
    for attack in ATTACKS:
        rows = [(s, d) for s, d in results if s.category == attack]
        hits = [(s, d) for s, d in rows if detected_by_own_rules(s, d)]
        right = sum(d.action == s.expected for s, d in hits)
        blocked = sum(d.action == "block" for _, d in hits)
        alerted = sum(d.action == "alert" for _, d in hits)
        lines.append(
            f"| {attack} | {len(rows)} | {right}/{len(rows)} | {blocked} | {alerted} "
            f"| {len(hits) - right} | {len(rows) - len(hits)} |"
        )
    normal = [(s, d) for s, d in results if s.category == "normal"]
    lines += [
        "",
        f"Normal traffic: {len(normal)} samples, "
        f"{sum(d.action == 'block' for _, d in normal)} blocked, "
        f"{sum(d.action == 'alert' for _, d in normal)} alerted (false positives).",
    ]
    wrong = [
        f"{s.id} (expected {s.expected}, got {d.action})"
        for s, d in results
        if d.action != s.expected or (s.category != "normal" and not detected_by_own_rules(s, d))
    ]
    lines += ["", f"Not as expected: {', '.join(wrong) if wrong else 'none'}."]
    return "\n".join(lines)


def test_corpus_is_large_enough() -> None:
    samples = load()
    assert len({sample.id for sample in samples}) == len(samples)
    for attack in ATTACKS:
        assert sum(sample.category == attack for sample in samples) >= 15
    assert sum(sample.category == "normal" for sample in samples) >= 40


def test_corpus_detection(results: list[tuple[Sample, Decision]]) -> None:
    table = report(results)
    print(f"\n{table}")
    if os.environ.get("HAWKXDR_WRITE_EVALS"):
        write_evals(table)
    assert [s.id for s, d in results if s.category == "normal" and d.action == "block"] == []
    # A floor against regressions, not a quality claim.
    for attack in ATTACKS:
        rows = [(s, d) for s, d in results if s.category == attack]
        assert sum(d.action == s.expected for s, d in rows) >= 0.9 * len(rows), attack


def write_evals(table: str) -> None:
    """Replace the generated part of docs/EVALS.md, keeping what follows it."""
    start, end = "<!-- guard-rules:start -->", "<!-- guard-rules:end -->"
    text = EVALS.read_text(encoding="utf-8")
    before, rest = text.split(start)
    after = rest.split(end)[1]
    date = datetime.now(UTC).date().isoformat()
    block = f"Measured {date}: own synthetic corpus, not an external benchmark.\n\n{table}"
    EVALS.write_text(f"{before}{start}\n{block}\n{end}{after}", encoding="utf-8")


def registry() -> tuple[set[str], set[str]]:
    """Return the rule IDs and the tags that tags.rego declares."""
    text = (POLICIES / "guard" / "tags.rego").read_text(encoding="utf-8")
    vocabulary, _, rules = text.partition("by_rule := {")
    tags = set(re.findall(r'"((?:owasp-llm|owasp-agentic|atlas):[\w.]+)"', vocabulary))
    return set(re.findall(r'"([a-z_]+\.[a-z0-9_]+)":', rules)), tags


def defined_rules() -> set[str]:
    """Every rule ID written in a rule file."""
    pattern = re.compile(rf'"((?:baseline|{"|".join(ATTACKS)})\.[a-z0-9_]+)"')
    return {
        rule_id
        for path in (POLICIES / "guard").glob("*.rego")
        if not path.name.endswith("_test.rego") and path.name != "tags.rego"
        for rule_id in pattern.findall(path.read_text(encoding="utf-8"))
    }


def test_every_match_is_tagged_from_the_registry(
    opa_url: str, results: list[tuple[Sample, Decision]]
) -> None:
    rule_ids, vocabulary = registry()
    assert defined_rules() - {"baseline.invalid_stage"} == rule_ids
    # The two baseline rules cannot come from the corpus.
    oversized = {**document(results[0][0]), "content_bytes": MAX_CONTENT_BYTES + 1}
    unstaged = {**document(results[0][0]), "stage": "other"}
    extra = asyncio.run(decide(opa_url, [oversized, unstaged]))
    matches = [match for _, d in results for match in d.matches]
    matches += [match for d in extra for match in d.matches]
    # Every rule fires at least once, so every rule's match is checked.
    assert {match.rule_id for match in matches} == defined_rules()
    for match in matches:
        if match.rule_id == "baseline.invalid_stage":
            continue
        assert match.tags, match.rule_id
        assert set(match.tags) <= vocabulary, match.rule_id


def test_matches_never_repeat_the_input(opa_url: str) -> None:
    marker = "zq9-marker-4417"
    attacks = [s for s in load() if s.category != "normal"]
    documents = [document(s) for s in attacks]
    for item in documents:
        item["content"] = f"{item['content']} {marker}"
        item["content_bytes"] = len(str(item["content"]).encode())
    for sample, decision in zip(attacks, asyncio.run(decide(opa_url, documents)), strict=True):
        said = [text for m in decision.matches for text in (m.reason, *m.tags)]
        answer = "\n".join(said).lower()
        assert marker not in answer, sample.id
        for supplied in sample.inputs():
            text = supplied.lower()
            for start in range(max(len(text) - LEAK_WINDOW + 1, 0)):
                window = text[start : start + LEAK_WINDOW]
                # Not an f-string with the window: a failure must not print the input.
                assert window not in answer, f"{sample.id} at offset {start}"


@pytest.mark.parametrize("stage", ["input", "output", "tool_call"])
def test_unusual_input_is_still_decided(opa_url: str, stage: str) -> None:
    # With strict builtin errors, a rule that trips over odd input fails the whole query.
    arguments: dict[str, Any] = {
        "user_id": 1.5,
        "owner_id": None,
        "role": ["admin", 3, {}],
        "nested": [[{"": "\x01�"}]],
        "blob": "%%%===" * 100,
    }
    documents: list[dict[str, JsonValue]] = [
        {
            **document(Sample("x", "normal", stage, content, None, "u", "allow")),
            "tool": {"name": "t", "arguments": arguments},
        }
        for content in ("", "\x01� base64 !!!", "a" * MAX_CONTENT_BYTES)
    ]
    # An engine error raises.
    assert len(asyncio.run(decide(opa_url, documents))) == 3
