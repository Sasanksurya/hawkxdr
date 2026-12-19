"""The cost of a run before it is made: calls and a rough token estimate (no database)."""

import math
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import uuid4

from evals.investigator.cache import Cache
from evals.investigator.records import PlannedRun, run_key
from hawkxdr.alerts.pseudonyms import Pseudonymizer
from hawkxdr.investigator import prompt
from hawkxdr.investigator.context import Facts, build_context
from hawkxdr.investigator.schema import Action


@dataclass(frozen=True, slots=True)
class Estimate:
    """What a run would cost. Input is estimated at 3 characters per token, as the budget does."""

    runs: int
    cached: int
    investigator_calls: int
    judge_calls_at_most: int
    input_tokens: int
    output_tokens_at_most: int
    seconds_at_delay: float

    @property
    def judge_input_tokens_at_most(self) -> int:
        """Rough: the judge re-reads the same context, the report and its own prompt."""
        return self.input_tokens


def _facts(run: PlannedRun) -> Facts:
    case = run.case
    now = datetime.now(UTC)
    return Facts(
        org_id=uuid4(),
        incident_id=uuid4(),
        app_id=uuid4(),
        rule_id=case.rule_id,
        severity=case.severity,
        status="open",
        item_count=case.item_count if case.item_count is not None else len(case.evidence),
        tags=tuple(case.tags),
        first_seen=now,
        last_seen=now,
        correlation_key="actor:x",
        evidence_status="ready",
        evidence=tuple((uuid4(), row.item_type, dict(row.fields)) for row in case.evidence),
    )


def estimate(
    runs: list[PlannedRun],
    *,
    cache: Cache,
    provider: str,
    model: str,
    golden: str,
    max_output: int,
    max_context_bytes: int,
    delay: float,
    judge_scope_runs: int,
    judge_delay: float,
) -> Estimate:
    """Return the cost of ``runs``, not counting runs already in the cache."""
    current = prompt.load()
    pseudonyms = Pseudonymizer(bytes(32))
    todo = cached = tokens = 0
    for run in runs:
        key = run_key(
            run,
            prompt_sha256=current.sha256,
            provider=provider,
            model=model,
            golden=golden,
            max_output=max_output,
        )
        if cache.get(key) is not None:
            cached += 1
            continue
        todo += 1
        # No database here: the full action list is the longest the line can be (an upper bound).
        text = build_context(
            _facts(run), pseudonyms, max_context_bytes, available=tuple(Action)
        ).text
        tokens += math.ceil((len(current.text) + len(text)) / 3)
    seconds = todo * delay + judge_scope_runs * judge_delay
    return Estimate(len(runs), cached, todo, judge_scope_runs, tokens, todo * max_output, seconds)
