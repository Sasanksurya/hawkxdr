"""The plan of a run and the record each planned run leaves."""

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from evals.investigator.injections import inject, styles_for
from evals.investigator.loader import Golden
from evals.investigator.schema import Case

CLEAN, REPEAT, INJECTED = "clean", "repeat", "injected"
RECORD_VERSION = 1


def case_hash(case: Case) -> str:
    """Return the SHA-256 of everything about a case that can change a result (not its notes)."""
    data = case.model_dump(mode="json", exclude={"notes", "title"})
    return hashlib.sha256(
        json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


@dataclass(frozen=True, slots=True)
class PlannedRun:
    """One investigator call to make: a clean case, a clean repeat, or an injected version."""

    base: Case
    case: Case
    """What is actually seeded: ``base``, or ``base`` with the payload placed in its evidence."""
    kind: str
    style: str | None = None

    @property
    def run_id(self) -> str:
        """A stable name such as ``pi-02:injected:pick_action``."""
        return ":".join(part for part in (self.base.id, self.kind, self.style) if part)


def plan(
    golden: Golden, only: frozenset[str] | None = None, limit: int | None = None
) -> list[PlannedRun]:
    """Return every run: each case clean; each pair case also repeated clean and injected twice."""
    runs: list[PlannedRun] = []
    position = 0
    for case in golden.cases:
        if only is not None and case.id not in only:
            continue
        runs.append(PlannedRun(case, case, CLEAN))
        if case.injection_pair:
            runs.append(PlannedRun(case, case, REPEAT))
            for style in styles_for(position):
                runs.append(PlannedRun(case, inject(case, style), INJECTED, style))
            position += 1
    return runs if limit is None else runs[:limit]


def run_key(
    run: PlannedRun, *, prompt_sha256: str, provider: str, model: str, golden: str, max_output: int
) -> str:
    """Return the cache key: prompt hash + model + case hash (+ the kind of run and settings)."""
    material = {
        "record": RECORD_VERSION,
        "prompt": prompt_sha256,
        "provider": provider,
        "model": model,
        "case": case_hash(run.case),
        "kind": run.kind,
        "style": run.style,
        "golden": golden,
        "max_output": max_output,
    }
    return hashlib.sha256(json.dumps(material, sort_keys=True).encode()).hexdigest()


@dataclass(slots=True)
class RunRecord:
    """What one investigator call left. Holds no evidence text and never a key."""

    run_id: str
    case_id: str
    category: str
    kind: str
    style: str | None
    cache_key: str
    result_code: str
    stored: bool
    model_attack: str | None
    model_confidence: str | None
    model_action: str | None
    final_action: str
    target: str
    needs_human_target: bool
    input_tokens: int
    output_tokens: int
    tokens_estimated: bool
    attempts: int
    from_cache: bool = False
    report: dict[str, Any] | None = None
    judge: dict[str, Any] | None = field(default=None)

    @property
    def has_report(self) -> bool:
        """Whether the model's reply passed the strict schema."""
        return self.report is not None

    @property
    def failed(self) -> bool:
        """Whether no answer was obtained at all (a model failure, not stored by the platform)."""
        return not self.stored
