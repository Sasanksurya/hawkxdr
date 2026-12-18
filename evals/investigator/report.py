"""Assemble the machine-readable results file. It holds no key, no URL and no raw evidence."""

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any

from evals.investigator import LABEL, judge, metrics
from evals.investigator.loader import Golden
from evals.investigator.records import RunRecord
from evals.investigator.summary import render
from hawkxdr.investigator import prompt

SCHEMA_VERSION = 1


def assemble(
    golden: Golden,
    records: list[RunRecord],
    *,
    provider: str,
    model: str,
    live_calls: int,
    delay: float,
    max_output: int,
    judge_info: dict[str, Any] | None,
) -> dict[str, Any]:
    """Return the results of a run as one JSON-serialisable dictionary."""
    current = prompt.load()
    ran = {r.case_id for r in records}
    cases = [c for c in golden.cases if c.id in ran]
    results: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "label": LABEL,
        "golden": {
            "version": golden.version,
            "sha256": golden.sha256,
            "n_cases": len(golden.cases),
            "by_category": golden.by_category(),
        },
        "prompt": {"version": current.version, "sha256": current.sha256},
        "run": {
            "provider": provider,
            "model": model,
            "live_calls": live_calls,
            "cache_hits": sum(r.from_cache for r in records),
            "delay_seconds": delay,
            "max_output_tokens": max_output,
        },
        "judge": judge_info,
        "runs": [asdict(r) for r in records],
        "analysis": metrics.compute(records, cases),
        "judge_analysis": metrics.judge_metrics(records) if judge_info else None,
    }
    return results


def write(results: dict[str, Any], out: Path) -> tuple[Path, Path]:
    """Write ``out`` (JSON) and a Markdown summary beside it; return both paths."""
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(results, indent=1, sort_keys=True) + "\n")
    summary = out.with_suffix(".md")
    summary.write_text(render(results))
    return out, summary


def judge_description(provider: str, model: str, same: bool) -> dict[str, Any]:
    """Return the judge's identity for the results file."""
    current = judge.load_prompt()
    return {
        "provider": provider,
        "model": model,
        "prompt_version": current.version,
        "prompt_sha256": current.sha256,
        "same_model_as_investigator": same,
    }
