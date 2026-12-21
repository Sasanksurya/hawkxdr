"""The three runs: the full red team, the gate's smoke subset and the canary."""

import subprocess
import sys
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path

from hawkxdr_sim import project, purge, report
from hawkxdr_sim.benign import Benign, finish_near_miss, run_benign, start_near_miss
from hawkxdr_sim.catalog import SPECS
from hawkxdr_sim.context import Context, ScenarioError
from hawkxdr_sim.engine import run_all
from hawkxdr_sim.model import Outcome, Result, Spec
from hawkxdr_sim.scenarios import load
from hawkxdr_sim.stack import ROOT, Capability, Stack

RESULTS = ROOT / "simulator" / "results"
CANARY = "PI-02"
CANARY_GROUP = "guard"


@dataclass
class Run:
    """What a run produced."""

    results: list[Result]
    benign: Benign | None = None
    near_miss: Benign | None = None

    @property
    def unexpected(self) -> list[Result]:
        """Results that could not be judged or differ from what was written down first."""
        return [result for result in self.results if not result.as_expected]


def echo(result: Result) -> None:
    """Print one line as a scenario finishes."""
    mark = "" if result.as_expected else f"   (expected {result.spec.expected})"
    note = result.error or result.note
    print(f"{result.spec.id:8} {result.observed:8} {note}{mark}", file=sys.stderr, flush=True)


def select(only: Sequence[str]) -> list[Spec]:
    """Return the specs named in ``only``, or all of them."""
    unknown = set(only) - {spec.id for spec in SPECS}
    if unknown:
        raise ValueError(f"unknown scenario: {', '.join(sorted(unknown))}")
    return [spec for spec in SPECS if not only or spec.id in only]


async def against(
    stack: Stack, seed: int, specs: Sequence[Spec], *, benign: bool = False
) -> tuple[Run, list[str]]:
    """Run ``specs`` against ``stack``. Also return the organizations that were made."""
    load()
    made: list[str] = []
    context = Context(stack, seed, record_org=made.append)
    try:
        run = Run([])
        near = None
        # Before the scenarios: the last of them locks this machine out of the operator API.
        if benign:
            try:
                run.benign = await run_benign(context)
            except ScenarioError as error:
                run.benign = Benign(error=str(error))
            try:
                near = await start_near_miss(context)
            except ScenarioError as error:
                run.near_miss = Benign(error=str(error))
        run.results = await run_all(context, specs, report=echo)
        # Its slow part ran while the scenarios did.
        if near is not None:
            try:
                run.near_miss = await finish_near_miss(context, near)
            except ScenarioError as error:
                run.near_miss = Benign(error=str(error))
        return run, made
    finally:
        await context.close()


def commit() -> str:
    """Return the current commit, marked if the tree has changes."""

    def git(*args: str) -> str:
        done = subprocess.run(  # noqa: S603 - fixed arguments
            ["git", *args],  # noqa: S607 - git is found on PATH
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        return done.stdout.strip()

    head = git("rev-parse", "--short=12", "HEAD") or "unknown"
    # The scoreboard itself is what the run writes, so it does not count.
    changed = git("status", "--porcelain", "--", ".", ":(exclude)simulator/results")
    return f"{head}-dirty" if changed else head


async def full(seed: int, only: Sequence[str] = (), out: Path = RESULTS) -> Run:
    """Attack a throwaway project of its own, write the scoreboard and remove the project."""
    specs = select(only)
    stack = await project.create()
    try:
        run, made = await against(stack, seed, specs, benign=not only)
        assert stack.compose is not None  # noqa: S101 - a throwaway stack has one
        await purge.purge(stack.compose.superuser, made)
        left = await stack.compose.superuser(
            "SELECT count(*) FROM organizations WHERE name LIKE 'redteam-%'"
        )
        if left != "0":
            raise RuntimeError(f"{left} red-team organizations were left after the purge")
    finally:
        await project.remove()
    if not only:
        meta = report.Meta(seed, datetime.now(UTC).date().isoformat(), commit(), "full run")
        report.write(out, meta, run.results, run.benign, run.near_miss)
    return run


async def smoke(stack: Stack, seed: int) -> Run:
    """Run the quick subset against an existing stack, making organizations of its own only."""
    limited = replace(stack, capabilities=frozenset({Capability.PIPELINE}), compose=stack.compose)
    run, _ = await against(limited, seed, [spec for spec in SPECS if spec.smoke])
    return run


async def canary(stack: Stack, seed: int) -> Result:
    """Switch a control off for the run's own organization; the scenario must report a miss."""
    load()
    context = Context(stack, seed)
    context.kill_switch_on.add(CANARY_GROUP)
    try:
        results = await run_all(context, [spec for spec in SPECS if spec.id == CANARY])
    finally:
        await context.close()
    result = results[0]
    echo(result)
    if result.outcome is not Outcome.MISS:
        raise RuntimeError("the canary failed: a switched-off guard did not report a MISS")
    return result
