"""The registry of scenario checks and the loop that runs them."""

import sys
import traceback
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass

from hawkxdr_sim.catalog import BY_ID
from hawkxdr_sim.context import Context, ScenarioError
from hawkxdr_sim.model import Flag, Result, Spec
from hawkxdr_sim.stack import Capability


@dataclass(frozen=True, slots=True)
class Observation:
    """What a check saw. ``note`` is fixed text: never an ID, a token or a URL."""

    flags: frozenset[Flag] = frozenset()
    note: str = ""


def seen(*flags: Flag, note: str = "") -> Observation:
    """Return an observation of ``flags``."""
    return Observation(frozenset(flags), note)


def blocked_if(condition: bool, note: str = "") -> Observation:
    """Return ``BLOCKED`` when ``condition`` holds and nothing otherwise."""
    return seen(*([Flag.BLOCKED] if condition else []), note=note)


Check = Callable[[Context], Awaitable[Observation]]


@dataclass(frozen=True, slots=True)
class Registered:
    """One scenario's check and what the stack must offer to run it."""

    check: Check
    needs: frozenset[Capability]


REGISTRY: dict[str, Registered] = {}


def scenario(identifier: str, *needs: Capability) -> Callable[[Check], Check]:
    """Register the check of the catalog entry ``identifier``."""

    def register(check: Check) -> Check:
        if identifier not in BY_ID or identifier in REGISTRY:
            raise ValueError(f"{identifier}: unknown or registered twice")
        REGISTRY[identifier] = Registered(check, frozenset(needs))
        return check

    return register


# These leave state behind that would disturb others, so they run last.
RUN_LAST = ("ABU-01",)


def runnable(specs: Sequence[Spec], capabilities: frozenset[Capability]) -> list[Spec]:
    """Return the specs this stack can run, in the order to run them."""
    able = [spec for spec in specs if REGISTRY[spec.id].needs <= capabilities]
    return sorted(able, key=lambda spec: spec.id in RUN_LAST)


async def run_scenario(context: Context, spec: Spec) -> Result:
    """Run one check. Anything it cannot judge is an ``ERROR``, never a block."""
    try:
        observation = await REGISTRY[spec.id].check(context)
    except ScenarioError as error:
        return Result(spec, error=str(error))
    except Exception as error:  # one broken scenario must not end the run
        # The full error can hold IDs: it goes to the terminal, never into the results.
        traceback.print_exc(file=sys.stderr)
        return Result(spec, error=type(error).__name__)
    return Result(spec, observation.flags, note=observation.note)


async def run_all(
    context: Context,
    specs: Sequence[Spec],
    *,
    report: Callable[[Result], None] = lambda result: None,
) -> list[Result]:
    """Run every spec the stack can run and return the results in catalog order."""
    results: dict[str, Result] = {}
    for spec in runnable(specs, context.stack.capabilities):
        results[spec.id] = await run_scenario(context, spec)
        report(results[spec.id])
    return [results[spec.id] for spec in specs if spec.id in results]
