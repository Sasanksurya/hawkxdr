"""The investigation as a LangGraph graph: load, analyze, validate, choose action, result.

Deterministic apart from the model call. Limits are fixed: no node retries, at most
``RECURSION_LIMIT`` steps, and the model call has a timeout. Anything that goes wrong becomes
``escalate_to_human`` with a short code; no error text, no exception and no model output is
kept except the validated report.
"""

import asyncio
from dataclasses import dataclass
from typing import Literal, TypedDict

import structlog
from langgraph.errors import GraphRecursionError
from langgraph.graph import END, START, StateGraph
from langgraph.graph.state import CompiledStateGraph

from hawkxdr.alerts.pseudonyms import Pseudonymizer
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.investigator import actions
from hawkxdr.investigator.actions import Target
from hawkxdr.investigator.context import Context, Facts, build_context
from hawkxdr.investigator.prompt import Prompt
from hawkxdr.investigator.providers import ModelProvider, ModelReply, ModelRequest
from hawkxdr.investigator.schema import Action, Report, parse_report

# Five nodes: a run needs 5 steps. Twice that is room for nothing but a bug.
RECURSION_LIMIT = 10
log = structlog.get_logger(__name__)


@dataclass(frozen=True, slots=True)
class Outcome:
    """The result of one investigation, before it is stored."""

    action: Action
    model_action: Action | None
    target: Target | None
    needs_human_target: bool
    code: str
    report: Report | None
    input_tokens: int
    output_tokens: int
    persist: bool
    """False for a failure that a later run may fix: a model error or evidence not ready."""


class State(TypedDict, total=False):
    """What flows between the nodes."""

    facts: Facts
    context: Context
    reply: ModelReply
    report: Report | None
    failure: str
    outcome: Outcome


@dataclass(slots=True)
class Dependencies:
    """What the nodes use."""

    factory: SessionFactory
    provider: ModelProvider
    prompt: Prompt
    pseudonyms: Pseudonymizer
    max_context_bytes: int
    model_timeout_seconds: float


def _escalate(
    code: str,
    *,
    persist: bool,
    state: State,
    report: Report | None = None,
    model: Action | None = None,
) -> Outcome:
    reply = state.get("reply")
    return Outcome(
        Action.ESCALATE_TO_HUMAN,
        model,
        None,
        False,
        code,
        report,
        reply.input_tokens if reply else 0,
        reply.output_tokens if reply else 0,
        persist,
    )


def build(deps: Dependencies) -> CompiledStateGraph[State, None, State, State]:
    """Compile the graph. The incident's facts go in as the starting state."""

    async def load_context(state: State) -> State:
        facts = state["facts"]
        if facts.evidence_status != "ready" or not facts.evidence:
            return {"facts": facts, "failure": "evidence_unavailable"}
        context = build_context(facts, deps.pseudonyms, deps.max_context_bytes)
        return {"facts": facts, "context": context}

    async def analyze(state: State) -> State:
        request = ModelRequest(deps.prompt.text, state["context"].text)
        try:
            async with asyncio.timeout(deps.model_timeout_seconds):
                reply = await deps.provider.complete(request)
        except TimeoutError:
            return {"failure": "model_timeout"}
        except Exception as error:
            # Only the class name: the message may quote the request or a credential.
            log.warning("investigator_model_error", error_class=type(error).__name__)
            return {"failure": "model_error"}
        return {"reply": reply}

    async def validate(state: State) -> State:
        report = parse_report(state["reply"].text)
        return {"report": report} if report else {"report": None, "failure": "rejected_invalid"}

    async def choose_action(state: State) -> State:
        facts, report = state["facts"], state["report"]
        assert report is not None  # noqa: S101 - the graph only routes here with a report
        proposed = report.recommended_action
        # Each rule is code. The first that applies decides, and every one ends in a person.
        if report.confidence == "low":
            return {
                "outcome": _escalate(
                    "downgraded_low_confidence",
                    persist=True,
                    state=state,
                    report=report,
                    model=proposed,
                )
            }
        if not set(report.evidence_item_ids) <= state["context"].shown_item_ids:
            return {
                "outcome": _escalate(
                    "downgraded_bad_citation",
                    persist=True,
                    state=state,
                    report=report,
                    model=proposed,
                )
            }
        if proposed in actions.QUIET and facts.severity in actions.SERIOUS:
            return {
                "outcome": _escalate(
                    "downgraded_severity", persist=True, state=state, report=report, model=proposed
                )
            }
        found = await actions.fit(deps.factory, facts, proposed)
        if not found.fits:
            return {
                "outcome": _escalate(
                    "downgraded_no_fit", persist=True, state=state, report=report, model=proposed
                )
            }
        reply = state["reply"]
        outcome = Outcome(
            proposed,
            proposed,
            found.target,
            found.needs_human_target,
            "ok",
            report,
            reply.input_tokens,
            reply.output_tokens,
            True,
        )
        return {"outcome": outcome}

    async def result(state: State) -> State:
        if "outcome" in state:
            return {}
        failure = state.get("failure", "internal_error")
        return {"outcome": _escalate(failure, persist=failure == "rejected_invalid", state=state)}

    def after_load(state: State) -> Literal["analyze", "result"]:
        return "result" if "failure" in state else "analyze"

    def after_analyze(state: State) -> Literal["validate", "result"]:
        return "result" if "failure" in state else "validate"

    def after_validate(state: State) -> Literal["choose_action", "result"]:
        return "result" if "failure" in state else "choose_action"

    graph = StateGraph(State)
    # No retry policy on any node: a failure is a result, not a reason to call again.
    graph.add_node("load_context", load_context)
    graph.add_node("analyze", analyze)
    graph.add_node("validate", validate)
    graph.add_node("choose_action", choose_action)
    graph.add_node("result", result)
    graph.add_edge(START, "load_context")
    graph.add_conditional_edges("load_context", after_load)
    graph.add_conditional_edges("analyze", after_analyze)
    graph.add_conditional_edges("validate", after_validate)
    graph.add_edge("choose_action", "result")
    graph.add_edge("result", END)
    return graph.compile()


async def run(deps: Dependencies, facts: Facts) -> Outcome:
    """Run the graph on ``facts``. Any failure is an outcome that goes to a person."""
    compiled = build(deps)
    try:
        final = await compiled.ainvoke(
            {"facts": facts}, config={"recursion_limit": RECURSION_LIMIT}
        )
    except GraphRecursionError:
        return _escalate("graph_limit", persist=False, state={})
    except Exception as error:
        log.warning("investigator_graph_error", error_class=type(error).__name__)
        return _escalate("internal_error", persist=False, state={})
    outcome: Outcome = final["outcome"]
    return outcome
