"""Counters of the investigator. Labels come from closed sets: no ID, no content."""

from hawkxdr.core import metrics
from hawkxdr.core.metric_catalogue import (
    INVESTIGATIONS,
    INVESTIGATOR_BUDGET_DENIALS,
    INVESTIGATOR_SKIPPED,
    INVESTIGATOR_TOKENS,
)
from hawkxdr.investigator.graph import Outcome


def record(provider: str, outcome: Outcome) -> None:
    """Count one finished investigation and the tokens it used."""
    metrics.add(
        INVESTIGATIONS,
        provider=provider,
        result_code=outcome.code,
        action=outcome.action.value,
        budget=outcome.budget,
        stored="true" if outcome.persist else "false",
    )
    metrics.add(INVESTIGATOR_TOKENS, outcome.input_tokens, provider=provider, kind="input")
    metrics.add(INVESTIGATOR_TOKENS, outcome.output_tokens, provider=provider, kind="output")
    if outcome.code == "budget_exceeded":
        metrics.add(INVESTIGATOR_BUDGET_DENIALS, provider=provider, limit=outcome.budget)


def skipped(reason: str) -> None:
    """Count a message that led to no investigation: ``disabled`` or ``already_done``."""
    metrics.add(INVESTIGATOR_SKIPPED, reason=reason)
