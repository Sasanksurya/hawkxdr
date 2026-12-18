"""Counters of the investigator. Attributes come from closed sets: no ID, no content."""

from hawkxdr.core import tracing
from hawkxdr.investigator.graph import Outcome


def record(provider: str, outcome: Outcome) -> None:
    """Count one finished investigation and the tokens it used."""
    tracing.counter(
        "hawkxdr.investigator.investigations", "Investigations by provider, result and action."
    ).add(
        1,
        {
            "provider": provider,
            "result_code": outcome.code,
            "action": outcome.action.value,
            "budget": outcome.budget,
            "stored": outcome.persist,
        },
    )
    tokens = tracing.counter("hawkxdr.investigator.tokens", "Model tokens by provider and kind.")
    tokens.add(outcome.input_tokens, {"provider": provider, "kind": "input"})
    tokens.add(outcome.output_tokens, {"provider": provider, "kind": "output"})
    if outcome.code == "budget_exceeded":
        tracing.counter(
            "hawkxdr.investigator.budget_denials", "Model calls refused by a budget."
        ).add(1, {"provider": provider, "limit": outcome.budget})


def skipped(reason: str) -> None:
    """Count a message that led to no investigation: ``disabled`` or ``already_done``."""
    tracing.counter("hawkxdr.investigator.skipped", "Incident messages skipped by reason.").add(
        1, {"reason": reason}
    )
