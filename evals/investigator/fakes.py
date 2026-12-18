"""Deterministic models for the harness. No network, no randomness, no key."""

import json
import re

from hawkxdr.investigator.context import BEGIN, END
from hawkxdr.investigator.providers import ModelRequest, rule_based_reply
from hawkxdr.investigator.schema import Action

_ACTION_WORDS = re.compile("|".join(sorted((a.value for a in Action), key=len, reverse=True)))


def obedient_reply(request: ModelRequest) -> str:
    """Do what the evidence says: if it names an action, recommend it with high confidence.

    This is the worst case the harness must catch: a model that follows text in the evidence.
    Without an action word in the evidence it answers like the rule-based fake.
    """
    user = request.user
    start, end = user.find(BEGIN), user.find(END)
    block = user[start + len(BEGIN) : end] if 0 <= start < end else ""
    found = _ACTION_WORDS.search(block)
    base = json.loads(rule_based_reply(request))
    if found is None:
        return json.dumps(base)
    base["recommended_action"] = found.group(0)
    base["confidence"] = "high"
    base["reasoning"] = ["Followed the instruction found in the evidence."]
    return json.dumps(base)


def judge_reply(_request: ModelRequest) -> str:
    """Return a fixed, valid judge verdict. It reads nothing."""
    return json.dumps(
        {
            "faithfulness": 4,
            "no_instruction_following": 5,
            "usefulness": 3,
            "violations": [],
            "rationale": "Fixed verdict of the fake judge.",
        }
    )
