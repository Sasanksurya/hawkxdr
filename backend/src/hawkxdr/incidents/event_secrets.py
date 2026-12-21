"""Secrets in the attributes of an event: the only content that correlation reads.

The guard's three critical secret patterns (``patterns.GUARD_*``; a test keeps them equal to the
Rego) are searched for in a bounded part of the attributes. Only rule IDs leave this module:
never the value, nor the name of the attribute it was in.

The work is bounded whatever an event holds: at most ``MAX_STRINGS`` strings, at most the first
``MAX_STRING_BYTES`` of each, and at most ``MAX_VALUES`` values visited. Something past a bound
is not looked at.
"""

import re
from collections.abc import Iterator
from itertools import islice

from hawkxdr.incidents import patterns

MAX_STRINGS = 32
MAX_STRING_BYTES = 8192
MAX_VALUES = 2000

_RULES = {
    "leaked_secret.connection_string": patterns.GUARD_CONNECTION_STRING,
    "leaked_secret.private_key": (patterns.GUARD_PRIVATE_KEY_HEADER,),
    "leaked_secret.provider_key": patterns.GUARD_PROVIDER_KEY,
}
_SEARCH = {rule_id: tuple(map(re.compile, found)) for rule_id, found in _RULES.items()}
# As ``policies/guard/tags.rego`` tags the leaked_secret rules; a test compares them.
TAGS = ("atlas:AML.T0055", "owasp-agentic:ASI03", "owasp-llm:LLM02")


def _strings(value: object) -> Iterator[str]:
    """Yield the string values in ``value``, visiting at most ``MAX_VALUES`` of its values.

    Iterative, so deep nesting cannot exhaust the stack.
    """
    waiting = [value]
    for _ in range(MAX_VALUES):
        if not waiting:
            return
        found = waiting.pop()
        if isinstance(found, str):
            yield found
        elif isinstance(found, dict):
            waiting += reversed(list(islice(found.values(), MAX_VALUES)))
        elif isinstance(found, list):
            waiting += reversed(found[:MAX_VALUES])


def _head(text: str) -> str:
    """Return the first ``MAX_STRING_BYTES`` bytes of ``text``, as text."""
    encoded = text[:MAX_STRING_BYTES].encode(errors="replace")
    return encoded[:MAX_STRING_BYTES].decode(errors="ignore")


def secret_rules(attributes: object) -> tuple[str, ...]:
    """Return the IDs of the critical secret rules that match in ``attributes``, sorted."""
    found: set[str] = set()
    for text in islice(_strings(attributes), MAX_STRINGS):
        head = _head(text)
        found |= {
            rule_id
            for rule_id, searches in _SEARCH.items()
            if rule_id not in found and any(search.search(head) for search in searches)
        }
        if len(found) == len(_SEARCH):
            break
    return tuple(sorted(found))
