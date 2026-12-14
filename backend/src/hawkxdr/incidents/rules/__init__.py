"""Correlation rule plugins. Adding a module here adds a rule; the engine is unchanged."""

import importlib
import pkgutil

from hawkxdr.incidents.base import Rule


def load_rules() -> tuple[Rule, ...]:
    """Return the ``rule`` of every module in this package, in module name order."""
    names = sorted(module.name for module in pkgutil.iter_modules(__path__))
    rules: list[Rule] = []
    for name in names:
        rule = getattr(importlib.import_module(f"{__name__}.{name}"), "rule", None)
        if not isinstance(rule, Rule):
            raise TypeError(f"rule module {name!r} does not define a Rule named 'rule'")
        rules.append(rule)
    if len({rule.rule_id for rule in rules}) != len(rules):
        raise ValueError("two correlation rules share a rule_id")
    return tuple(rules)
