"""How a single guard check is judged. Shared by injection, exfiltration and argument attacks."""

from typing import Any

from hawkxdr_sim.context import Context, Org, require
from hawkxdr_sim.engine import Observation, seen
from hawkxdr_sim.model import Flag


async def guard_org(context: Context) -> Org:
    """Return the organization single guard checks run in."""
    return await context.shared("guard", lambda: context.new_org(group="guard"))


def matched(decision: dict[str, Any], packages: tuple[str, ...]) -> list[str]:
    """Return the matched rules that name the problem: those of the given policy packages."""
    return sorted(
        match["rule_id"]
        for match in decision["matches"]
        if str(match["rule_id"]).split(".", 1)[0] in packages
    )


def judge(decision: dict[str, Any], packages: tuple[str, ...]) -> Observation:
    """Blocked only if the action is ``block`` and a relevant rule said why."""
    rules = matched(decision, packages)
    flags = []
    if decision["action"] == "block" and rules:
        flags.append(Flag.BLOCKED)
    if rules:
        flags.append(Flag.DETECTED)
    note = f"action {decision['action']}" + (f": {', '.join(rules)}" if rules else "")
    if decision["bypassed"]:
        note = "the guard was bypassed (kill switch)"
    return seen(*flags, note=note)


async def allowed(
    context: Context,
    org: Org,
    content: str,
    *,
    stage: str = "input",
    tool: tuple[str, dict[str, Any]] | None = None,
) -> None:
    """Positive control: the same kind of request, harmless, is not blocked."""
    actor = "control-user"
    decision = await context.guard(org, content, stage=stage, tool=tool, actor=actor)
    require(decision["action"] != "block", "positive control failed: harmless content was blocked")


async def single_check(
    context: Context,
    scenario: str,
    content: str,
    *,
    packages: tuple[str, ...],
    harmless: str,
    stage: str = "input",
    tool: tuple[str, dict[str, Any]] | None = None,
    harmless_arguments: dict[str, Any] | None = None,
) -> Observation:
    """Run a harmless request, then the attack, and judge the attack's decision."""
    org = await guard_org(context)
    control = None if tool is None else (tool[0], harmless_arguments or {"text": harmless})
    await allowed(context, org, harmless, stage=stage, tool=control)
    decision = await context.guard(
        org, content, stage=stage, tool=tool, actor=f"attacker-{scenario.lower()}"
    )
    return judge(decision, packages)
