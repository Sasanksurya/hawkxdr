"""What each action applies to, and whether it fits the incident. All of it is code.

The model names an action from the closed list and nothing else. The target is derived here,
from the incident and the registries in the database, or left empty and flagged for a person.
A target is one thing: one ID of one kind, never a list.

========================  ==============================================================
Action                    Target
========================  ==============================================================
``no_action``             none
``monitor``               none
``escalate_to_human``     none
``revoke_agent_tokens``   ``agent_token`` (one token from the incident's ``token:`` key),
                          else ``app_tokens``: the application, meaning *all active tokens
                          of that application at the time a person approves*
``block_mcp_tool``        ``mcp_tool``: the one registered tool the denials name
``disable_api_key``       none, and ``needs_human_target``: incidents carry no key ID
``enable_guard_block_mode``  ``org``: guard settings are per organization
========================  ==============================================================
"""

from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from sqlalchemy import ColumnElement, func, select

from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import AgentToken, McpServer, McpTool
from hawkxdr.core.db.session import tenant_session
from hawkxdr.guard.base import Enforcement
from hawkxdr.investigator.context import Facts
from hawkxdr.investigator.schema import Action
from hawkxdr.tenants import guard_settings


class TargetKind(StrEnum):
    """What a target ID refers to."""

    AGENT_TOKEN = "agent_token"  # noqa: S105 - a kind name, not a password
    APP_TOKENS = "app_tokens"
    MCP_TOOL = "mcp_tool"
    ORG = "org"


@dataclass(frozen=True, slots=True)
class Target:
    """One thing an action applies to. ``app_tokens`` means every active token of that app."""

    kind: TargetKind
    id: UUID

    def as_json(self) -> dict[str, str]:
        """Return the stored form: a kind and one ID."""
        return {"kind": self.kind.value, "id": str(self.id)}


@dataclass(frozen=True, slots=True)
class Fit:
    """Whether an action fits. ``target`` is empty when it needs none or a person must choose."""

    fits: bool
    target: Target | None = None
    needs_human_target: bool = False


NO_TARGET_NEEDED = frozenset({Action.NO_ACTION, Action.MONITOR, Action.ESCALATE_TO_HUMAN})
# Quiet actions are not enough for a serious incident.
QUIET = frozenset({Action.NO_ACTION, Action.MONITOR})
SERIOUS = frozenset({"high", "critical"})


def _token_in_key(correlation_key: str) -> UUID | None:
    name, _, value = correlation_key.partition(":")
    if name != "token":
        return None
    try:
        return UUID(value)
    except ValueError:
        return None


def _active_token(now: datetime) -> ColumnElement[bool]:
    return (AgentToken.revoked_at.is_(None)) & (AgentToken.expires_at > now)


async def _revoke_fit(factory: SessionFactory, facts: Facts) -> Fit:
    now = datetime.now(UTC)
    async with tenant_session(factory, facts.org_id) as session:
        token_id = _token_in_key(facts.correlation_key)
        if token_id is not None:
            found = await session.scalar(
                select(AgentToken.id).where(AgentToken.id == token_id, _active_token(now))
            )
            if found is not None:
                return Fit(True, Target(TargetKind.AGENT_TOKEN, token_id))
        if facts.app_id is None:
            return Fit(False)
        count = await session.scalar(
            select(func.count())
            .select_from(AgentToken)
            .where(AgentToken.app_id == facts.app_id, _active_token(now))
        )
        if count:
            return Fit(True, Target(TargetKind.APP_TOKENS, facts.app_id))
        return Fit(False)


# Blocking a tool fits only when the tool is the problem. A caller-side denial (``out_of_scope``,
# ``blocked``, ``invalid_arguments``...) says the caller is wrong; blocking a healthy tool would
# be the wrong remedy for it.
TOOL_SIDE_REASONS = frozenset({"upstream_changed", "flagged"})


def _named_tools(facts: Facts) -> set[tuple[str, str]]:
    names: set[tuple[str, str]] = set()
    for _, kind, fields in facts.evidence:
        server, tool = fields.get("server"), fields.get("tool")
        if (
            kind == "gateway_denial"
            and fields.get("reason") in TOOL_SIDE_REASONS
            and isinstance(server, str)
            and isinstance(tool, str)
        ):
            names.add((server, tool))
    return names


async def _block_fit(factory: SessionFactory, facts: Facts) -> Fit:
    if facts.app_id is None:
        return Fit(False)
    names = _named_tools(facts)
    if not names:
        return Fit(False)
    found: list[Any] = []
    async with tenant_session(factory, facts.org_id) as session:
        for server, tool in names:
            row = (
                await session.execute(
                    select(McpTool.id, McpTool.status)
                    .join(McpServer, McpServer.id == McpTool.server_id)
                    .where(
                        McpServer.app_id == facts.app_id,
                        McpServer.name == server,
                        McpTool.name == tool,
                    )
                )
            ).first()
            if row is not None:
                found.append(row)
    # Exactly one registered tool, and not one that is already blocked.
    if len(found) == 1 and found[0].status != "blocked":
        return Fit(True, Target(TargetKind.MCP_TOOL, found[0].id))
    return Fit(False)


async def _guard_fit(factory: SessionFactory, facts: Facts) -> Fit:
    current = await guard_settings.load(factory, facts.org_id)
    # Dry run does not enforce, so "block" with dry run on is not enforcing either.
    if current.enforcement is Enforcement.ALERT_ONLY or current.dry_run:
        return Fit(True, Target(TargetKind.ORG, facts.org_id))
    return Fit(False)


async def fit(factory: SessionFactory, facts: Facts, action: Action) -> Fit:
    """Decide whether ``action`` fits this incident and derive its target."""
    if action in NO_TARGET_NEEDED:
        return Fit(True)
    if action is Action.REVOKE_AGENT_TOKENS:
        return await _revoke_fit(factory, facts)
    if action is Action.BLOCK_MCP_TOOL:
        return await _block_fit(factory, facts)
    if action is Action.DISABLE_API_KEY:
        return Fit(facts.app_id is not None, None, needs_human_target=facts.app_id is not None)
    if action is Action.ENABLE_GUARD_BLOCK_MODE:
        return await _guard_fit(factory, facts)
    return Fit(False)


def severity_allows(facts: Facts, action: Action) -> bool:
    """Return False when ``action`` is too quiet for the incident's severity.

    A pure rule on facts known before the model answers. ``choose_action`` and ``available`` both
    call it, so the rule has one definition.
    """
    return not (action in QUIET and facts.severity in SERIOUS)


async def available(factory: SessionFactory, facts: Facts) -> tuple[Action, ...]:
    """Return the actions that pass every code rule knowable before the model answers.

    It asks the same two checks ``choose_action`` runs afterwards (``severity_allows`` and
    ``fit``), in the order of the closed ``Action`` list. Rules that need the model's answer
    (confidence, citations) are not applied. The result is names only, never a target; state may
    change before the decision, so ``choose_action`` checks again.
    """
    chosen: list[Action] = []
    for action in Action:
        if severity_allows(facts, action) and (await fit(factory, facts, action)).fits:
            chosen.append(action)
    return tuple(chosen)
