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

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from sqlalchemy import ColumnElement, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import (
    AgentToken,
    ApiKey,
    Application,
    McpServer,
    McpTool,
    Organization,
    TenantGuardSettingsRecord,
)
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
    API_KEY = "api_key"
    """Never derived by ``fit``: a person picks it from :func:`candidates` (approvals, 6a)."""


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


# --- Candidates and snapshots, for approvals (stage 6a). Same file as ``fit``: one source of
# truth for what a target is and what state it is in.


@dataclass(frozen=True, slots=True)
class Candidate:
    """One thing a person may pick for an action whose target code cannot choose."""

    kind: TargetKind
    id: UUID
    label: str
    """An administrator-chosen name: still untrusted text."""


async def candidates(
    factory: SessionFactory, facts: Facts, action: Action
) -> tuple[Candidate, ...]:
    """Return what a person may choose from for ``action``; empty if the action needs no choice.

    Only ``disable_api_key`` has candidates: the active API keys of the incident's own
    application, never a key of another application or organization.
    """
    if action is not Action.DISABLE_API_KEY or facts.app_id is None:
        return ()
    async with tenant_session(factory, facts.org_id) as session:
        rows = await session.execute(
            select(ApiKey.id, ApiKey.name)
            .where(
                ApiKey.app_id == facts.app_id,
                ApiKey.revoked_at.is_(None),
                (ApiKey.expires_at.is_(None)) | (ApiKey.expires_at > func.now()),
            )
            .order_by(ApiKey.created_at, ApiKey.id)
            .limit(50)
        )
        return tuple(Candidate(TargetKind.API_KEY, key_id, name) for key_id, name in rows)


async def snapshot_for(session: AsyncSession, target: Target) -> dict[str, object]:
    """Read the live state a target's approval is bound to, on the database's clock.

    Approval stores this; the executor (6b) calls it again and consume needs the same hash.
    For ``app_tokens`` it is the exact set of active token IDs. A token that was added, revoked
    or expired in between changes the set, and so the hash.
    """
    detail: dict[str, object] = {"kind": target.kind.value, "id": str(target.id)}
    if target.kind is TargetKind.APP_TOKENS:
        ids = await session.scalars(
            select(AgentToken.id).where(
                AgentToken.app_id == target.id,
                AgentToken.revoked_at.is_(None),
                AgentToken.expires_at > func.now(),
            )
        )
        detail["token_ids"] = sorted(str(item) for item in ids)
    elif target.kind is TargetKind.AGENT_TOKEN:
        found = await session.scalar(
            select(AgentToken.id).where(
                AgentToken.id == target.id,
                AgentToken.revoked_at.is_(None),
                AgentToken.expires_at > func.now(),
            )
        )
        detail["active"] = found is not None
    elif target.kind is TargetKind.MCP_TOOL:
        row = (
            await session.execute(
                select(McpTool.status, McpTool.description_hash, McpTool.schema_hash).where(
                    McpTool.id == target.id
                )
            )
        ).first()
        detail["tool"] = None if row is None else list(row)
    elif target.kind is TargetKind.ORG:
        guard = await session.get(TenantGuardSettingsRecord, target.id)
        detail["guard"] = None if guard is None else [guard.enforcement, guard.dry_run]
    else:
        found = await session.scalar(
            select(ApiKey.id).where(
                ApiKey.id == target.id,
                ApiKey.revoked_at.is_(None),
                (ApiKey.expires_at.is_(None)) | (ApiKey.expires_at > func.now()),
            )
        )
        detail["active"] = found is not None
    return detail


async def describe(session: AsyncSession, target: Target) -> dict[str, object]:
    """Return a target's name and how many things acting on it would change now.

    For a person to read before deciding. Names and a count only: never a token prefix, a hash,
    key material or a URL. ``name`` is ``None`` when the organization cannot see the target. A
    name is administrator-chosen, so still untrusted text. It decides nothing.
    """
    name: str | None = None
    count = 0
    if target.kind is TargetKind.APP_TOKENS:
        name = await session.scalar(select(Application.name).where(Application.id == target.id))
        found = await session.scalar(
            select(func.count())
            .select_from(AgentToken)
            .where(AgentToken.app_id == target.id, _active_token(datetime.now(UTC)))
        )
        count = found or 0
    elif target.kind is TargetKind.AGENT_TOKEN:
        owner = (
            await session.execute(
                select(Application.name, _active_token(datetime.now(UTC)))
                .join(AgentToken, AgentToken.app_id == Application.id)
                .where(AgentToken.id == target.id)
            )
        ).first()
        if owner is not None:
            name, count = owner[0], int(owner[1])
    elif target.kind is TargetKind.MCP_TOOL:
        tool = (
            await session.execute(
                select(McpServer.name, McpTool.name, McpTool.status)
                .join(McpServer, McpServer.id == McpTool.server_id)
                .where(McpTool.id == target.id)
            )
        ).first()
        if tool is not None:
            name, count = f"{tool[0]}/{tool[1]}", int(tool[2] != "blocked")
    elif target.kind is TargetKind.ORG:
        name = await session.scalar(select(Organization.name).where(Organization.id == target.id))
        if name is not None:
            guard = await session.get(TenantGuardSettingsRecord, target.id)
            current = None if guard is None else [guard.enforcement, guard.dry_run]
            count = int(current != [GUARD_BLOCK_ENFORCEMENT, GUARD_BLOCK_DRY_RUN])
    # No ``api_key``: an investigation never stores one. A person picks it from the candidates.
    return {"name": name, "count": count}


def snapshot_sha256(action: Action, detail: dict[str, object]) -> str:
    """Return the hash an approval is bound to: the action and the snapshot, canonically."""
    text = json.dumps(
        {"action": action.value, "snapshot": detail}, sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(text.encode()).hexdigest()


# --- What executing an action changes, and the one rule for "already done" (stage 6b).


def change_description(action: Action) -> dict[str, Any]:
    """Return exactly what executing ``action`` sets and what it leaves alone. Fixed text.

    Shown to the approver by ``show`` and stored in the ``executed`` record, so what a person
    approved and what ran are described in the same words. ``enable_guard_block_mode`` sets
    ``enforcement`` and ``dry_run``; it never touches ``kill_switch`` or ``fail_mode``.
    """
    if action is Action.REVOKE_AGENT_TOKENS:
        return {"table": "agent_tokens", "sets": {"revoked_at": "now"}, "untouched": []}
    if action is Action.BLOCK_MCP_TOOL:
        return {"table": "mcp_tools", "sets": {"status": "blocked"}, "untouched": ["flagged"]}
    if action is Action.DISABLE_API_KEY:
        return {"table": "api_keys", "sets": {"revoked_at": "now"}, "untouched": []}
    if action is Action.ENABLE_GUARD_BLOCK_MODE:
        return {
            "table": "tenant_guard_settings",
            "sets": {"enforcement": GUARD_BLOCK_ENFORCEMENT, "dry_run": GUARD_BLOCK_DRY_RUN},
            "untouched": ["kill_switch", "fail_mode"],
        }
    return {}


GUARD_BLOCK_ENFORCEMENT = "block"
GUARD_BLOCK_DRY_RUN = False


class Plan(StrEnum):
    """What the executor does, decided from the fresh snapshot."""

    APPLY = "apply"
    """The state is the approved one: perform the action."""
    NOOP = "noop_already_reached"
    """The action's goal is already true: write nothing to the target, still burn the approval."""
    CHANGED = "target_changed"
    """The state differs and the goal is not reached: refuse, and do not burn the approval."""


def goal_reached(action: Action, approved: dict[str, Any], fresh: dict[str, object]) -> bool:
    """Return whether the action's goal already holds in ``fresh``. Pure; the one such rule.

    * ``revoke_agent_tokens``: the approved token is not active, or no token of the approved set
      is active (a token issued after approval is not part of the set).
    * ``block_mcp_tool``: the tool exists and is ``blocked``.
    * ``disable_api_key``: the key is not active.
    * ``enable_guard_block_mode``: the row exists, enforcement is ``block`` and dry run is off.
    """
    if action is Action.REVOKE_AGENT_TOKENS:
        if fresh.get("kind") == TargetKind.APP_TOKENS.value:
            was = approved.get("token_ids")
            now = fresh.get("token_ids")
            if not isinstance(was, list) or not isinstance(now, list):
                return False
            return not set(was) & set(now)
        return fresh.get("active") is False
    if action is Action.DISABLE_API_KEY:
        return fresh.get("active") is False
    if action is Action.BLOCK_MCP_TOOL:
        tool = fresh.get("tool")
        return isinstance(tool, list) and bool(tool) and tool[0] == "blocked"
    if action is Action.ENABLE_GUARD_BLOCK_MODE:
        guard = fresh.get("guard")
        return guard == [GUARD_BLOCK_ENFORCEMENT, GUARD_BLOCK_DRY_RUN]
    return False


def execution_plan(
    action: Action,
    approved: dict[str, Any],
    approved_sha256: str,
    fresh: dict[str, object],
    fresh_sha256: str,
) -> Plan:
    """Decide, from the fresh snapshot read under the lock, what the executor does.

    The goal is checked first: a state that already is what the action would make is a no-op
    even though its snapshot differs from the approved one. Otherwise the snapshot must be
    exactly the approved one.
    """
    if goal_reached(action, approved, fresh):
        return Plan.NOOP
    if fresh_sha256 == approved_sha256:
        return Plan.APPLY
    return Plan.CHANGED
