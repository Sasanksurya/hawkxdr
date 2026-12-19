"""Perform one approved action, by the existing service functions, in the caller's transaction.

Nothing here opens a session or commits: the executor's transaction holds the consume, this
change and the records, so they stand or fall together. Each function reuses the function the
administration commands use (``revoke_in``, ``block_in``, ``revoke_api_key_in``, ``change_in``):
there is one place that knows how to revoke a token, block a tool, revoke a key or change guard
settings. The verified operator is the actor, written by the code from the token, never typed.
"""

from typing import Any
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.approvals.operators import VerifiedOperator
from hawkxdr.core import actors
from hawkxdr.core.db.models import ApiKey, McpTool
from hawkxdr.guard.base import Enforcement
from hawkxdr.investigator import actions
from hawkxdr.investigator.actions import Target, TargetKind
from hawkxdr.investigator.schema import Action
from hawkxdr.mcp_gateway import registry, tokens
from hawkxdr.tenants import guard_settings, service


def actor_of(operator: VerifiedOperator) -> str:
    """Return the actor text for change tables: derived from the verified operator."""
    return actors.operator_actor(operator.name, operator.operator_id)


def approved_token_ids(target: Target, approved: dict[str, Any]) -> list[UUID]:
    """Return the agent tokens an approval covers: exactly the approved ones, nothing later."""
    if target.kind is TargetKind.AGENT_TOKEN:
        return [target.id]
    raw = approved.get("token_ids")
    if not isinstance(raw, list):
        raise ValueError("the approved snapshot holds no token set")
    return sorted(UUID(str(item)) for item in raw)


async def apply_action(
    session: AsyncSession,
    operator: VerifiedOperator,
    action: Action,
    target: Target,
    approved: dict[str, Any],
) -> dict[str, Any]:
    """Perform ``action`` and return a summary of closed codes and counts."""
    actor = actor_of(operator)
    org_id = operator.org_id
    if action is Action.REVOKE_AGENT_TOKENS:
        revoked = already = 0
        for token_id in approved_token_ids(target, approved):
            if await tokens.revoke_in(session, token_id, actor):
                revoked += 1
            else:
                already += 1
        return {"revoked": revoked, "already_revoked": already}
    if action is Action.BLOCK_MCP_TOOL:
        status = await session.scalar(
            select(McpTool.status).where(McpTool.id == target.id).with_for_update()
        )
        if status == "blocked":
            return {"blocked": 0, "already_blocked": 1}
        await registry.block_in(session, org_id, target.id, actor)
        return {"blocked": 1, "already_blocked": 0}
    if action is Action.DISABLE_API_KEY:
        revoked_at = await session.scalar(
            select(ApiKey.revoked_at).where(ApiKey.id == target.id).with_for_update()
        )
        already_revoked = revoked_at is not None
        await service.revoke_api_key_in(session, target.id, actor)
        return {"revoked": 0 if already_revoked else 1, "already_revoked": int(already_revoked)}
    if action is Action.ENABLE_GUARD_BLOCK_MODE:
        _, changes = await guard_settings.change_in(
            session,
            org_id,
            actor,
            enforcement=Enforcement(actions.GUARD_BLOCK_ENFORCEMENT),
            dry_run=actions.GUARD_BLOCK_DRY_RUN,
        )
        return {"changed_fields": sorted(changes), "changes": changes}
    raise ValueError("not an executable action")
