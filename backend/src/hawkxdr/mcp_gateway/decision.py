"""May this application call this tool? A pure function: no network, no database.

Default deny: a tool is allowed only if it is known, approved and not flagged.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from uuid import UUID

from hawkxdr.mcp_gateway.content import NAME
from hawkxdr.mcp_gateway.reconcile import Status


class Reason(StrEnum):
    """Why a call is allowed or not. Short codes, safe to return and log."""

    ALLOWED = "allowed"
    SCOPE_MISMATCH = "scope_mismatch"
    INVALID_TOOL_NAME = "invalid_tool_name"
    UNKNOWN_SERVER = "unknown_server"
    UNKNOWN_TOOL = "unknown_tool"
    PENDING_REVIEW = "pending_review"
    BLOCKED = "blocked"
    FLAGGED = "flagged"


@dataclass(frozen=True, slots=True)
class ToolEntry:
    """One tool as the registry has it."""

    status: Status
    flagged: bool


@dataclass(frozen=True, slots=True)
class AppRegistry:
    """Everything one application's servers may offer. ``servers`` maps server name to tools."""

    org_id: UUID
    app_id: UUID
    servers: Mapping[str, Mapping[str, ToolEntry]]


@dataclass(frozen=True, slots=True)
class Decision:
    """The answer."""

    allowed: bool
    reason: Reason


def _deny(reason: Reason) -> Decision:
    return Decision(False, reason)


def decide(
    org_id: UUID, app_id: UUID, server: str, tool: str, registry: AppRegistry | None
) -> Decision:
    """Allow only an approved, unflagged tool of one of this application's servers."""
    if registry is None or (registry.org_id, registry.app_id) != (org_id, app_id):
        return _deny(Reason.SCOPE_MISMATCH)
    # Exact match only: no folding, no trimming.
    if NAME.fullmatch(tool) is None:
        return _deny(Reason.INVALID_TOOL_NAME)
    tools = registry.servers.get(server)
    if tools is None:
        return _deny(Reason.UNKNOWN_SERVER)
    entry = tools.get(tool)
    if entry is None:
        return _deny(Reason.UNKNOWN_TOOL)
    if entry.flagged:
        return _deny(Reason.FLAGGED)
    if entry.status is Status.APPROVED:
        return Decision(True, Reason.ALLOWED)
    if entry.status is Status.PENDING_REVIEW:
        return _deny(Reason.PENDING_REVIEW)
    return _deny(Reason.BLOCKED)
