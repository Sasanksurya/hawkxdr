"""Agent tokens: short-lived credentials tied to a set of approved tools.

A token is ``hxa_<org id>_<prefix>_<secret>``, all hexadecimal after the first part. Only the
SHA-256 of the whole string is stored; the raw token exists in the issue response. Nothing here
logs or raises with a token in it.
"""

import hashlib
import re
import secrets
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from uuid import UUID, uuid4

import structlog
from sqlalchemy import ColumnElement, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.core import actors
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import AgentToken, Application, McpServer, McpTool
from hawkxdr.core.db.session import tenant_session
from hawkxdr.mcp_gateway.content import NAME, SERVER_NAME
from hawkxdr.mcp_gateway.decision import AppRegistry, ToolEntry, decide
from hawkxdr.mcp_gateway.reconcile import Status
from hawkxdr.tenants.service import TenantError, clean_actor

log = structlog.get_logger(__name__)

SEPARATOR = "__"
MAX_TOOLS_PER_TOKEN = 100
_FORMAT = re.compile(r"hxa_(?P<org>[0-9a-f]{32})_(?P<prefix>[0-9a-f]{12})_[0-9a-f]{64}")


class TokenRefused(TenantError):
    """A token request that cannot be granted. ``codes`` are short reason codes."""

    def __init__(self, message: str, codes: Sequence[str] = ()) -> None:
        """Keep the message and the reason codes."""
        super().__init__(message)
        self.codes = tuple(codes)


class TooManyTokens(TenantError):
    """The application already holds its maximum of active tokens."""


@dataclass(frozen=True, slots=True)
class IssuedToken:
    """A new token. ``raw`` exists only here."""

    token_id: UUID
    raw: str = field(repr=False)
    expires_at: datetime
    tools: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Principal:
    """What a valid token proves."""

    token_id: UUID
    org_id: UUID
    app_id: UUID
    tools: frozenset[str]


def hash_token(raw: str) -> str:
    """Return the SHA-256 of a token, as hex."""
    return hashlib.sha256(raw.encode()).hexdigest()


def generate_token(org_id: UUID) -> tuple[str, str, str]:
    """Return ``(raw, prefix, hash)`` for a new token."""
    prefix = secrets.token_hex(6)
    raw = f"hxa_{org_id.hex}_{prefix}_{secrets.token_hex(32)}"
    return raw, prefix, hash_token(raw)


def parse_token(raw: str) -> UUID | None:
    """Return the organization in a token, or ``None`` if it is not shaped like one."""
    match = _FORMAT.fullmatch(raw)
    return None if match is None else UUID(match["org"])


def split_pair(qualified: str) -> tuple[str, str] | None:
    """Split ``<server>__<tool>`` on the first ``__``, or return ``None``.

    Server names contain no ``__`` and do not end in ``_`` (a database check), so the first
    ``__`` is always the boundary.
    """
    server, separator, tool = qualified.partition(SEPARATOR)
    if not separator or SERVER_NAME.fullmatch(server) is None or NAME.fullmatch(tool) is None:
        return None
    return server, tool


def join_pair(server: str, tool: str) -> str:
    """Return the name an agent sees for a tool."""
    return f"{server}{SEPARATOR}{tool}"


async def load_app_registry(session: AsyncSession, org_id: UUID, app_id: UUID) -> AppRegistry:
    """Read an application's registry inside ``session`` (for :func:`decide`)."""
    rows = await session.execute(
        select(McpServer.name, McpTool.name, McpTool.status, McpTool.flagged)
        .join(McpTool, McpTool.server_id == McpServer.id, isouter=True)
        .where(McpServer.app_id == app_id)
    )
    servers: dict[str, dict[str, ToolEntry]] = {}
    for server_name, tool_name, status, flagged in rows:
        tools = servers.setdefault(server_name, {})
        if tool_name is not None:
            tools[tool_name] = ToolEntry(Status(status), flagged)
    return AppRegistry(org_id=org_id, app_id=app_id, servers=servers)


async def issue(
    factory: SessionFactory,
    org_id: UUID,
    app_id: UUID,
    tools: Sequence[str],
    *,
    ttl_seconds: int | None,
    default_ttl_seconds: int,
    max_ttl_seconds: int,
    max_active: int,
    created_by: str,
) -> IssuedToken:
    """Issue a token for ``tools`` (``<server>__<tool>``), all approved for this application.

    Refuses a life beyond the maximum (it is not shortened), an empty or oversized or
    repeated tool list, and any tool the application's registry does not allow now. Raises
    :class:`TooManyTokens` at the cap on active tokens.
    """
    ttl = default_ttl_seconds if ttl_seconds is None else ttl_seconds
    if ttl < 1 or ttl > max_ttl_seconds:
        raise TokenRefused("ttl_out_of_range", ["ttl_out_of_range"])
    if not 1 <= len(tools) <= MAX_TOOLS_PER_TOKEN or len(set(tools)) != len(tools):
        raise TokenRefused("tool_list_invalid", ["tool_list_invalid"])
    pairs: list[tuple[str, str]] = []
    for qualified in tools:
        pair = split_pair(qualified)
        if pair is None:
            raise TokenRefused("tool_name_invalid", ["invalid_tool_name"])
        pairs.append(pair)

    raw, prefix, token_hash = generate_token(org_id)
    token_id = uuid4()
    async with tenant_session(factory, org_id) as session:
        if await session.scalar(select(Application.id).where(Application.id == app_id)) is None:
            raise TokenRefused("application_not_found", ["scope_mismatch"])
        # Serializes issues for one application, so the cap cannot be passed by a race.
        await session.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
            {"key": f"agent-tokens:{app_id}"},
        )
        registry = await load_app_registry(session, org_id, app_id)
        denied = sorted(
            {
                decision.reason.value
                for server, tool in pairs
                if not (decision := decide(org_id, app_id, server, tool, registry)).allowed
            }
        )
        if denied:
            raise TokenRefused("tool_not_allowed", denied)
        active = await session.scalar(
            select(func.count())
            .select_from(AgentToken)
            .where(
                AgentToken.app_id == app_id,
                AgentToken.revoked_at.is_(None),
                AgentToken.expires_at > func.now(),
            )
        )
        if (active or 0) >= max_active:
            raise TooManyTokens("too_many_active_tokens")
        row = AgentToken(
            id=token_id,
            org_id=org_id,
            app_id=app_id,
            token_prefix=prefix,
            token_hash=token_hash,
            tools=list(tools),
            # Database time, the same clock that later judges expiry.
            expires_at=func.now() + timedelta(seconds=ttl),
            created_by=created_by,
        )
        session.add(row)
        await session.flush()
        await session.refresh(row)
        expires_at = row.expires_at
    log.info("agent_token_issued", org_id=str(org_id), app_id=str(app_id), token_id=str(token_id))
    return IssuedToken(token_id, raw, expires_at, tuple(tools))


def active_clause() -> ColumnElement[bool]:
    """Return the condition for a usable token: not revoked and not expired (database clock).

    ``authenticate`` and the executor's verify step both use it, so what verify checks is what the
    gateway enforces.
    """
    return (AgentToken.revoked_at.is_(None)) & (AgentToken.expires_at > func.now())


async def is_active(session: AsyncSession, token_id: UUID) -> bool:
    """Whether the gateway would still accept the token with this ID (it checks the hash too)."""
    found = await session.scalar(
        select(AgentToken.id).where(AgentToken.id == token_id, active_clause())
    )
    return found is not None


async def authenticate(factory: SessionFactory, raw: str) -> Principal | None:
    """Return who a token proves, or ``None`` if it is unknown, expired or revoked.

    The answer comes from the database on every call, so a revoke applies at once. The
    caller cannot tell the three refusals apart.
    """
    org_id = parse_token(raw)
    if org_id is None:
        return None
    async with tenant_session(factory, org_id) as session:
        row = await session.scalar(
            select(AgentToken).where(AgentToken.token_hash == hash_token(raw), active_clause())
        )
        if row is None:
            return None
        return Principal(row.id, row.org_id, row.app_id, frozenset(row.tools))


async def touch(factory: SessionFactory, principal: Principal) -> None:
    """Record that a token was used."""
    async with tenant_session(factory, principal.org_id) as session:
        await session.execute(
            update(AgentToken)
            .where(AgentToken.id == principal.token_id)
            .values(last_used_at=func.now())
        )


async def revoke_in(session: AsyncSession, token_id: UUID, revoked_by: str) -> bool:
    """Revoke a token inside the caller's transaction. Returns whether this call revoked it.

    ``revoked_by`` is ``actors.operator_actor(...)`` (verified) or ``actors.cli_actor(...)``
    (self-declared); any other text is refused. ``False`` means it was already revoked, which
    is not an error (the first revoker is kept). The caller logs after commit.
    """
    try:
        actors.require_revoker(revoked_by)
    except ValueError as error:
        raise TenantError(str(error)) from None
    found = await session.scalar(select(AgentToken.id).where(AgentToken.id == token_id))
    if found is None:
        raise TenantError("token not found")
    revoked = await session.scalar(
        update(AgentToken)
        .where(AgentToken.id == token_id, AgentToken.revoked_at.is_(None))
        .values(revoked_at=func.now(), revoked_by=revoked_by)
        .returning(AgentToken.id)
    )
    return revoked is not None


async def revoke(factory: SessionFactory, org_id: UUID, token_id: UUID, actor: str) -> None:
    """Revoke a token from the admin command line. The actor is self-declared, never verified.

    It stops working on its next use. The row records ``cli:<actor> (self-declared)``.
    """
    revoked_by = actors.cli_actor(clean_actor(actor))
    async with tenant_session(factory, org_id) as session:
        await revoke_in(session, token_id, revoked_by)
    log.info("agent_token_revoked", org_id=str(org_id), token_id=str(token_id), actor=revoked_by)


async def list_tokens(
    factory: SessionFactory, org_id: UUID, app_id: UUID | None = None
) -> list[dict[str, object]]:
    """Return tokens, newest first: prefix, tools, times and state. Never a hash."""
    query = select(AgentToken).order_by(AgentToken.created_at.desc(), AgentToken.id).limit(500)
    if app_id is not None:
        query = query.where(AgentToken.app_id == app_id)
    async with tenant_session(factory, org_id) as session:
        now = await session.scalar(select(func.now()))
        rows = (await session.scalars(query)).all()
    return [
        {
            "id": str(row.id),
            "app_id": str(row.app_id),
            "prefix": row.token_prefix,
            "tools": row.tools,
            "created_by": row.created_by,
            "created_at": row.created_at.isoformat(),
            "expires_at": row.expires_at.isoformat(),
            "revoked_at": None if row.revoked_at is None else row.revoked_at.isoformat(),
            "last_used_at": None if row.last_used_at is None else row.last_used_at.isoformat(),
            "state": "revoked"
            if row.revoked_at is not None
            else "expired"
            if now is not None and row.expires_at <= now
            else "active",
        }
        for row in rows
    ]
