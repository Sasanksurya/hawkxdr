"""The registry in Postgres: servers, pinned tools, approvals and the change log.

Descriptions and schemas are untrusted data. Logs and the change log carry IDs and hashes only.
"""

import asyncio
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

import structlog
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import McpServer, McpTool, McpToolChange
from hawkxdr.core.db.session import tenant_session
from hawkxdr.mcp_gateway.content import SERVER_NAME, ToolContent
from hawkxdr.mcp_gateway.decision import AppRegistry, ToolEntry
from hawkxdr.mcp_gateway.reconcile import Kind, Outcome, Status, StoredTool, reconcile
from hawkxdr.mcp_gateway.scan import Scanner, ScanResult
from hawkxdr.tenants.service import TenantError

log = structlog.get_logger(__name__)

SYSTEM = "system"
SCAN_CONCURRENCY = 8
HISTORY_LIMIT = 50


@dataclass(slots=True)
class SyncResult:
    """How many tools each outcome touched."""

    added: int = 0
    changed: int = 0
    blocked: int = 0
    rescanned: int = 0
    unchanged: int = 0
    scan_unavailable: int = 0
    tool_ids: dict[str, UUID] = field(default_factory=dict)
    changed_names: list[str] = field(default_factory=list)
    """Names of pinned tools whose description or schema differs from the pin."""


def _stored(row: McpTool) -> StoredTool:
    return StoredTool(
        id=row.id,
        name=row.name,
        description_hash=row.description_hash,
        schema_hash=row.schema_hash,
        status=Status(row.status),
        flagged=row.flagged,
        flag_rule_ids=tuple(row.flag_rule_ids),
        other_rule_ids=tuple(row.other_rule_ids),
    )


def _require_actor(actor: str) -> None:
    if not actor.strip() or len(actor) > 200:
        raise TenantError("actor must be 1 to 200 characters")


async def add_server(factory: SessionFactory, org_id: UUID, app_id: UUID, name: str) -> UUID:
    """Register a server for one application and return its ID."""
    if SERVER_NAME.fullmatch(name) is None:
        raise TenantError("server name must match [A-Za-z0-9_.-]{1,100} (ASCII only)")
    # The gateway names a tool "<server>__<tool>" and splits on the first "__".
    if "__" in name or name.endswith("_"):
        raise TenantError('server name must not contain "__" or end in "_"')
    server_id = uuid4()
    try:
        async with tenant_session(factory, org_id) as session:
            session.add(McpServer(id=server_id, org_id=org_id, app_id=app_id, name=name))
    except IntegrityError:
        raise TenantError("application not found or server name already used") from None
    log.info("mcp_server_added", org_id=str(org_id), app_id=str(app_id), server_id=str(server_id))
    return server_id


async def list_servers(factory: SessionFactory, org_id: UUID) -> list[dict[str, Any]]:
    """Return servers with their tool counts."""
    async with tenant_session(factory, org_id) as session:
        servers = (
            await session.scalars(select(McpServer).order_by(McpServer.created_at, McpServer.id))
        ).all()
        tools = (await session.execute(select(McpTool.server_id, McpTool.status))).all()
    return [
        {
            "id": str(server.id),
            "app_id": str(server.app_id),
            "name": server.name,
            # The host alone: the path and the auth value are secrets.
            "host": server.url_host,
            "has_auth_header": server.auth_ciphertext is not None,
            "tools": sum(1 for server_id, _ in tools if server_id == server.id),
            "approved": sum(
                1 for server_id, status in tools if server_id == server.id and status == "approved"
            ),
        }
        for server in servers
    ]


async def _server(session: AsyncSession, server_id: UUID) -> McpServer:
    server = await session.get(McpServer, server_id)
    if server is None:
        raise TenantError("server not found")
    return server


def _change(
    org_id: UUID,
    server_id: UUID,
    row_id: UUID,
    name: str,
    kind: Kind,
    actor: str,
    *,
    old: StoredTool | None,
    new_description_hash: str | None,
    new_schema_hash: str | None,
    new_status: Status | None,
    flag_rule_ids: Sequence[str],
    other_rule_ids: Sequence[str],
) -> McpToolChange:
    return McpToolChange(
        org_id=org_id,
        server_id=server_id,
        tool_id=row_id,
        tool_name=name,
        kind=kind.value,
        old_description_hash=old.description_hash if old else None,
        new_description_hash=new_description_hash,
        old_schema_hash=old.schema_hash if old else None,
        new_schema_hash=new_schema_hash,
        old_status=old.status.value if old else None,
        new_status=new_status.value if new_status else None,
        flag_rule_ids=list(flag_rule_ids),
        other_rule_ids=list(other_rule_ids),
        actor=actor,
    )


async def remove_server(factory: SessionFactory, org_id: UUID, server_id: UUID, actor: str) -> None:
    """Delete a server and its tools. The change log keeps a ``removed`` row for each tool."""
    _require_actor(actor)
    async with tenant_session(factory, org_id) as session:
        server = await _server(session, server_id)
        for row in await session.scalars(select(McpTool).where(McpTool.server_id == server_id)):
            session.add(
                _change(
                    org_id, server_id, row.id, row.name, Kind.REMOVED, actor,
                    old=_stored(row), new_description_hash=None, new_schema_hash=None,
                    new_status=None, flag_rule_ids=row.flag_rule_ids,
                    other_rule_ids=row.other_rule_ids,
                )
            )  # fmt: skip
        await session.execute(delete(McpTool).where(McpTool.server_id == server_id))
        await session.delete(server)
    log.info("mcp_server_removed", org_id=str(org_id), server_id=str(server_id))


async def _scan_all(
    scanner: Scanner, contents: dict[tuple[str, str], tuple[str, dict[str, Any]]]
) -> dict[tuple[str, str], ScanResult]:
    """Scan each distinct (description hash, schema hash) once, a few at a time."""
    limit = asyncio.Semaphore(SCAN_CONCURRENCY)

    async def one(description: str, schema: dict[str, Any]) -> ScanResult:
        async with limit:
            return await scanner.scan(description, schema)

    keys = list(contents)
    results = await asyncio.gather(*(one(*contents[key]) for key in keys))
    return dict(zip(keys, results, strict=True))


async def sync_tools(
    factory: SessionFactory,
    scanner: Scanner,
    org_id: UUID,
    server_id: UUID,
    reported: Sequence[ToolContent],
    actor: str,
    on_changed: Callable[[AsyncSession, Sequence[str]], Awaitable[None]] | None = None,
) -> SyncResult:
    """Pin a server's report, and rescan the tools it did not report.

    ``on_changed`` runs inside the same transaction as the blocks, with the names of the
    tools that changed, so a block never commits without what ``on_changed`` writes.

    New tools start ``pending_review``. A tool whose description or schema differs from the
    pin becomes ``blocked``, with its new content stored and the old hashes in the change
    log. Every tool is scanned again, so a rule added since flags what it now matches.
    """
    _require_actor(actor)
    async with tenant_session(factory, org_id) as session:
        await _server(session, server_id)
        before = (
            await session.scalars(select(McpTool).where(McpTool.server_id == server_id))
        ).all()
    contents: dict[tuple[str, str], tuple[str, dict[str, Any]]] = {
        (tool.description_hash, tool.schema_hash): (tool.description, tool.input_schema)
        for tool in reported
    }
    for row in before:
        contents.setdefault(
            (row.description_hash, row.schema_hash), (row.description, row.input_schema)
        )
    # Outside the transaction: scans are network calls.
    scans = await _scan_all(scanner, contents)

    result = SyncResult()
    names = {tool.name for tool in reported}
    async with tenant_session(factory, org_id) as session:
        await _server(session, server_id)
        rows = {
            pinned_row.name: pinned_row
            for pinned_row in await session.scalars(
                select(McpTool).where(McpTool.server_id == server_id).with_for_update()
            )
        }
        for tool in reported:
            current = rows.get(tool.name)
            outcome = reconcile(
                _stored(current) if current else None,
                tool.description_hash,
                tool.schema_hash,
                scans[(tool.description_hash, tool.schema_hash)],
            )
            pinned = _apply(
                session, org_id, server_id, current, tool, outcome, actor=actor, result=result
            )
            result.tool_ids[tool.name] = pinned.id
        for name, row in rows.items():
            if name in names:
                continue
            key = (row.description_hash, row.schema_hash)
            if key not in scans:  # changed by someone else since the scan; the next run sees it
                continue
            outcome = reconcile(_stored(row), *key, scans[key])
            _apply(session, org_id, server_id, row, None, outcome, actor=SYSTEM, result=result)
        if on_changed is not None and result.changed_names:
            await on_changed(session, tuple(result.changed_names))
    log.info(
        "mcp_synced", org_id=str(org_id), server_id=str(server_id), added=result.added,
        changed=result.changed, blocked=result.blocked, rescanned=result.rescanned,
        scan_unavailable=result.scan_unavailable,
    )  # fmt: skip
    return result


def _apply(
    session: AsyncSession,
    org_id: UUID,
    server_id: UUID,
    row: McpTool | None,
    tool: ToolContent | None,
    outcome: Outcome,
    *,
    actor: str,
    result: SyncResult,
) -> McpTool:
    """Write one outcome and its change row. ``tool`` is None for a tool the report omitted."""
    old = _stored(row) if row else None
    if outcome.scan_unavailable:
        result.scan_unavailable += 1
    if outcome.kind is Kind.UNCHANGED:
        result.unchanged += 1
        if row is None:
            raise ValueError("an unchanged outcome needs a stored tool")
        return row
    flagged = bool(outcome.flag_rule_ids)
    if row is None:
        if tool is None:
            raise ValueError("new content needs a reported tool")
        row = McpTool(id=uuid4(), org_id=org_id, server_id=server_id, name=tool.name)
        session.add(row)
        result.added += 1
    elif outcome.kind is Kind.CHANGED:
        result.changed += 1
        result.changed_names.append(row.name)
    elif outcome.kind is Kind.BLOCKED:
        result.blocked += 1
    else:
        result.rescanned += 1
    if outcome.store_content:
        if tool is None:
            raise ValueError("new content needs a reported tool")
        row.description = tool.description
        row.description_hash = tool.description_hash
        row.input_schema = tool.input_schema
        row.schema_hash = tool.schema_hash
    row.status = outcome.status.value
    row.flagged = flagged
    row.flag_rule_ids = list(outcome.flag_rule_ids)
    row.other_rule_ids = list(outcome.other_rule_ids)
    if outcome.clear_approval or row.approved_at is None:
        row.approved_by = None
        row.approved_at = None
    session.add(
        _change(
            org_id, server_id, row.id, row.name, outcome.kind, actor, old=old,
            new_description_hash=row.description_hash, new_schema_hash=row.schema_hash,
            new_status=outcome.status, flag_rule_ids=outcome.flag_rule_ids,
            other_rule_ids=outcome.other_rule_ids,
        )
    )  # fmt: skip
    log.info(
        "mcp_tool_changed", org_id=str(org_id), tool_id=str(row.id), kind=outcome.kind.value,
        status=outcome.status.value, description_hash=row.description_hash,
        schema_hash=row.schema_hash, rules=list(outcome.flag_rule_ids),
    )  # fmt: skip
    return row


async def rescan(
    factory: SessionFactory, scanner: Scanner, org_id: UUID, server_id: UUID, actor: str
) -> SyncResult:
    """Scan every pinned tool of a server again, with the policy as it is now."""
    return await sync_tools(factory, scanner, org_id, server_id, [], actor)


async def approve(
    factory: SessionFactory,
    org_id: UUID,
    tool_id: UUID,
    description_hash: str,
    schema_hash: str,
    actor: str,
) -> None:
    """Approve the stored content, if it is exactly what the admin reviewed.

    Compare-and-set: refused if either hash differs from the stored one (the tool changed
    since ``diff``), and refused for flagged content.
    """
    _require_actor(actor)
    async with tenant_session(factory, org_id) as session:
        row = await session.scalar(select(McpTool).where(McpTool.id == tool_id).with_for_update())
        if row is None:
            raise TenantError("tool not found")
        if (row.description_hash, row.schema_hash) != (description_hash, schema_hash):
            raise TenantError("the tool changed since it was reviewed: run mcp-diff again")
        if row.flagged:
            raise TenantError("flagged content cannot be approved")
        if row.status == Status.APPROVED:
            raise TenantError("tool is already approved")
        old = _stored(row)
        row.status = Status.APPROVED.value
        row.approved_by = actor
        row.approved_at = datetime.now(UTC)
        session.add(
            _change(
                org_id, row.server_id, row.id, row.name, Kind.APPROVED, actor, old=old,
                new_description_hash=row.description_hash, new_schema_hash=row.schema_hash,
                new_status=Status.APPROVED, flag_rule_ids=row.flag_rule_ids,
                other_rule_ids=row.other_rule_ids,
            )
        )  # fmt: skip
    log.info("mcp_tool_approved", org_id=str(org_id), tool_id=str(tool_id), actor=actor)


async def block_in(session: AsyncSession, org_id: UUID, tool_id: UUID, actor: str) -> None:
    """Block a tool inside the caller's transaction, writing its change row.

    Always writes, as :func:`block` does; a caller that wants a no-op checks the status first.
    The caller logs after commit.
    """
    _require_actor(actor)
    row = await session.scalar(select(McpTool).where(McpTool.id == tool_id).with_for_update())
    if row is None:
        raise TenantError("tool not found")
    old = _stored(row)
    row.status = Status.BLOCKED.value
    row.approved_by = None
    row.approved_at = None
    session.add(
        _change(
            org_id, row.server_id, row.id, row.name, Kind.BLOCKED, actor, old=old,
            new_description_hash=row.description_hash, new_schema_hash=row.schema_hash,
            new_status=Status.BLOCKED, flag_rule_ids=row.flag_rule_ids,
            other_rule_ids=row.other_rule_ids,
        )
    )  # fmt: skip


async def block(factory: SessionFactory, org_id: UUID, tool_id: UUID, actor: str) -> None:
    """Block a tool. Only an approval, after a change, lets it be called again."""
    async with tenant_session(factory, org_id) as session:
        await block_in(session, org_id, tool_id, actor)
    log.info("mcp_tool_blocked", org_id=str(org_id), tool_id=str(tool_id), actor=actor)


def _summary(row: McpTool) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "server_id": str(row.server_id),
        "name": row.name,
        "status": row.status,
        "flagged": row.flagged,
        "flag_rule_ids": row.flag_rule_ids,
        "other_rule_ids": row.other_rule_ids,
        "description_hash": row.description_hash,
        "schema_hash": row.schema_hash,
        "approved_by": row.approved_by,
        "approved_at": row.approved_at.isoformat() if row.approved_at else None,
    }


async def list_tools(
    factory: SessionFactory, org_id: UUID, server_id: UUID | None
) -> list[dict[str, Any]]:
    """Return tools with hashes but not text."""
    query = select(McpTool).order_by(McpTool.server_id, McpTool.name)
    if server_id is not None:
        query = query.where(McpTool.server_id == server_id)
    async with tenant_session(factory, org_id) as session:
        return [_summary(row) for row in await session.scalars(query)]


async def diff(factory: SessionFactory, org_id: UUID, tool_id: UUID) -> dict[str, Any]:
    """Return a tool as stored, with its hashes, and its change history, newest first.

    The stored text is what the server last reported. While a tool is ``blocked`` after a
    change that is the new content, and the hashes it replaced are in ``history``.
    """
    async with tenant_session(factory, org_id) as session:
        row = await session.get(McpTool, tool_id)
        if row is None:
            raise TenantError("tool not found")
        changes = await session.scalars(
            select(McpToolChange)
            .where(McpToolChange.tool_id == tool_id)
            .order_by(McpToolChange.created_at.desc(), McpToolChange.id)
            .limit(HISTORY_LIMIT)
        )
        history = [
            {
                "at": change.created_at.isoformat(),
                "kind": change.kind,
                "actor": change.actor,
                "status": [change.old_status, change.new_status],
                "description_hash": [change.old_description_hash, change.new_description_hash],
                "schema_hash": [change.old_schema_hash, change.new_schema_hash],
                "flag_rule_ids": change.flag_rule_ids,
                "other_rule_ids": change.other_rule_ids,
            }
            for change in changes
        ]
        return {
            **_summary(row),
            # Untrusted data from the server; the caller prints it escaped.
            "description": row.description,
            "input_schema": row.input_schema,
            "history": history,
        }


async def load_registry(factory: SessionFactory, org_id: UUID, app_id: UUID) -> AppRegistry:
    """Read what one application's servers offer, for :func:`decide`."""
    async with tenant_session(factory, org_id) as session:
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
