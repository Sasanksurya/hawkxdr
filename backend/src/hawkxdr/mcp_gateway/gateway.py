"""The gateway's decisions: who may call what, and whether the upstream is still what was pinned.

Everything here fails closed: an error of any kind is a denial with a short code. Tool
arguments and results pass through and are never logged, stored or put on a span; only names,
IDs, sizes and result codes are.
"""

import asyncio
import json
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from uuid import UUID

import mcp_types as types
import structlog
from opentelemetry import trace
from sqlalchemy import select

from hawkxdr.core import tracing
from hawkxdr.core.crypto import SecretBox
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import McpServer, McpTool
from hawkxdr.core.db.session import tenant_session
from hawkxdr.core.settings import McpGatewaySettings
from hawkxdr.mcp_gateway import registry as mcp_registry
from hawkxdr.mcp_gateway import tokens
from hawkxdr.mcp_gateway.content import ToolContent
from hawkxdr.mcp_gateway.decision import AppRegistry, ToolEntry, decide
from hawkxdr.mcp_gateway.reconcile import Status
from hawkxdr.mcp_gateway.scan import Scanner
from hawkxdr.mcp_gateway.tokens import Principal
from hawkxdr.mcp_gateway.upstream import (
    UpstreamClient,
    UpstreamError,
    UpstreamResult,
    load_connection,
)

log = structlog.get_logger(__name__)
ACTOR = "gateway"


class Denied(Exception):
    """A call or a list was refused. ``code`` is a short reason, safe to return and log."""

    def __init__(self, code: str) -> None:
        """Keep only the code."""
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class PinnedTool:
    """One tool as pinned and approved. ``description`` and ``schema`` are what agents see."""

    server_id: UUID
    server: str
    name: str
    description: str
    schema: Mapping[str, Any]
    description_hash: str
    schema_hash: str


@dataclass(frozen=True, slots=True)
class Snapshot:
    """An application's registry as of one read."""

    registry: AppRegistry
    tools: Mapping[tuple[str, str], PinnedTool]
    servers: Mapping[str, UUID]


@dataclass(slots=True)
class _Observed:
    at: float
    hashes: dict[str, tuple[str, str]]


class Gateway:
    """Authenticates agent tokens and decides, lists and forwards tool calls."""

    def __init__(
        self,
        settings: McpGatewaySettings,
        factory: SessionFactory,
        box: SecretBox,
        upstream: UpstreamClient,
        scanner: Scanner,
    ) -> None:
        """Wire the gateway. It keeps only caches, so replicas need no coordination."""
        self._settings = settings
        self._factory = factory
        self._box = box
        self._upstream = upstream
        self._scanner = scanner
        self._observed: dict[UUID, _Observed] = {}
        self._locks: dict[UUID, asyncio.Lock] = {}
        self._running: dict[UUID, int] = {}
        self._touched: dict[UUID, float] = {}
        self._calls = tracing.counter("hawkxdr.mcp_gateway.calls", "Gateway tool calls by result.")
        self._latency = tracing.histogram(
            "hawkxdr.mcp_gateway.call_duration", "Gateway call latency.", "s"
        )

    async def authenticate(self, raw: str) -> Principal | None:
        """Return who ``raw`` proves, from the database, or ``None``.

        ``last_used_at`` is written at most once per interval per token and process; a failed
        write does not deny, since it is a record and not a check.
        """
        principal = await tokens.authenticate(self._factory, raw)
        if principal is None:
            return None
        now = time.monotonic()
        interval = self._settings.mcp_gateway_last_used_interval_seconds
        if now - self._touched.get(principal.token_id, -interval) >= interval:
            self._touched[principal.token_id] = now
            if len(self._touched) > 10_000:
                self._touched.clear()
            try:
                await tokens.touch(self._factory, principal)
            except Exception:
                log.warning("agent_token_touch_failed", token_id=str(principal.token_id))
        return principal

    async def snapshot(self, principal: Principal) -> Snapshot:
        """Read the application's servers and tools now."""
        async with tenant_session(self._factory, principal.org_id) as session:
            rows = await session.execute(
                select(McpServer.id, McpServer.name, McpTool)
                .join(McpTool, McpTool.server_id == McpServer.id, isouter=True)
                .where(McpServer.app_id == principal.app_id)
            )
            servers: dict[str, dict[str, ToolEntry]] = {}
            ids: dict[str, UUID] = {}
            pinned: dict[tuple[str, str], PinnedTool] = {}
            for server_id, server_name, tool in rows:
                ids[server_name] = server_id
                entries = servers.setdefault(server_name, {})
                if tool is not None:
                    entries[tool.name] = ToolEntry(Status(tool.status), tool.flagged)
                    pinned[(server_name, tool.name)] = PinnedTool(
                        server_id,
                        server_name,
                        tool.name,
                        tool.description,
                        dict(tool.input_schema),
                        tool.description_hash,
                        tool.schema_hash,
                    )
        registry = AppRegistry(org_id=principal.org_id, app_id=principal.app_id, servers=servers)
        return Snapshot(registry, pinned, ids)

    async def list_tools(self, principal: Principal) -> list[types.Tool]:
        """Return the tools in the token's scope that are allowed now, with their pinned text.

        Nothing from an upstream is returned: name, description and schema come from the pin.
        """
        snapshot = await self.snapshot(principal)
        listed: list[types.Tool] = []
        for qualified in sorted(principal.tools):
            pair = tokens.split_pair(qualified)
            if pair is None:
                continue
            server, name = pair
            if not decide(
                principal.org_id, principal.app_id, server, name, snapshot.registry
            ).allowed:
                continue
            pinned = snapshot.tools[(server, name)]
            listed.append(
                types.Tool(
                    name=qualified, description=pinned.description, input_schema=dict(pinned.schema)
                )
            )
        return listed

    async def call(
        self, principal: Principal, qualified: str, arguments: Mapping[str, Any]
    ) -> UpstreamResult:
        """Check, then forward one call. Raises :class:`Denied` with a reason code."""
        started = time.perf_counter()
        pair = tokens.split_pair(qualified)
        server, tool = pair if pair is not None else ("", "")
        attributes: dict[str, str | int] = {
            "hawkxdr.org_id": str(principal.org_id),
            "hawkxdr.app_id": str(principal.app_id),
            "hawkxdr.mcp.server": server,
            "hawkxdr.mcp.tool": tool,
        }
        code = "internal_error"
        with tracing.tracer().start_as_current_span(
            "mcp_gateway.call", attributes=attributes
        ) as span:
            try:
                result = await self._call(principal, server, tool, qualified, arguments)
                code = "allowed"
                span.set_attribute("hawkxdr.mcp.result_error", result.is_error)
                return result
            except Denied as denied:
                code = denied.code
                raise
            except asyncio.CancelledError:
                code = "cancelled"
                raise
            except Exception:
                # Whatever it was, the caller gets a fixed code and the log gets the class.
                log.error("mcp_gateway_failed", token_id=str(principal.token_id))
                raise Denied("internal_error") from None
            finally:
                elapsed = time.perf_counter() - started
                span.set_attribute("hawkxdr.mcp.decision_reason", code)
                if code != "allowed":
                    span.set_status(trace.StatusCode.ERROR)
                metric = {k: v for k, v in attributes.items() if k != "hawkxdr.app_id"}
                metric["decision_reason"] = code
                self._calls.add(1, metric)
                self._latency.record(elapsed, metric)
                log.info(
                    "mcp_gateway_call",
                    token_id=str(principal.token_id),
                    org_id=str(principal.org_id),
                    server=server,
                    tool=tool,
                    reason=code,
                    ms=round(elapsed * 1000),
                )

    async def _call(
        self,
        principal: Principal,
        server: str,
        tool: str,
        qualified: str,
        arguments: Mapping[str, Any],
    ) -> UpstreamResult:
        if not server:
            raise Denied("invalid_tool_name")
        # Cheap and first: a token never reaches the registry for a tool outside its scope.
        if qualified not in principal.tools:
            raise Denied("out_of_scope")
        limit = self._settings.mcp_gateway_max_concurrent_per_token
        if self._running.get(principal.token_id, 0) >= limit:
            raise Denied("too_many_calls")
        self._running[principal.token_id] = self._running.get(principal.token_id, 0) + 1
        try:
            # Read from the database on every call, so a block applies to the next one.
            snapshot = await self.snapshot(principal)
            decision = decide(principal.org_id, principal.app_id, server, tool, snapshot.registry)
            if not decision.allowed:
                raise Denied(decision.reason.value)
            pinned = snapshot.tools[(server, tool)]
            await self._check_pin(principal, snapshot, pinned)
            try:
                connection = await load_connection(
                    self._factory, self._box, principal.org_id, pinned.server_id
                )
                result = await self._upstream.call_tool(connection, tool, arguments)
            except UpstreamError as failed:
                raise Denied(f"upstream_{failed.code}"[:40]) from None
            size = len(json.dumps(result.content, separators=(",", ":")))
            if size > self._settings.mcp_upstream_max_response_bytes:
                raise Denied("result_too_large")
            return result
        finally:
            remaining = self._running.get(principal.token_id, 1) - 1
            if remaining <= 0:
                self._running.pop(principal.token_id, None)
            else:
                self._running[principal.token_id] = remaining

    async def _check_pin(
        self, principal: Principal, snapshot: Snapshot, pinned: PinnedTool
    ) -> None:
        """Deny unless the upstream's tools, as last read, still match the pins.

        The upstream is read at most once per ``MCP_PIN_CHECK_TTL_SECONDS`` per server and
        process. A read that fails, or that cannot be checked, is a denial.
        """
        ttl = self._settings.mcp_pin_check_ttl_seconds
        lock = self._locks.setdefault(pinned.server_id, asyncio.Lock())
        async with lock:
            seen = self._observed.get(pinned.server_id)
            if seen is None or time.monotonic() - seen.at >= ttl:
                await self._observe(principal, snapshot, pinned)
                seen = self._observed[pinned.server_id]
        theirs = seen.hashes.get(pinned.name)
        if theirs is None:
            raise Denied("tool_missing_upstream")
        if theirs != (pinned.description_hash, pinned.schema_hash):
            raise Denied("upstream_changed")

    async def _observe(self, principal: Principal, snapshot: Snapshot, pinned: PinnedTool) -> None:
        self._observed.pop(pinned.server_id, None)
        try:
            connection = await load_connection(
                self._factory, self._box, principal.org_id, pinned.server_id
            )
            reported = await self._upstream.list_tools(connection)
        except UpstreamError:
            raise Denied("pin_check_failed") from None
        hashes = {tool.name: (tool.description_hash, tool.schema_hash) for tool in reported}
        changed = [
            other
            for (server_name, _), other in snapshot.tools.items()
            if server_name == pinned.server
            and hashes.get(other.name, (other.description_hash, other.schema_hash))
            != (other.description_hash, other.schema_hash)
        ]
        if changed:
            await self._block_changed(principal, pinned.server_id, reported)
        self._observed[pinned.server_id] = _Observed(time.monotonic(), hashes)

    async def _block_changed(
        self, principal: Principal, server_id: UUID, reported: list[ToolContent]
    ) -> None:
        """Pin what the upstream now reports. Changed tools become ``blocked``, as in a sync."""
        try:
            await mcp_registry.sync_tools(
                self._factory, self._scanner, principal.org_id, server_id, reported, ACTOR
            )
        except Exception:
            # The call is denied below either way; a failed write must not read as allowed.
            log.error("mcp_gateway_block_failed", server_id=str(server_id))
            raise Denied("pin_check_failed") from None
        log.warning("mcp_upstream_changed", server_id=str(server_id), org_id=str(principal.org_id))
