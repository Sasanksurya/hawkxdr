"""The gateway's decisions: who may call what, and whether the upstream is still what was pinned.

Everything here fails closed: an error of any kind is a denial with a short code. Tool
arguments and results are checked by the guard and passed through; they are never logged,
stored or put on a span; only names, IDs, sizes and result codes are.
"""

import asyncio
import json
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from uuid import UUID

import mcp_types as types
import structlog
from opentelemetry import trace
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.core import tracing
from hawkxdr.core.crypto import SecretBox
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import McpServer, McpTool
from hawkxdr.core.db.session import tenant_session
from hawkxdr.core.settings import McpGatewaySettings
from hawkxdr.guard.base import Action
from hawkxdr.guard.service import CheckInput, Guard
from hawkxdr.mcp_gateway import events, results, tokens
from hawkxdr.mcp_gateway import registry as mcp_registry
from hawkxdr.mcp_gateway.arguments import (
    ArgumentLimits,
    ArgumentsDenied,
    check_arguments,
    guard_text,
)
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


@dataclass(slots=True)
class _CallState:
    """What one call learned, for its span, counter and denial event. Never content."""

    argument_bytes: int | None = None
    args_decision: str = "skipped"
    guard_action: str = "skipped"
    result_action: str = "skipped"
    recorded: bool = False
    """The ``upstream_changed`` event was written with the block, in its transaction."""


# Overload, not an attack: not worth an event per refused call.
_NO_EVENT = frozenset({"too_many_calls"})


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
        guard: Guard,
        result_guard: Guard,
    ) -> None:
        """Wire the gateway. It keeps only caches, so replicas need no coordination.

        ``guard`` checks arguments and ``result_guard`` results, which are far longer and so
        get an engine with the scan's timeout.
        """
        self._settings = settings
        self._factory = factory
        self._box = box
        self._upstream = upstream
        self._scanner = scanner
        self._guard = guard
        self._result_guard = result_guard
        self._limits = ArgumentLimits(
            settings.mcp_args_max_bytes, settings.mcp_args_max_depth, settings.mcp_args_max_keys
        )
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
        state = _CallState()
        with tracing.tracer().start_as_current_span(
            "mcp_gateway.call", attributes=attributes
        ) as span:
            try:
                result = await self._call(principal, server, tool, qualified, arguments, state)
                code = "allowed"
                span.set_attribute("hawkxdr.mcp.result_error", result.is_error)
                return result
            except Denied as denied:
                code = denied.code
                await self._record(principal, server, tool, code, state)
                raise
            except asyncio.CancelledError:
                code = "cancelled"
                raise
            except Exception:
                # Whatever it was, the caller gets a fixed code and the log gets the class.
                log.error("mcp_gateway_failed", token_id=str(principal.token_id))
                code = "internal_error"
                await self._record(principal, server, tool, code, state)
                raise Denied("internal_error") from None
            finally:
                elapsed = time.perf_counter() - started
                span.set_attribute("hawkxdr.mcp.decision_reason", code)
                span.set_attribute("hawkxdr.mcp.args_decision", state.args_decision)
                span.set_attribute("hawkxdr.mcp.guard_action", state.guard_action)
                span.set_attribute("hawkxdr.mcp.result_action", state.result_action)
                if code != "allowed":
                    span.set_status(trace.StatusCode.ERROR)
                metric = {k: v for k, v in attributes.items() if k != "hawkxdr.app_id"}
                metric["decision_reason"] = code
                metric["args_decision"] = state.args_decision
                metric["guard_action"] = state.guard_action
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

    async def _record(
        self, principal: Principal, server: str, tool: str, code: str, state: _CallState
    ) -> None:
        """Write the denial's event. Best effort: a failed write never changes the verdict."""
        if code in _NO_EVENT or (code == "upstream_changed" and state.recorded):
            return
        await events.record_denial(
            self._factory, principal, server, tool, code, state.argument_bytes
        )

    async def _call(
        self,
        principal: Principal,
        server: str,
        tool: str,
        qualified: str,
        arguments: Mapping[str, Any],
        state: _CallState,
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
            # Local and cheap, so before the pin check's upstream read and the guard's OPA call.
            # The schema is the pinned one, never what the upstream reports now.
            try:
                state.argument_bytes = check_arguments(arguments, pinned.schema, self._limits)
                state.args_decision = "ok"
            except ArgumentsDenied as invalid:
                state.argument_bytes = invalid.size
                state.args_decision = invalid.code
                raise Denied(invalid.code) from None
            await self._check_pin(principal, snapshot, pinned, state)
            await self._guard_arguments(principal, qualified, arguments, state)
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
            await self._guard_result(principal, qualified, result, state)
            return result
        finally:
            remaining = self._running.get(principal.token_id, 1) - 1
            if remaining <= 0:
                self._running.pop(principal.token_id, None)
            else:
                self._running[principal.token_id] = remaining

    async def _guard_arguments(
        self,
        principal: Principal,
        qualified: str,
        arguments: Mapping[str, Any],
        state: _CallState,
    ) -> None:
        """Run the guard's ``tool_call`` rules on the arguments, as ``/v1/guard/check`` does.

        The guard's modes decide (block or alert only, dry run, fail mode, kill switch), and
        the decision is recorded with its outbox message in one transaction. The application
        is the guard's actor and the token its session: tokens are short-lived, so the
        application is what stays the same across them. A guard that cannot answer or record
        denies the call.
        """
        try:
            _, verdict = await self._guard.check(
                principal.org_id,
                principal.app_id,
                CheckInput(
                    stage="tool_call",
                    content=guard_text(arguments),
                    tool_name=qualified,
                    tool_arguments=dict(arguments),
                    session_id=str(principal.token_id),
                    actor_id=str(principal.app_id),
                ),
            )
        except Exception:
            state.guard_action = "unavailable"
            log.error("mcp_gateway_guard_failed", token_id=str(principal.token_id))
            raise Denied("guard_failed") from None
        state.guard_action = (
            "bypassed" if verdict.bypassed else "engine_error" if verdict.engine_error
            else verdict.action.value
        )  # fmt: skip
        if verdict.action is Action.BLOCK:
            raise Denied("guard_blocked")

    async def _guard_result(
        self,
        principal: Principal,
        qualified: str,
        result: UpstreamResult,
        state: _CallState,
    ) -> None:
        """Run the guard's ``tool_call`` rules on the text of a result before the agent sees it.

        At that stage a planted instruction or a secret blocks and personal data alerts. The
        upstream has already acted: a block keeps the result from the agent, nothing more. The
        guard's modes apply and the decision is recorded, as for the arguments.
        """
        text = results.result_text(result.content)
        if not text:
            return
        scan = results.split(text, self._settings.guard_max_content_bytes)
        try:
            _, verdict = await self._result_guard.check_result(
                principal.org_id,
                principal.app_id,
                CheckInput(
                    stage="tool_call",
                    content=scan.text,
                    tool_name=qualified,
                    tool_arguments={},
                    session_id=str(principal.token_id),
                    actor_id=str(principal.app_id),
                ),
                scan.pieces,
                truncated=scan.truncated,
                concurrency=results.CONCURRENCY,
                timeout_seconds=self._settings.mcp_scan_timeout_seconds,
            )
        except Exception:
            state.result_action = "unavailable"
            log.error("mcp_gateway_guard_failed", token_id=str(principal.token_id))
            raise Denied("guard_failed") from None
        state.result_action = (
            "bypassed" if verdict.bypassed else "engine_error" if verdict.engine_error
            else verdict.action.value
        )  # fmt: skip
        if scan.truncated:
            log.info("mcp_gateway_result_scan_truncated", token_id=str(principal.token_id))
        if verdict.action is Action.BLOCK:
            raise Denied("result_blocked")

    async def _check_pin(
        self, principal: Principal, snapshot: Snapshot, pinned: PinnedTool, state: _CallState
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
                await self._observe(principal, snapshot, pinned, state)
                seen = self._observed[pinned.server_id]
        theirs = seen.hashes.get(pinned.name)
        if theirs is None:
            raise Denied("tool_missing_upstream")
        if theirs != (pinned.description_hash, pinned.schema_hash):
            raise Denied("upstream_changed")

    async def _observe(
        self, principal: Principal, snapshot: Snapshot, pinned: PinnedTool, state: _CallState
    ) -> None:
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
            await self._block_changed(principal, pinned, reported, state)
        self._observed[pinned.server_id] = _Observed(time.monotonic(), hashes)

    async def _block_changed(
        self,
        principal: Principal,
        pinned: PinnedTool,
        reported: list[ToolContent],
        state: _CallState,
    ) -> None:
        """Pin what the upstream now reports. Changed tools become ``blocked``, as in a sync.

        The ``upstream_changed`` events are written in the sync's own transaction, so a
        block never commits without its event. If they cannot be written, nothing commits:
        the call is denied ``pin_check_failed``, nothing is cached, and the next call reads
        the upstream again and tries again.
        """

        async def write_events(session: AsyncSession, names: Sequence[str]) -> None:
            for name in names:
                await events.add_denial(
                    session, principal, pinned.server, name, "upstream_changed", None
                )

        try:
            await mcp_registry.sync_tools(
                self._factory,
                self._scanner,
                principal.org_id,
                pinned.server_id,
                reported,
                ACTOR,
                on_changed=write_events,
            )
        except Exception:
            # The call is denied below either way; a failed write must not read as allowed.
            log.error("mcp_gateway_block_failed", server_id=str(pinned.server_id))
            raise Denied("pin_check_failed") from None
        state.recorded = True
        log.warning(
            "mcp_upstream_changed", server_id=str(pinned.server_id), org_id=str(principal.org_id)
        )
