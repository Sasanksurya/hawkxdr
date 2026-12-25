"""The gateway as an MCP server over Streamable HTTP, in stateless mode.

An agent sends ``Authorization: Bearer <agent token>``. ``tools/list`` answers from the pins;
``tools/call`` is checked by :class:`~hawkxdr.mcp_gateway.gateway.Gateway` and forwarded.
Stateless means no session lives in this process: any replica can answer any request, and a
request is authenticated on its own.
"""

import contextlib
import contextvars
import logging
from collections.abc import AsyncIterator
from typing import Any

import mcp_types as types
import structlog
from mcp.server import Server
from mcp.server.context import ServerRequestContext
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from redis.asyncio import Redis
from sqlalchemy.exc import SQLAlchemyError
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route
from starlette.types import Receive, Scope, Send

from hawkxdr.api.ratelimit import RateLimiter, failed_authentication
from hawkxdr.core import metrics, tracing
from hawkxdr.core.crypto import SecretBox
from hawkxdr.core.db.engine import create_engine, create_session_factory
from hawkxdr.core.logging import configure_logging
from hawkxdr.core.metric_catalogue import AUTH_FAILURES
from hawkxdr.core.settings import McpGatewaySettings
from hawkxdr.guard.opa import OpaPolicyEngine
from hawkxdr.guard.service import Guard
from hawkxdr.guard.settings import CachedTenantSettings
from hawkxdr.mcp_gateway.gateway import Denied, Gateway
from hawkxdr.mcp_gateway.scan import Scanner
from hawkxdr.mcp_gateway.tokens import Principal
from hawkxdr.mcp_gateway.upstream import UpstreamClient, UpstreamPolicy
from hawkxdr.tenants import guard_settings

log = structlog.get_logger(__name__)
# The SDK's server logs requests at DEBUG, arguments included. Keep it to warnings and errors.
logging.getLogger("mcp.server").setLevel(logging.WARNING)

_principal: contextvars.ContextVar[Principal | None] = contextvars.ContextVar(
    "hawkxdr_principal", default=None
)
BEARER = "bearer "
MAX_TOKEN_CHARS = 200


def _unauthorized() -> Response:
    # The same answer for a missing, malformed, unknown, expired or revoked token.
    return JSONResponse(
        {"error": "unauthorized"}, status_code=401, headers={"WWW-Authenticate": "Bearer"}
    )


def _throttled(retry_after: int) -> Response:
    return JSONResponse(
        {"error": "rate_limited"}, status_code=429, headers={"Retry-After": str(retry_after)}
    )


class _Authenticated:
    """Authenticates the bearer token of each request, then passes it to the MCP app.

    Refused tokens are counted per direct peer address, and past ``limit`` a minute answered
    429. A valid token is checked and served however many were refused before it.
    """

    def __init__(self, gateway: Gateway, app: Any, limiter: RateLimiter, limit: int) -> None:
        self._gateway = gateway
        self._app = app
        self._limiter = limiter
        self._limit = limit

    async def _refuse(self, request: Request) -> Response:
        # The direct peer address: the server does not read X-Forwarded-For.
        client = request.client.host if request.client else None
        failed = await failed_authentication(
            self._limiter, "gateway", client or "unknown", self._limit
        )
        if failed.crossed:
            log.warning(
                "auth_failures_throttled", surface="gateway", client=client, limit=self._limit
            )
        metrics.add(
            AUTH_FAILURES,
            surface="gateway",
            outcome="throttled" if failed.throttled else "refused",
        )
        if failed.throttled:
            return _throttled(failed.retry_after)
        log.warning("mcp_gateway_rejected", client=client)
        return _unauthorized()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope)
        header = request.headers.get("authorization", "")
        raw = header[len(BEARER) :].strip() if header.lower().startswith(BEARER) else ""
        if not raw or len(raw) > MAX_TOKEN_CHARS:
            await (await self._refuse(request))(scope, receive, send)
            return
        try:
            principal = await self._gateway.authenticate(raw)
        except (SQLAlchemyError, OSError, TimeoutError):
            log.error("mcp_gateway_unavailable", reason="database error")
            await JSONResponse({"error": "unavailable"}, status_code=503)(scope, receive, send)
            return
        if principal is None:
            await (await self._refuse(request))(scope, receive, send)
            return
        reset = _principal.set(principal)
        try:
            await self._app(scope, receive, send)
        finally:
            _principal.reset(reset)


def _server(gateway: Gateway) -> Server[Any]:
    async def on_list_tools(
        ctx: ServerRequestContext[Any], params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        principal = _principal.get()
        if principal is None:
            return types.ListToolsResult(tools=[])
        try:
            return types.ListToolsResult(tools=await gateway.list_tools(principal))
        except Exception:
            # Fail closed: an agent that cannot be told what it may call is told nothing.
            log.error("mcp_gateway_list_failed", token_id=str(principal.token_id))
            return types.ListToolsResult(tools=[])

    async def on_call_tool(
        ctx: ServerRequestContext[Any], params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        principal = _principal.get()
        if principal is None:
            return _denied("unauthorized")
        try:
            result = await gateway.call(principal, params.name, params.arguments or {})
        except Denied as denied:
            return _denied(denied.code)
        return types.CallToolResult.model_validate(
            {"content": result.content, "isError": result.is_error}
        )

    return Server("hawkxdr-mcp-gateway", on_list_tools=on_list_tools, on_call_tool=on_call_tool)


def _denied(code: str) -> types.CallToolResult:
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=f"denied: {code}")], is_error=True
    )


def create_app(settings: McpGatewaySettings | None = None) -> Starlette:
    """Build the gateway. Raises at once if required configuration is missing."""
    config = settings or McpGatewaySettings()
    configure_logging(config.log_level)
    tracing.configure("hawkxdr-mcp-gateway")
    metrics.zero(AUTH_FAILURES, surface="gateway")

    @contextlib.asynccontextmanager
    async def lifespan(app: Starlette) -> AsyncIterator[None]:
        engine = create_engine(config)
        sessions = create_session_factory(engine)
        scanner = Scanner(OpaPolicyEngine(str(config.opa_url), config.mcp_scan_timeout_seconds))
        tenant_settings = CachedTenantSettings(
            lambda org_id: guard_settings.load(sessions, org_id),
            config.guard_settings_cache_seconds,
        )
        guard, result_guard = (
            Guard(
                OpaPolicyEngine(str(config.opa_url), timeout),
                tenant_settings,
                sessions,
                config.guard_max_content_bytes,
                surface="mcp_gateway",
            )
            for timeout in (config.opa_timeout_seconds, config.mcp_scan_timeout_seconds)
        )
        gateway = Gateway(
            config,
            sessions,
            SecretBox(config.master_key, config.hawkxdr_master_key_version),
            UpstreamClient(
                UpstreamPolicy(
                    allow_insecure=config.mcp_allow_insecure_upstreams,
                    connect_timeout=config.mcp_upstream_connect_timeout_seconds,
                    total_timeout=config.mcp_upstream_total_timeout_seconds,
                    max_response_bytes=config.mcp_upstream_max_response_bytes,
                )
            ),
            scanner,
            guard,
            result_guard,
        )
        manager = StreamableHTTPSessionManager(
            app=_server(gateway),
            stateless=True,
            json_response=True,
            max_request_body_size=config.mcp_gateway_max_body_bytes,
        )
        redis = Redis.from_url(str(config.redis_url))
        tracing.instrument_redis(redis)
        endpoint = _Authenticated(
            gateway,
            manager.handle_request,
            RateLimiter(redis, config.redis_timeout_seconds),
            config.auth_failed_rate_per_minute,
        )
        app.router.routes.append(Route("/mcp", endpoint=endpoint))
        app.state.gateway = gateway
        log.info("mcp_gateway_started")
        try:
            async with manager.run():
                yield
        finally:
            await scanner.close()
            await guard.close()
            await result_guard.close()
            await redis.aclose()
            await engine.dispose()
            tracing.flush()
            log.info("mcp_gateway_stopped")

    async def healthz(request: Request) -> Response:
        return JSONResponse({"status": "ok"})

    return Starlette(routes=[Route("/healthz", healthz)], lifespan=lifespan)
