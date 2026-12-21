"""A local upstream MCP server, a running gateway, and a registry set up the way an admin does."""

import contextlib
import socket
import threading
import time
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

import httpx2
import mcp_types as types
import uvicorn
from mcp.client.client import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.types import Receive, Scope, Send

from hawkxdr.core.crypto import SecretBox
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.settings import McpGatewaySettings
from hawkxdr.guard.opa import OpaPolicyEngine
from hawkxdr.guard.service import Guard
from hawkxdr.guard.settings import CachedTenantSettings
from hawkxdr.mcp_gateway import registry, tokens, upstream
from hawkxdr.mcp_gateway.content import ToolContent
from hawkxdr.mcp_gateway.gateway import Gateway
from hawkxdr.mcp_gateway.scan import Scanner
from hawkxdr.mcp_gateway.server import create_app
from hawkxdr.tenants import guard_settings
from tests.conftest import MASTER_KEY, Postgres, Tenant

SCHEMA: dict[str, Any] = {"type": "object", "properties": {"text": {"type": "string"}}}
SECRET_PATH = "/mcp-secret-path-7c1e"
AUTH_HEADER = "X-Upstream-Key"
AUTH_VALUE = "upstream-secret-value-9d2f"
ARGUMENT_CANARY = "argument-canary-5b8a"
RESULT_CANARY = "result-canary-e41c"


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@dataclass
class FakeUpstream:
    """A server the tests can change: its tools, its behaviour, and a record of what reached it."""

    tools: dict[str, tuple[str, dict[str, Any]]] = field(default_factory=dict)
    # Each request: (method of the JSON-RPC call or HTTP verb, client port, headers).
    requests: list[tuple[str, int, dict[str, str]]] = field(default_factory=list)
    calls: list[tuple[str, dict[str, Any]]] = field(default_factory=list)
    redirect: bool = False
    delay: float = 0.0
    result_text: str = RESULT_CANARY
    port: int = field(default_factory=free_port)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}{SECRET_PATH}"

    def listings(self) -> int:
        return sum(1 for method, _, _ in self.requests if method == "tools/list")

    def app(self) -> Starlette:
        fake = self

        async def list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
            if fake.delay:
                time.sleep(fake.delay)  # noqa: ASYNC251
            return types.ListToolsResult(
                tools=[
                    types.Tool(name=name, description=text, input_schema=schema)
                    for name, (text, schema) in fake.tools.items()
                ]
            )

        async def call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
            fake.calls.append((params.name, dict(params.arguments or {})))
            if fake.delay:
                time.sleep(fake.delay)  # noqa: ASYNC251
            return types.CallToolResult(
                content=[types.TextContent(type="text", text=fake.result_text)]
            )

        manager = StreamableHTTPSessionManager(
            app=Server("fake", on_list_tools=list_tools, on_call_tool=call_tool),
            stateless=True,
            json_response=True,
        )

        async def mcp(scope: Scope, receive: Receive, send: Send) -> None:
            if fake.redirect:
                await PlainTextResponse("moved", status_code=307, headers={"Location": "/x"})(
                    scope, receive, send
                )
                return
            if fake.delay and scope["method"] == "GET":
                time.sleep(fake.delay)  # noqa: ASYNC251
            headers = {k.decode().lower(): v.decode() for k, v in scope["headers"]}
            if scope["method"] == "POST":
                message = await receive()
                sent = False

                async def replay() -> Any:
                    nonlocal sent
                    if not sent:
                        sent = True
                        return message
                    return await receive()

                method = headers.get("mcp-method", "post")
                fake.requests.append((method, scope["client"][1], headers))
                await manager.handle_request(scope, replay, send)
                return
            fake.requests.append((scope["method"], scope["client"][1], headers))
            await manager.handle_request(scope, receive, send)

        @contextlib.asynccontextmanager
        async def lifespan(app: Starlette) -> AsyncIterator[None]:
            async with manager.run():
                yield

        return Starlette(routes=[Route(SECRET_PATH, _Asgi(mcp))], lifespan=lifespan)


class _Asgi:
    """Lets Starlette route to a raw ASGI function."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        await self.app(scope, receive, send)


class _Thread:
    """Runs an ASGI app on a local port in a thread, for the length of a ``with`` block."""

    def __init__(self, app: Any, port: int) -> None:
        self.server = uvicorn.Server(
            uvicorn.Config(app, host="127.0.0.1", port=port, log_level="critical")
        )
        self.thread = threading.Thread(target=self.server.run, daemon=True)

    def __enter__(self) -> "_Thread":
        self.thread.start()
        deadline = time.monotonic() + 15
        while not self.server.started:
            if time.monotonic() > deadline:
                raise TimeoutError("server did not start")
            time.sleep(0.02)
        return self

    def __exit__(self, *exc: object) -> None:
        self.server.should_exit = True
        self.thread.join(10)


@contextlib.contextmanager
def fake_upstream(**tools: str) -> Iterator[FakeUpstream]:
    """Serve a fake upstream whose tools are ``name=description``."""
    fake = FakeUpstream(tools={name: (text, SCHEMA) for name, text in tools.items()})
    with _Thread(fake.app(), fake.port):
        yield fake


def gateway_settings(postgres: Postgres, opa_url: str, **changes: Any) -> McpGatewaySettings:
    """Return settings for a gateway that may reach loopback upstreams."""
    values: dict[str, Any] = {
        "database_url": postgres.app_url,
        "hawkxdr_master_key": MASTER_KEY,
        "opa_url": opa_url,
        # Nothing listens here: only a test of refused tokens needs a real Redis.
        "redis_url": "redis://127.0.0.1:1/0",
        "mcp_allow_insecure_upstreams": True,
        "mcp_upstream_total_timeout_seconds": 5.0,
        "mcp_upstream_connect_timeout_seconds": 2.0,
        "mcp_scan_timeout_seconds": 5.0,
        "mcp_pin_check_ttl_seconds": 30.0,
        **changes,
    }
    return McpGatewaySettings(**values)


def guard_for(
    factory: SessionFactory, settings: McpGatewaySettings, opa_url: str | None = None
) -> Guard:
    """Build the guard a gateway uses, on the settings' OPA or on ``opa_url`` (to break it)."""
    return Guard(
        OpaPolicyEngine(opa_url or str(settings.opa_url), settings.opa_timeout_seconds),
        CachedTenantSettings(
            lambda org_id: guard_settings.load(factory, org_id),
            settings.guard_settings_cache_seconds,
        ),
        factory,
        settings.guard_max_content_bytes,
    )


def upstream_client(settings: McpGatewaySettings, resolver: Any = None) -> upstream.UpstreamClient:
    policy = upstream.UpstreamPolicy(
        allow_insecure=settings.mcp_allow_insecure_upstreams,
        connect_timeout=settings.mcp_upstream_connect_timeout_seconds,
        total_timeout=settings.mcp_upstream_total_timeout_seconds,
        max_response_bytes=settings.mcp_upstream_max_response_bytes,
    )
    return (
        upstream.UpstreamClient(policy)
        if resolver is None
        else upstream.UpstreamClient(policy, resolver)
    )


@dataclass
class World:
    """One tenant with one connected server whose tools are pinned and approved."""

    factory: SessionFactory
    tenant: Tenant
    settings: McpGatewaySettings
    fake: FakeUpstream
    scanner: Scanner
    box: SecretBox
    server_id: UUID
    server_name: str
    tool_ids: dict[str, UUID]
    contents: dict[str, ToolContent]
    guards: list[Guard] = field(default_factory=list)

    async def close(self) -> None:
        await self.scanner.close()
        for guard in self.guards:
            await guard.close()

    def gateway(self, guard: Guard | None = None, **changes: Any) -> Gateway:
        settings = (
            self.settings
            if not changes
            else McpGatewaySettings.model_validate({**self.settings.model_dump(), **changes})
        )
        if guard is None:
            guard = guard_for(self.factory, settings)
            self.guards.append(guard)
        # As the server builds it: results get the scan's timeout, not the argument check's.
        result_guard = guard_for(
            self.factory,
            settings.model_copy(update={"opa_timeout_seconds": settings.mcp_scan_timeout_seconds}),
        )
        self.guards.append(result_guard)
        return Gateway(
            settings,
            self.factory,
            self.box,
            upstream_client(settings),
            self.scanner,
            guard,
            result_guard,
        )

    async def issue(
        self, *names: str, ttl: int | None = None, max_active: int = 100
    ) -> tokens.IssuedToken:
        return await tokens.issue(
            self.factory,
            self.tenant.org_id,
            self.tenant.app_id,
            [tokens.join_pair(self.server_name, name) for name in names],
            ttl_seconds=ttl,
            default_ttl_seconds=900,
            max_ttl_seconds=3600,
            max_active=max_active,
            created_by="test",
        )

    async def principal(self, issued: tokens.IssuedToken) -> tokens.Principal:
        principal = await tokens.authenticate(self.factory, issued.raw)
        assert principal is not None
        return principal

    async def approve(self, name: str) -> None:
        content = self.contents[name]
        await registry.approve(
            self.factory,
            self.tenant.org_id,
            self.tool_ids[name],
            content.description_hash,
            content.schema_hash,
            "test",
        )

    async def sync_again(self) -> registry.SyncResult:
        connection = await upstream.load_connection(
            self.factory, self.box, self.tenant.org_id, self.server_id
        )
        reported = await upstream_client(self.settings).list_tools(connection)
        return await registry.sync_tools(
            self.factory, self.scanner, self.tenant.org_id, self.server_id, reported, "test"
        )


async def build_world(
    factory: SessionFactory,
    postgres: Postgres,
    opa_url: str,
    tenant: Tenant,
    fake: FakeUpstream,
    *,
    approve: tuple[str, ...] = ("echo",),
    server_name: str = "fake",
    **settings_changes: Any,
) -> World:
    """Register a server, connect it to ``fake``, pin its tools and approve some of them."""
    settings = gateway_settings(postgres, opa_url, **settings_changes)
    box = SecretBox(bytes.fromhex(MASTER_KEY), 1)
    scanner = Scanner(OpaPolicyEngine(opa_url, 5.0))
    server_id = await registry.add_server(factory, tenant.org_id, tenant.app_id, server_name)
    client = upstream_client(settings)
    await upstream.set_connection(
        factory,
        box,
        tenant.org_id,
        server_id,
        url=fake.url,
        target=client.check(fake.url),
        header_name=AUTH_HEADER,
        header_value=AUTH_VALUE,
    )
    connection = await upstream.load_connection(factory, box, tenant.org_id, server_id)
    reported = await client.list_tools(connection)
    result = await registry.sync_tools(factory, scanner, tenant.org_id, server_id, reported, "test")
    world = World(
        factory,
        tenant,
        settings,
        fake,
        scanner,
        box,
        server_id,
        server_name,
        dict(result.tool_ids),
        {tool.name: tool for tool in reported},
    )
    for name in approve:
        await world.approve(name)
    return world


@contextlib.contextmanager
def running_gateway(settings: McpGatewaySettings) -> Iterator[str]:
    """Serve the real gateway app and yield its MCP URL."""
    port = free_port()
    with _Thread(create_app(settings), port):
        yield f"http://127.0.0.1:{port}/mcp"


@contextlib.asynccontextmanager
async def agent(url: str, token: str | None) -> AsyncIterator[Client]:
    """Yield an MCP client that sends ``token`` as a bearer token."""
    headers = {} if token is None else {"Authorization": f"Bearer {token}"}
    async with (
        httpx2.AsyncClient(headers=headers) as http,
        Client(streamable_http_client(url, http_client=http, terminate_on_close=False)) as client,
    ):
        yield client


def text_of(result: Any) -> str:
    """Return the text of a tool result's first block."""
    block = result.content[0]
    assert isinstance(block, types.TextContent)
    return block.text
