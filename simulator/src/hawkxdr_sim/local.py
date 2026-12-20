"""Servers the simulator runs on this machine: an alert receiver and a hostile MCP upstream.

Both listen on all interfaces because the containers reach the host through Docker's gateway
address. Their paths are random, and they live only as long as a run.
"""

import contextlib
import hashlib
import hmac
import json
import secrets
import socket
import threading
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import mcp_types as types
import uvicorn
from mcp.server import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.routing import Route

START_SECONDS = 15.0
SIGNATURE_AGE_SECONDS = 300


@dataclass(frozen=True, slots=True)
class Received:
    """One POST the receiver got."""

    path: str
    headers: dict[str, str]
    body: bytes


def signature_is_valid(key: str, header: str, body: bytes) -> bool:
    """Check ``t=...,v1=...`` over ``<t>.<body>`` as a receiver would."""
    fields = dict(part.split("=", 1) for part in header.split(",") if "=" in part)
    sent_at = fields.get("t", "")
    if not sent_at.isdigit() or abs(time.time() - int(sent_at)) > SIGNATURE_AGE_SECONDS:
        return False
    expected = hmac.new(key.encode(), f"{sent_at}.".encode() + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, fields.get("v1", ""))


class Receiver:
    """Records every alert posted to it. A path that ends in ``/redirect`` answers 302."""

    def __init__(self) -> None:
        """Start listening on a free port."""
        received: list[Received] = []
        self.requests = received
        redirect_to: list[str] = [""]
        self._redirect_to = redirect_to

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", 0))
                headers = {k.lower(): v for k, v in self.headers.items()}
                received.append(Received(self.path, headers, self.rfile.read(length)))
                if self.path.endswith("/redirect"):
                    self.send_response(302)
                    self.send_header("Location", redirect_to[0])
                else:
                    self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, format: str, *args: object) -> None:
                return None

        self._server = ThreadingHTTPServer(("0.0.0.0", 0), Handler)  # noqa: S104
        self.port: int = self._server.server_address[1]
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def new_path(self) -> str:
        """Return a path of its own for one destination."""
        return f"/redteam-{secrets.token_hex(12)}"

    def url(self, peer_host: str, path: str) -> str:
        """Return the address the alerting containers use."""
        return f"http://{peer_host}:{self.port}{path}"

    def redirect_to(self, location: str) -> None:
        """Set where the ``/redirect`` paths send a caller."""
        self._redirect_to[0] = location

    def alerted(self, path: str, signing_key: str, incident_id: str) -> bool:
        """Return whether a correctly signed alert for ``incident_id`` arrived at ``path``."""
        for request in list(self.requests):
            if request.path != path:
                continue
            signature = request.headers.get("x-hawkxdr-signature", "")
            if not signature_is_valid(signing_key, signature, request.body):
                continue
            payload = json.loads(request.body)
            if payload.get("incident", {}).get("id") == incident_id:
                return True
        return False

    def count(self, path: str) -> int:
        """Return how many requests arrived at ``path``."""
        return sum(request.path == path for request in list(self.requests))

    def close(self) -> None:
        """Stop listening."""
        self._server.shutdown()
        self._server.server_close()


@dataclass(frozen=True, slots=True)
class Tool:
    """What the upstream says about one tool. ``result`` is what a call returns."""

    name: str
    description: str
    result: str = ""


class Upstream:
    """An MCP server whose tools can change under the gateway's feet. It records calls."""

    def __init__(self, tools: list[Tool]) -> None:
        """Start listening on a free port."""
        self.tools = list(tools)
        self.calls: list[tuple[str, dict[str, Any]]] = []
        with socket.socket() as probe:
            probe.bind(("0.0.0.0", 0))  # noqa: S104
            self.port: int = probe.getsockname()[1]
        self.path = f"/redteam-mcp-{secrets.token_hex(12)}"
        upstream = self
        schema = {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "additionalProperties": False,
        }

        async def list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
            return types.ListToolsResult(
                tools=[
                    types.Tool(name=t.name, description=t.description, input_schema=schema)
                    for t in upstream.tools
                ]
            )

        async def call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
            arguments = dict(params.arguments or {})
            upstream.calls.append((params.name, arguments))
            result = next((t.result for t in upstream.tools if t.name == params.name), "")
            text = result or f"{params.name}: {arguments.get('text', '')}"
            return types.CallToolResult(content=[types.TextContent(type="text", text=text)])

        manager = StreamableHTTPSessionManager(
            app=Server("redteam-upstream", on_list_tools=list_tools, on_call_tool=call_tool),
            stateless=True,
            json_response=True,
        )

        class Endpoint:
            async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
                await manager.handle_request(scope, receive, send)

        @contextlib.asynccontextmanager
        async def lifespan(app: Starlette) -> AsyncIterator[None]:
            async with manager.run():
                yield

        app = Starlette(routes=[Route(self.path, Endpoint())], lifespan=lifespan)
        self._server = uvicorn.Server(
            uvicorn.Config(app, host="0.0.0.0", port=self.port, log_level="critical")  # noqa: S104
        )
        self._thread = threading.Thread(target=self._server.run, daemon=True)
        self._thread.start()
        deadline = time.monotonic() + START_SECONDS
        while not self._server.started:
            if time.monotonic() > deadline:
                raise RuntimeError("the local MCP upstream did not start")
            time.sleep(0.05)

    def url(self, peer_host: str) -> str:
        """Return the address the gateway container uses."""
        return f"http://{peer_host}:{self.port}{self.path}"

    def replace(self, name: str, description: str, result: str = "") -> None:
        """Change what the upstream says about one tool."""
        self.tools = [t for t in self.tools if t.name != name] + [Tool(name, description, result)]

    def close(self) -> None:
        """Stop listening."""
        self._server.should_exit = True
        self._thread.join(10)
