"""Upstream MCP servers: their stored connection and a client that cannot be turned inward.

The URL and the optional auth header value are encrypted with the master key, bound to
organization, server and field. Every request to an upstream goes through
:class:`PinnedTransport`, which checks the URL, resolves the name, refuses any address that is
not allowed and connects to the address it checked, on a fresh connection that is not
reused for any other request. Redirects are refused, responses are capped, and nothing
here puts a URL, a header value, an argument or a result in a log or an exception.
"""

import asyncio
import logging
import re
from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass, field
from typing import Any
from uuid import UUID

import anyio
import httpx2
import structlog
from mcp.client.client import Client
from mcp.client.streamable_http import streamable_http_client
from sqlalchemy import select

from hawkxdr.alerts.ssrf import (
    DestinationRefused,
    Resolver,
    Target,
    check_url,
    resolve,
    system_resolver,
)
from hawkxdr.core.crypto import DecryptionError, SecretBox
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import McpServer
from hawkxdr.core.db.session import tenant_session
from hawkxdr.mcp_gateway.content import (
    MAX_TOOLS_PER_SYNC,
    InvalidToolError,
    ToolContent,
    parse_tool,
)
from hawkxdr.tenants.service import TenantError

# These libraries put URLs in their messages. A URL and a header value are secrets.
for _name in ("httpx", "httpcore", "httpx2", "httpcore2", "mcp.client"):
    logging.getLogger(_name).setLevel(logging.CRITICAL)

log = structlog.get_logger(__name__)

URL_FIELD = "url"
AUTH_FIELD = "auth_header"
KIND = "mcp"
MAX_PAGES = 10
MAX_AUTH_VALUE_CHARS = 4096
# A strict subset of what HTTP allows in a header name.
HEADER_NAME = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,63}", re.ASCII)
# Headers that change how a request is framed, routed or identified, or that the transport
# or the MCP protocol sets itself. None may carry an upstream secret.
FORBIDDEN_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "content-type",
        "content-encoding",
        "transfer-encoding",
        "connection",
        "upgrade",
        "cookie",
        "set-cookie",
        "te",
        "trailer",
        "keep-alive",
        "expect",
        "accept",
        "user-agent",
        "forwarded",
        "via",
    }
)
FORBIDDEN_PREFIXES = ("proxy-", "mcp-", "x-forwarded-", "sec-")
_PRINTABLE = re.compile(r"[\x21-\x7e]+(?: [\x21-\x7e]+)*", re.ASCII)


class UpstreamError(Exception):
    """An upstream could not be used. ``code`` is a short label, never a library message."""

    def __init__(self, code: str) -> None:
        """Keep only the code."""
        super().__init__(code)
        self.code = code


def validate_header_name(name: str) -> str:
    """Return ``name`` if it may carry an upstream secret, or raise :class:`TenantError`."""
    lowered = name.lower()
    if (
        HEADER_NAME.fullmatch(name) is None
        or lowered in FORBIDDEN_HEADERS
        or lowered.startswith(FORBIDDEN_PREFIXES)
    ):
        raise TenantError("auth header name is not allowed")
    return name


def validate_header_value(value: str) -> str:
    """Return ``value`` if it is printable ASCII on one line, or raise :class:`TenantError`."""
    if len(value) > MAX_AUTH_VALUE_CHARS or _PRINTABLE.fullmatch(value) is None:
        raise TenantError("auth header value must be printable ASCII on one line")
    return value


def context(org_id: UUID, server_id: UUID, field_name: str) -> str:
    """Return the authenticated context of one encrypted field."""
    return f"hawkxdr:mcp-server:{org_id}:{server_id}:{field_name}"


@dataclass(frozen=True, slots=True)
class Connection:
    """A server's decrypted connection. Never printed."""

    url: str = field(repr=False)
    header_name: str | None = field(repr=False, default=None)
    header_value: str | None = field(repr=False, default=None)


@dataclass(frozen=True, slots=True)
class UpstreamPolicy:
    """How far an upstream may be trusted to behave."""

    allow_insecure: bool
    connect_timeout: float
    total_timeout: float
    max_response_bytes: int


async def set_connection(
    factory: SessionFactory,
    box: SecretBox,
    org_id: UUID,
    server_id: UUID,
    *,
    url: str,
    target: Target,
    header_name: str | None,
    header_value: str | None,
) -> None:
    """Store the encrypted URL and, if given, the auth header. ``target`` is the checked URL."""
    if (header_name is None) != (header_value is None):
        raise TenantError("give both an auth header name and its value, or neither")
    name = None if header_name is None else validate_header_name(header_name)
    value = None if header_value is None else validate_header_value(header_value)
    async with tenant_session(factory, org_id) as session:
        row = await session.get(McpServer, server_id)
        if row is None:
            raise TenantError("server not found")
        row.url_host = target.host[:255]
        row.url_ciphertext = box.encrypt(url.encode(), context(org_id, server_id, URL_FIELD))
        row.auth_header_name = name
        row.auth_ciphertext = (
            None
            if value is None
            else box.encrypt(value.encode(), context(org_id, server_id, AUTH_FIELD))
        )
        row.master_key_version = box.version


async def load_connection(
    factory: SessionFactory, box: SecretBox, org_id: UUID, server_id: UUID
) -> Connection:
    """Decrypt a server's connection, or raise :class:`UpstreamError`."""
    async with tenant_session(factory, org_id) as session:
        row = await session.scalar(select(McpServer).where(McpServer.id == server_id))
        if row is None or row.url_ciphertext is None or row.master_key_version is None:
            raise UpstreamError("no_connection")
        try:
            url = box.decrypt(
                row.url_ciphertext, context(org_id, server_id, URL_FIELD), row.master_key_version
            ).decode()
            value = (
                None
                if row.auth_ciphertext is None
                else box.decrypt(
                    row.auth_ciphertext,
                    context(org_id, server_id, AUTH_FIELD),
                    row.master_key_version,
                ).decode()
            )
        except (DecryptionError, UnicodeDecodeError):
            raise UpstreamError("secret_unreadable") from None
        return Connection(url, row.auth_header_name, value)


def _code_of(failure: BaseException) -> str | None:
    """Find our own code in an error, or in the group a task group wrapped it in."""
    if isinstance(failure, UpstreamError):
        return failure.code
    if isinstance(failure, TimeoutError):
        return "timeout"
    if isinstance(failure, BaseExceptionGroup):
        for inner in failure.exceptions:
            if (code := _code_of(inner)) is not None:
                return code
    return None


async def _close(closable: Any) -> None:
    """Close a response or transport even if the task is being cancelled."""
    with anyio.CancelScope(shield=True):
        await closable.aclose()


class _LimitedStream(httpx2.AsyncByteStream):
    """Passes a response body on, and refuses one over the cap."""

    def __init__(
        self,
        stream: httpx2.AsyncByteStream,
        inner: httpx2.AsyncHTTPTransport,
        limit: int,
        failed: "PinnedTransport",
    ) -> None:
        """Wrap ``stream``; ``failed`` learns why it was refused."""
        self._stream = stream
        self._inner = inner
        self._limit = limit
        self._failed = failed

    async def __aiter__(self) -> AsyncIterator[bytes]:
        received = 0
        async for chunk in self._stream:
            received += len(chunk)
            if received > self._limit:
                self._failed.code = "response_too_large"
                raise UpstreamError("response_too_large")
            yield chunk

    async def aclose(self) -> None:
        # Shielded: a call that is cancelled mid-response must still close its connection.
        with anyio.CancelScope(shield=True):
            try:
                await self._stream.aclose()
            finally:
                await self._inner.aclose()


class PinnedTransport(httpx2.AsyncBaseTransport):
    """Sends each request to an address that was checked for that request.

    There is no pool: a request gets its own connection, to an address resolved and checked
    just before, with the certificate checked against the name. ``code`` holds why the last
    request failed, so the caller can report a short label whatever the library raised.
    """

    def __init__(self, policy: UpstreamPolicy, resolver: Resolver = system_resolver) -> None:
        """Use ``policy`` for every exchange. ``resolver`` is for tests."""
        self._policy = policy
        self._resolver = resolver
        self.code: str | None = None

    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        """Check, resolve, connect to the checked address and return a size-capped response."""
        try:
            target = check_url(str(request.url), KIND, allow_insecure=self._policy.allow_insecure)
            addresses = await resolve(
                target, allow_insecure=self._policy.allow_insecure, resolver=self._resolver
            )
        except DestinationRefused as refused:
            self.code = refused.code
            raise UpstreamError(refused.code) from None
        body = await request.aread()
        failure = "connect_error"
        for address in addresses:
            literal = f"[{address}]" if ":" in address else address
            inner = httpx2.AsyncHTTPTransport(retries=0)
            outgoing = httpx2.Request(
                request.method,
                f"{target.scheme}://{literal}:{target.port}{target.path}",
                headers=request.headers,
                content=body,
                # The certificate is checked against the name, not the address.
                extensions={**request.extensions, "sni_hostname": target.host},
            )
            outgoing.headers["Host"] = target.host_header
            try:
                response = await inner.handle_async_request(outgoing)
            except (httpx2.ConnectTimeout, httpx2.ConnectError) as refused_connect:
                await _close(inner)
                failure = (
                    "timeout"
                    if isinstance(refused_connect, httpx2.ConnectTimeout)
                    else "connect_error"
                )
                continue
            except BaseException as broken:
                # Cancelled or failed mid-request: the connection must not outlive it.
                await _close(inner)
                if isinstance(broken, httpx2.TimeoutException):
                    self.code = "timeout"
                    raise UpstreamError("timeout") from None
                if isinstance(broken, httpx2.HTTPError):
                    self.code = "transport_error"
                    raise UpstreamError("transport_error") from None
                raise
            if 300 <= response.status_code < 400:
                await _close(response)
                await _close(inner)
                self.code = "redirect_refused"
                raise UpstreamError("redirect_refused")
            return httpx2.Response(
                response.status_code,
                headers=response.headers,
                stream=_LimitedStream(
                    response.stream,  # type: ignore[arg-type]
                    inner,
                    self._policy.max_response_bytes,
                    self,
                ),
                extensions=response.extensions,
            )
        self.code = failure
        raise UpstreamError(failure)


@dataclass(frozen=True, slots=True)
class UpstreamResult:
    """What an upstream answered to a call. Untrusted data; never logged."""

    is_error: bool
    content: list[Any] = field(repr=False)
    structured: Mapping[str, Any] | None = field(repr=False, default=None)


class UpstreamClient:
    """Lists and calls tools on upstream servers through :class:`PinnedTransport`."""

    def __init__(self, policy: UpstreamPolicy, resolver: Resolver = system_resolver) -> None:
        """Use ``policy`` for every exchange. ``resolver`` is for tests."""
        self._policy = policy
        self._resolver = resolver

    def check(self, url: str) -> Target:
        """Check ``url`` without connecting. Raises :class:`DestinationRefused`."""
        return check_url(url, KIND, allow_insecure=self._policy.allow_insecure)

    async def _session[T](self, connection: Connection, work: Any) -> T:
        transport = PinnedTransport(self._policy, self._resolver)
        headers = {}
        if connection.header_name is not None and connection.header_value is not None:
            headers[connection.header_name] = connection.header_value
        try:
            async with asyncio.timeout(self._policy.total_timeout):
                async with (
                    httpx2.AsyncClient(
                        transport=transport,
                        headers=headers,
                        timeout=httpx2.Timeout(
                            self._policy.total_timeout, connect=self._policy.connect_timeout
                        ),
                        follow_redirects=False,
                        trust_env=False,
                    ) as http,
                    Client(
                        streamable_http_client(
                            connection.url, http_client=http, terminate_on_close=False
                        )
                    ) as client,
                ):
                    return await work(client)  # type: ignore[no-any-return]
        except (KeyboardInterrupt, SystemExit, asyncio.CancelledError):
            raise
        except BaseException as failure:
            # A library error can quote the URL or the upstream's own words: keep a label.
            raise UpstreamError(_code_of(failure) or transport.code or "upstream_error") from None

    async def list_tools(self, connection: Connection) -> list[ToolContent]:
        """Return every tool the upstream reports, checked and hashed.

        One bad tool, too many tools or too many pages refuse the whole report.
        """

        async def work(client: Client) -> list[ToolContent]:
            tools: list[ToolContent] = []
            cursor: str | None = None
            for _ in range(MAX_PAGES):
                page = await client.list_tools(cursor=cursor)
                for item in page.tools:
                    try:
                        tools.append(
                            parse_tool(
                                {
                                    "name": item.name,
                                    "description": item.description or "",
                                    "input_schema": item.input_schema,
                                }
                            )
                        )
                    except InvalidToolError:
                        raise UpstreamError("invalid_tool_report") from None
                if len(tools) > MAX_TOOLS_PER_SYNC:
                    raise UpstreamError("too_many_tools")
                cursor = page.next_cursor
                if not cursor:
                    break
            else:
                raise UpstreamError("too_many_pages")
            if len({tool.name for tool in tools}) != len(tools):
                raise UpstreamError("duplicate_tool")
            return tools

        return await self._session(connection, work)

    async def call_tool(
        self, connection: Connection, name: str, arguments: Mapping[str, Any]
    ) -> UpstreamResult:
        """Call ``name`` with ``arguments`` and return the answer as data."""

        async def work(client: Client) -> UpstreamResult:
            # The SDK lists the tools again before a call, to check structured output against
            # the upstream's own schema. Only content is returned, so skip that round trip.
            getattr(client.session, "_tool_output_schemas", {})[name] = None
            result = await client.call_tool(name, dict(arguments))
            return UpstreamResult(
                is_error=bool(result.is_error),
                content=[block.model_dump(mode="json", by_alias=True) for block in result.content],
                structured=result.structured_content,
            )

        return await self._session(connection, work)
