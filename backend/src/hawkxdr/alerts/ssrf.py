"""Where an alert may be sent, and a sender that cannot be turned on internal services.

Every send checks the URL, resolves the name, refuses any address that is not a public
unicast one, and connects to the address it checked. Redirects are never followed, and
proxy settings in the environment are ignored, because both would move the connection
somewhere the check did not look.

Errors raised here carry a short code only: the URL and the response are never in them.
"""

import asyncio
import ipaddress
import logging
import socket
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

# httpx logs every request, URL included, at INFO. A destination URL is a secret.
for _name in ("httpx", "httpcore"):
    logging.getLogger(_name).setLevel(logging.WARNING)

SLACK_HOSTS = frozenset({"hooks.slack.com"})
HTTPS_PORT = 443

# Cloud metadata services. Some are public addresses, so "is it global" would not catch them.
METADATA_ADDRESSES = frozenset(
    ipaddress.ip_address(address)
    for address in (
        "169.254.169.254",
        "169.254.170.2",
        "fd00:ec2::254",
        "100.100.100.200",
        "168.63.129.16",
        "192.0.0.192",
    )
)
# Ranges that carry an IPv4 address inside an IPv6 one.
_EMBEDDING_NETWORKS = (
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("2002::/16"),
)

Resolver = Callable[[str, int], Awaitable[list[str]]]


class DestinationRefused(Exception):
    """The destination may not be used. ``code`` says why, without quoting the URL."""

    def __init__(self, code: str) -> None:
        """Keep only the code."""
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class Target:
    """A checked URL, split so the connection can go to an address instead of the name."""

    scheme: str
    host: str
    port: int
    path: str
    """The path and query, as given."""

    @property
    def host_header(self) -> str:
        """The ``Host`` the receiver expects."""
        default = HTTPS_PORT if self.scheme == "https" else 80
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.port == default else f"{host}:{self.port}"


def check_url(
    url: str,
    kind: str,
    *,
    allow_insecure: bool,
    slack_hosts: frozenset[str] = SLACK_HOSTS,
) -> Target:
    """Return the parts of ``url``, or raise :class:`DestinationRefused`."""
    try:
        parts = urlsplit(url.strip())
        port = parts.port
        host = (parts.hostname or "").rstrip(".").lower()
    except ValueError:
        raise DestinationRefused("invalid_url") from None
    if parts.scheme not in {"https", "http"} or not host:
        raise DestinationRefused("invalid_url")
    if parts.scheme == "http" and not allow_insecure:
        raise DestinationRefused("https_required")
    if parts.username is not None or parts.password is not None:
        raise DestinationRefused("credentials_in_url")
    if kind == "slack" and host not in slack_hosts:
        raise DestinationRefused("not_slack_host")
    default = HTTPS_PORT if parts.scheme == "https" else 80
    if port is not None and port != HTTPS_PORT and not allow_insecure:
        raise DestinationRefused("port_not_allowed")
    try:
        literal = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        literal = None
    if literal is not None and not is_allowed_address(str(literal), allow_insecure=allow_insecure):
        raise DestinationRefused("address_not_allowed")
    try:
        host.encode("idna")
    except UnicodeError:
        raise DestinationRefused("invalid_url") from None
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    return Target(parts.scheme, host, port or default, path)


def _embedded(address: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    if address.ipv4_mapped is not None:
        return address.ipv4_mapped
    if address in _EMBEDDING_NETWORKS[0]:
        return ipaddress.IPv4Address(address.packed[-4:])
    if address in _EMBEDDING_NETWORKS[2]:
        return ipaddress.IPv4Address(address.packed[2:6])
    return None


def is_allowed_address(raw: str, *, allow_insecure: bool) -> bool:
    """Tell whether an alert may be sent to ``raw``.

    Production allows public unicast addresses only. Insecure mode also allows loopback
    and private ones. Link-local (which holds the metadata address), multicast,
    unspecified and listed metadata addresses are refused in both.
    """
    try:
        address = ipaddress.ip_address(raw.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address):
        if address in _EMBEDDING_NETWORKS[1]:
            # Where the IPv4 address sits depends on the prefix length: refuse the range.
            return False
        inner = _embedded(address)
        if inner is not None:
            return is_allowed_address(str(inner), allow_insecure=allow_insecure)
    if address in METADATA_ADDRESSES:
        return False
    if address.is_multicast or address.is_unspecified or address.is_link_local:
        return False
    if allow_insecure and (address.is_loopback or address.is_private):
        return True
    return address.is_global


async def system_resolver(host: str, port: int) -> list[str]:
    """Resolve ``host`` with the system resolver."""
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


async def resolve(
    target: Target, *, allow_insecure: bool, resolver: Resolver = system_resolver
) -> list[str]:
    """Return the addresses of ``target``, all of which are allowed.

    One refused address refuses the destination: a name that answers with a public and a
    private address is how rebinding attacks are tried.
    """
    try:
        addresses = await resolver(target.host, target.port)
    except OSError:
        raise DestinationRefused("dns_failed") from None
    if not addresses:
        raise DestinationRefused("dns_failed")
    if not all(is_allowed_address(item, allow_insecure=allow_insecure) for item in addresses):
        raise DestinationRefused("address_not_allowed")
    return addresses


@dataclass(frozen=True, slots=True)
class Response:
    """What the receiver answered. The body is never kept."""

    status_code: int
    retry_after: str | None


class Transport:
    """Sends one POST to a checked destination."""

    def __init__(
        self,
        *,
        allow_insecure: bool,
        connect_timeout: float,
        total_timeout: float,
        max_response_bytes: int,
        resolver: Resolver = system_resolver,
        slack_hosts: frozenset[str] = SLACK_HOSTS,
    ) -> None:
        """Set the policy. ``resolver`` and ``slack_hosts`` are for tests."""
        self._allow_insecure = allow_insecure
        self._connect_timeout = connect_timeout
        self._total_timeout = total_timeout
        self._max_bytes = max_response_bytes
        self._resolver = resolver
        self._slack_hosts = slack_hosts

    def check(self, url: str, kind: str) -> Target:
        """Check ``url`` without sending."""
        return check_url(
            url, kind, allow_insecure=self._allow_insecure, slack_hosts=self._slack_hosts
        )

    async def post(self, url: str, kind: str, body: bytes, headers: dict[str, str]) -> Response:
        """Send ``body``. Raises :class:`DestinationRefused`, or ``TransportError``.

        The caller maps every failure to a code; none of the exceptions quote the URL.
        """
        target = self.check(url, kind)
        try:
            async with asyncio.timeout(self._total_timeout):
                addresses = await resolve(
                    target, allow_insecure=self._allow_insecure, resolver=self._resolver
                )
                return await self._connect_and_send(target, addresses, body, headers)
        except TimeoutError:
            raise TransportError("timeout") from None

    async def _connect_and_send(
        self, target: Target, addresses: list[str], body: bytes, headers: dict[str, str]
    ) -> Response:
        failure = "connect_error"
        for address in addresses:
            literal = f"[{address}]" if ":" in address else address
            try:
                return await self._send_to(target, literal, body, headers)
            except httpx.ConnectTimeout:
                failure = "timeout"
            except httpx.TimeoutException:
                raise TransportError("timeout") from None
            except httpx.ConnectError:
                failure = "connect_error"
            except httpx.HTTPError:
                raise TransportError("transport_error") from None
        raise TransportError(failure)

    async def _send_to(
        self, target: Target, literal: str, body: bytes, headers: dict[str, str]
    ) -> Response:
        timeout = httpx.Timeout(self._total_timeout, connect=self._connect_timeout)
        # No proxies, no redirects, no pooling: each send is checked and connected afresh.
        async with httpx.AsyncClient(
            timeout=timeout, follow_redirects=False, trust_env=False
        ) as client:
            request = client.build_request(
                "POST",
                f"{target.scheme}://{literal}:{target.port}{target.path}",
                content=body,
                headers={**headers, "Host": target.host_header},
                # The certificate is checked against the name, not the address.
                extensions={"sni_hostname": target.host},
            )
            response = await client.send(request, stream=True)
            try:
                received = 0
                async for chunk in response.aiter_bytes():
                    received += len(chunk)
                    if received >= self._max_bytes:
                        break
                return Response(response.status_code, response.headers.get("retry-after"))
            finally:
                await response.aclose()


class TransportError(Exception):
    """The send failed. ``code`` is a short label, never a message from a library."""

    def __init__(self, code: str) -> None:
        """Keep only the code."""
        super().__init__(code)
        self.code = code
