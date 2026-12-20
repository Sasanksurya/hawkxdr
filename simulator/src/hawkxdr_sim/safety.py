"""What the simulator refuses to touch. Every check fails closed."""

import ipaddress
import re
from urllib.parse import urlsplit

PROJECT_PREFIX = "hawkxdr-redteam"
_PROJECT = re.compile(r"hawkxdr-redteam(-[a-z0-9]{1,24})?")
# Subcommands that only look at or run inside containers that already exist.
READ_ONLY_COMPOSE = frozenset({"exec", "ps", "port", "config"})


class Refused(Exception):
    """The simulator will not run against this target."""


def require_loopback(url: str, *, allow_non_loopback: bool = False) -> str:
    """Return ``url`` if it is an HTTP URL on this machine's loopback address.

    Only ``localhost``, ``127.0.0.0/8`` and ``::1`` count. A name that merely looks local
    (``localhost.example.com``, ``127.0.0.1.example.com``) is refused: names are not resolved.
    """
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise Refused("the target is not an http(s) URL")
    if parts.username is not None or parts.password is not None:
        raise Refused("the target URL carries credentials")
    if allow_non_loopback or parts.hostname == "localhost":
        return url
    try:
        address = ipaddress.ip_address(parts.hostname)
    except ValueError:
        address = None
    if address is None or not address.is_loopback:
        raise Refused("the target is not a loopback address (see --allow-non-loopback)")
    return url


def require_local_docker(host: str) -> None:
    """Refuse a Docker daemon that is not reached through a local socket. No flag lifts this."""
    if not host.startswith(("unix://", "npipe://")):
        raise Refused("the Docker daemon is not a local socket")


def is_throwaway(project: str | None) -> bool:
    """Return whether ``project`` is a Compose project the simulator made to be destroyed."""
    return project is not None and _PROJECT.fullmatch(project) is not None


def require_throwaway(project: str | None) -> str:
    """Return ``project`` if it may be recreated, edited as superuser and removed."""
    if project is None or not is_throwaway(project):
        raise Refused(f"only a {PROJECT_PREFIX} Compose project may be changed or removed")
    return project


def require_compose_allowed(project: str | None, args: tuple[str, ...]) -> None:
    """Refuse any Compose subcommand that could change a stack that is not throwaway."""
    if not args or (args[0] not in READ_ONLY_COMPOSE and not is_throwaway(project)):
        require_throwaway(project)
