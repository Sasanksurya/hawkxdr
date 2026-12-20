"""The throwaway Compose project a full run attacks, and removes with its volumes.

It has its own project name, volumes, image tags, loopback ports and freshly made secrets. The
default stack and ``deploy/.env`` are never read or changed.
"""

import os
import secrets
import socket
from pathlib import Path

from hawkxdr_sim import safety
from hawkxdr_sim.stack import (
    COMPOSE_FILE,
    ROOT,
    Capability,
    CommandFailed,
    Compose,
    Stack,
    compose_admin,
    require_local_daemon,
    run_command,
)

STATE = ROOT / ".redteam"
DEFAULT_NAME = "hawkxdr-redteam"
API_IMAGE = "hawkxdr-api:redteam"
CONSOLE_IMAGE = "hawkxdr-console:redteam"
APP_SERVICES = (
    "migrate", "maintenance", "audit", "retention", "api", "relay", "worker", "alerts",
    "investigator", "mcp-gateway",
)  # fmt: skip
STARTED = (
    "postgres", "redis", "opa", "api", "console", "relay", "worker", "alerts", "investigator",
    "mcp-gateway", "audit",
)  # fmt: skip
PASSED_THROUGH = ("PATH", "HOME", "DOCKER_CONFIG", "XDG_RUNTIME_DIR", "DOCKER_HOST")
BUILD_SECONDS = 1200.0
REQUIRED = (
    "POSTGRES_PASSWORD",
    "HAWKXDR_OWNER_PASSWORD",
    "HAWKXDR_APP_PASSWORD",
    "HAWKXDR_RELAY_PASSWORD",
    "HAWKXDR_AUDIT_PASSWORD",
    "HAWKXDR_RETENTION_PASSWORD",
    "HAWKXDR_MASTER_KEY",
    "AUDIT_ANCHOR_KEY",
)
# Longer than the default 0.1 s, so a busy machine does not turn rules into engine errors.
OPA_TIMEOUT_SECONDS = "1.0"


def _environment() -> dict[str, str]:
    """Return the only variables the ``docker`` command inherits: none that configure the stack."""
    return {name: os.environ[name] for name in PASSED_THROUGH if name in os.environ}


def free_ports(count: int) -> list[int]:
    """Return ``count`` loopback ports nothing listens on now."""
    sockets = [socket.socket() for _ in range(count)]
    try:
        for item in sockets:
            item.bind(("127.0.0.1", 0))
        return [item.getsockname()[1] for item in sockets]
    finally:
        for item in sockets:
            item.close()


def override_text(api_port: int, console_port: int, gateway_port: int) -> str:
    """Return the Compose override: own images, own ports, and the settings an attack needs."""
    ports = {"api": (api_port, 8000), "console": (console_port, 8080),
             "mcp-gateway": (gateway_port, 8100)}  # fmt: skip
    environment = {
        "api": {"EXECUTOR_REQUIRE_DIFFERENT_OPERATOR": "true"},
        "alerts": {"ALERTS_ALLOW_INSECURE_DESTINATIONS": "true"},
        "mcp-gateway": {"MCP_ALLOW_INSECURE_UPSTREAMS": "true"},
        # Literal values: nothing on the host can point the investigator at a live model.
        "investigator": {"INVESTIGATOR_PROVIDER": "fake", "GROQ_API_KEY": ""},
    }
    lines = ["services:"]
    for service in (*APP_SERVICES, "console", "jaeger"):
        lines.append(f"  {service}:")
        if service == "console":
            lines.append(f"    image: {CONSOLE_IMAGE}")
        elif service != "jaeger":
            lines.append(f"    image: {API_IMAGE}")
        if service in ports:
            host, inside = ports[service]
            lines.append(f'    ports: !override ["127.0.0.1:{host}:{inside}"]')
        elif service == "jaeger":
            lines.append("    ports: !override []")
        if service in environment:
            lines.append("    environment:")
            lines += [f'      {name}: "{value}"' for name, value in environment[service].items()]
    return "\n".join(lines) + "\n"


def env_text() -> str:
    """Return a new environment file with secrets made for this run only."""
    values = {name: secrets.token_hex(32 if name.endswith("KEY") else 16) for name in REQUIRED}
    values |= {
        "OTEL_SDK_DISABLED": "true",
        "API_WORKERS": "2",
        "AUDIT_ANCHOR_INTERVAL_SECONDS": "3600",
        "OPA_TIMEOUT_SECONDS": OPA_TIMEOUT_SECONDS,
    }
    return "".join(f"{name}={value}\n" for name, value in values.items())


async def _existing(name: str) -> bool:
    """Return whether Docker already has containers or volumes of this project."""
    label = f"label=com.docker.compose.project={name}"
    for command in (["docker", "ps", "-aq"], ["docker", "volume", "ls", "-q"]):
        done = await run_command([*command, "--filter", label], env=_environment())
        if done.code != 0:
            raise CommandFailed("docker could not list what exists")
        if done.out.strip():
            return True
    return False


async def create(name: str = DEFAULT_NAME) -> Stack:
    """Build and start a new throwaway project and return its stack.

    If it cannot be started, whatever it created is removed again.
    """
    safety.require_throwaway(name)
    await require_local_daemon()
    if await _existing(name):
        raise safety.Refused(f"{name} already exists: run `hawkxdr-sim cleanup` first")
    STATE.mkdir(mode=0o700, exist_ok=True)
    env_file, override = STATE / f"{name}.env", STATE / f"{name}.override.yml"
    env_file.touch(mode=0o600)
    env_file.write_text(env_text())
    api_port, console_port, gateway_port = free_ports(3)
    override.write_text(override_text(api_port, console_port, gateway_port))
    compose = Compose(name, (COMPOSE_FILE, override), env_file, _environment())
    try:
        await compose(
            "up", "-d", "--build", "--wait", "--scale", "worker=1", *STARTED, timeout=BUILD_SECONDS
        )
        provider = await compose("exec", "-T", "investigator", "printenv", "INVESTIGATOR_PROVIDER")
        if provider.strip() != "fake":
            raise safety.Refused("the investigator is not using the fake provider")
    except BaseException:
        # Only from here on: a project that already existed was refused above and is left alone.
        await remove(name)
        raise
    return Stack(
        api_url=f"http://127.0.0.1:{api_port}",
        gateway_url=f"http://127.0.0.1:{gateway_port}",
        console_url=f"http://127.0.0.1:{console_port}",
        admin=compose_admin(compose),
        gateway_admin=compose_admin(compose, "mcp-gateway"),
        compose=compose,
        capabilities=frozenset(Capability),
    ).verified()


def _removal(name: str) -> Compose:
    """Return a handle that can remove the project even after a crash lost its files."""
    env = _environment() | {key: "unused" for key in REQUIRED}
    return Compose(name, (COMPOSE_FILE,), Path(os.devnull), env)


async def remove(name: str = DEFAULT_NAME) -> None:
    """Remove the project's containers, network and volumes, and this run's files."""
    safety.require_throwaway(name)
    await require_local_daemon()
    await _removal(name)(
        "--profile", "retention", "down", "-v", "--remove-orphans", timeout=BUILD_SECONDS
    )
    for suffix in (".env", ".override.yml"):
        (STATE / f"{name}{suffix}").unlink(missing_ok=True)
    if STATE.is_dir() and not any(STATE.iterdir()):
        STATE.rmdir()
