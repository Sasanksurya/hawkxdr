"""The HawkXDR stack under attack: its addresses and the ways an operator can act on it."""

import asyncio
import json
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from hawkxdr_sim import safety

ROOT = Path(__file__).resolve().parents[3]
COMPOSE_FILE = ROOT / "deploy" / "docker-compose.yml"
COMMAND_TIMEOUT_SECONDS = 120.0
ERROR_TAIL = 300


class CommandFailed(Exception):
    """A command exited non-zero. The message holds only the end of its stderr."""


@dataclass(frozen=True, slots=True)
class Completed:
    """A finished command. ``out`` may hold secrets and is never logged."""

    code: int
    out: str
    err: str


class Capability(StrEnum):
    """What a stack can be asked to do. A scenario names what it needs."""

    PIPELINE = "pipeline"
    """Relay and workers are running, so events and decisions become incidents."""
    ALERTS = "alerts"
    INVESTIGATOR = "investigator"
    GATEWAY = "gateway"
    CONSOLE = "console"
    THROWAWAY = "throwaway"
    """The stack may be edited as superuser, have scripts run in it and be removed."""


async def run_command(
    command: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
    data: str | None = None,
    timeout: float = COMMAND_TIMEOUT_SECONDS,  # noqa: ASYNC109 - applied to the subprocess
) -> Completed:
    """Run ``command`` without a shell and return what it did."""
    process = await asyncio.create_subprocess_exec(
        *command,
        env=None if env is None else dict(env),
        stdin=asyncio.subprocess.PIPE if data is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        async with asyncio.timeout(timeout):
            out, err = await process.communicate(None if data is None else data.encode())
    except TimeoutError:
        process.kill()
        await process.wait()
        raise CommandFailed("a command did not finish in time") from None
    return Completed(
        process.returncode or 0, out.decode(errors="replace"), err.decode(errors="replace")
    )


def _checked(done: Completed, what: str) -> str:
    if done.code != 0:
        lines = done.err.strip().splitlines()
        raise CommandFailed(f"{what} failed: {' '.join(lines[-2:])[-ERROR_TAIL:]}")
    return done.out


# Runs where the admin CLI is installed. Importing the CLI costs seconds, so one process imports
# it once and then runs one command per line of standard input. Values that must not show in a
# process listing arrive in ``env``, on standard input.
ADMIN_SERVER = """
import json, sys, traceback
from typer.testing import CliRunner
from hawkxdr.tenants.cli import app
reply, runner = sys.stdout, CliRunner()
for line in sys.stdin:
    request = json.loads(line)
    result = runner.invoke(app, request["args"], env=request["env"])
    err = result.stderr
    if result.exception is not None and not isinstance(result.exception, SystemExit):
        err += "".join(traceback.format_exception(result.exception))
    reply.write(json.dumps({"code": result.exit_code, "out": result.stdout, "err": err}) + "\\n")
    reply.flush()
"""
ADMIN_LINE_LIMIT = 16 * 1024 * 1024


class Admin:
    """Runs ``hawkxdr-admin`` against the stack's database, one command at a time."""

    def __init__(self, command: Sequence[str], env: Mapping[str, str] | None = None) -> None:
        """Use ``command``, which must run ``ADMIN_SERVER``. It starts on first use."""
        self._command = list(command)
        self._env = None if env is None else dict(env)
        self._process: asyncio.subprocess.Process | None = None
        self._lock = asyncio.Lock()

    async def run(self, *args: str, env: Mapping[str, str] | None = None) -> Completed:
        """Run one admin command, whatever its exit code."""
        request = json.dumps({"args": list(args), "env": dict(env or {})}) + "\n"
        async with self._lock:
            process = self._process or await self._start()
            assert process.stdin is not None  # noqa: S101 - made with a pipe
            assert process.stdout is not None  # noqa: S101 - made with a pipe
            try:
                async with asyncio.timeout(COMMAND_TIMEOUT_SECONDS):
                    process.stdin.write(request.encode())
                    await process.stdin.drain()
                    line = await process.stdout.readline()
            except (TimeoutError, ConnectionError):
                line = b""
            if not line:
                await self._stop()
                raise CommandFailed(f"the admin session ended during {args[0]}")
        answer = json.loads(line)
        return Completed(answer["code"], answer["out"], answer["err"])

    async def __call__(self, *args: str, env: Mapping[str, str] | None = None) -> str:
        """Run one admin command and return its output, raising if it failed."""
        return _checked(await self.run(*args, env=env), f"hawkxdr-admin {args[0]}")

    async def close(self) -> None:
        """End the session."""
        async with self._lock:
            await self._stop()

    async def _start(self) -> asyncio.subprocess.Process:
        self._process = await asyncio.create_subprocess_exec(
            *self._command,
            env=self._env,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.DEVNULL,
            limit=ADMIN_LINE_LIMIT,
        )
        return self._process

    async def _stop(self) -> None:
        process, self._process = self._process, None
        if process is None:
            return
        if process.stdin is not None:
            process.stdin.close()
        try:
            async with asyncio.timeout(15):
                await process.wait()
        except TimeoutError:
            process.kill()
            await process.wait()


@dataclass(frozen=True)
class Compose:
    """One Compose project. Anything that could change a stack needs a throwaway project name."""

    project: str | None = None
    """``None`` is the default stack, which can only be looked at and run inside."""
    files: tuple[Path, ...] = (COMPOSE_FILE,)
    env_file: Path | None = None
    env: Mapping[str, str] | None = field(default=None, repr=False)
    """The whole environment of the ``docker`` process; ``None`` passes this process's own."""

    def command(self, *args: str) -> list[str]:
        """Return the full command line for ``args``, refusing what this project may not do."""
        safety.require_compose_allowed(self.project, args)
        command = ["docker", "compose"]
        if self.project is not None:
            command += ["-p", self.project]
        if self.env_file is not None:
            command += ["--env-file", str(self.env_file)]
        for file in self.files:
            command += ["-f", str(file)]
        return [*command, *args]

    async def run(
        self,
        *args: str,
        data: str | None = None,
        timeout: float = COMMAND_TIMEOUT_SECONDS,  # noqa: ASYNC109
    ) -> Completed:
        """Run a Compose command and return it, whatever its exit code."""
        return await run_command(self.command(*args), env=self.env, data=data, timeout=timeout)

    async def __call__(
        self,
        *args: str,
        data: str | None = None,
        timeout: float = COMMAND_TIMEOUT_SECONDS,  # noqa: ASYNC109
    ) -> str:
        """Run a Compose command and return its standard output, raising if it failed."""
        done = await self.run(*args, data=data, timeout=timeout)
        return _checked(done, f"docker compose {args[0]}")

    async def superuser(self, sql: str) -> str:
        """Run SQL as the database superuser. Throwaway projects only."""
        safety.require_throwaway(self.project)
        out = await self(
            "exec", "-T", "postgres", "psql", "-U", "postgres", "-d", "hawkxdr",
            "-qtAX", "-v", "ON_ERROR_STOP=1", data=sql,
        )  # fmt: skip
        return out.strip()

    async def psql_as(self, role: str, sql: str) -> str:
        """Run SQL as a service role and return what it said, errors included."""
        safety.require_throwaway(self.project)
        done = await self.run(
            "exec", "-T", "postgres", "psql", "-U", role, "-d", "hawkxdr",
            "-qtAX", "-v", "ON_ERROR_STOP=1", data=sql,
        )  # fmt: skip
        return done.out + done.err


def compose_admin(compose: Compose, service: str = "api") -> Admin:
    """``hawkxdr-admin`` inside one of the stack's containers."""
    command = compose.command("exec", "-T", service, "python", "-u", "-c", ADMIN_SERVER)
    return Admin(command, compose.env)


@dataclass(frozen=True)
class Stack:
    """Addresses of one HawkXDR stack and the tools to set it up."""

    api_url: str
    admin: Admin
    capabilities: frozenset[Capability] = frozenset()
    gateway_url: str = ""
    console_url: str = ""
    compose: Compose | None = None
    gateway_admin: Admin | None = None
    """The CLI in the gateway's container, which may reach the hosts upstreams run on."""
    peer_host: str = "host.docker.internal"
    """The name the containers use for this machine, where the receiver and upstream listen."""

    async def close(self) -> None:
        """End the admin sessions."""
        for admin in (self.admin, self.gateway_admin):
            if admin is not None:
                await admin.close()

    def verified(self, *, allow_non_loopback: bool = False) -> "Stack":
        """Return this stack if every address the simulator will call is loopback."""
        for url in (self.api_url, self.gateway_url, self.console_url):
            if url:
                safety.require_loopback(url, allow_non_loopback=allow_non_loopback)
        return self


async def docker_host() -> str:
    """Return the address of the Docker daemon the ``docker`` command would use."""
    named = os.environ.get("DOCKER_HOST")
    if named:
        return named
    done = await run_command(
        ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"]
    )
    return _checked(done, "docker context inspect").strip()


async def require_local_daemon() -> None:
    """Refuse to go on if ``docker`` talks to another machine."""
    safety.require_local_docker(await docker_host())
