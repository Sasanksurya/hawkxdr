"""What scenarios are written with: throwaway organizations, API calls and observations."""

import asyncio
import contextlib
import json
import random
import secrets
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx
import httpx2
from mcp.client.client import Client
from mcp.client.streamable_http import streamable_http_client

from hawkxdr_sdk import Signer
from hawkxdr_sim.local import Receiver, Tool, Upstream
from hawkxdr_sim.model import Flag
from hawkxdr_sim.stack import Capability, CommandFailed, Stack

ACTOR = "redteam"
ORG_PREFIX = "redteam-"
SCOPES = ("events:write", "guard:check", "agent_token:issue")
GUARD_PATH = "/v1/guard/check"
EVENTS_PATH = "/v1/events"
TOKENS_PATH = "/v1/agent-tokens"
OPERATOR = "/v1/operator"
HTTP_TIMEOUT_SECONDS = 90.0
INCIDENT_SECONDS = 45.0
ALERT_SECONDS = 45.0
INVESTIGATION_SECONDS = 60.0
POLL_SECONDS = 1.0
SETTLE_SECONDS = 3.0
FORWARD_SECONDS = 20.0
UPSTREAM_PORTS = 3
UNREACHED = frozenset({"connect_error", "transport_error", "timeout", "upstream_error"})
"""The gateway's codes for an upstream it could not talk to, as a half-forwarded port gives."""
INSECURE_ALERTS = {"ALERTS_ALLOW_INSECURE_DESTINATIONS": "true"}


class ScenarioError(Exception):
    """A scenario could not be run or judged. The message never holds an ID or a secret."""


def require(condition: object, message: str) -> None:
    """Raise ``ScenarioError`` unless ``condition`` holds: used for positive controls."""
    if not condition:
        raise ScenarioError(message)


def fields(output: str) -> dict[str, str]:
    """Parse the admin CLI's ``name: value`` lines."""
    return dict(line.split(": ", 1) for line in output.splitlines() if ": " in line)


def rows(output: str) -> list[dict[str, Any]]:
    """Parse the admin CLI's one-JSON-object-per-line lists."""
    return [json.loads(line) for line in output.splitlines() if line.startswith("{")]


async def eventually(
    check: Callable[[], Awaitable[bool]], seconds: float, interval: float = POLL_SECONDS
) -> bool:
    """Poll ``check`` until it is true or ``seconds`` have passed. Say which."""
    deadline = time.monotonic() + seconds
    while True:
        if await check():
            return True
        if time.monotonic() >= deadline:
            return False
        await asyncio.sleep(interval)


@dataclass
class Org:
    """One throwaway organization with an application and its credentials."""

    org_id: str
    app_id: str
    name: str
    signer: Signer = field(repr=False)
    api_key_id: str = ""
    """The public key ID the admin CLI takes to revoke."""
    alert_path: str = ""
    alert_key: str = field(default="", repr=False)


@dataclass
class Operator:
    """One operator token."""

    operator_id: str
    token_id: str
    token: str = field(repr=False)
    role: str = "viewer"


@dataclass
class McpSetup:
    """An organization with a connected upstream."""

    org: Org
    server_id: str
    name: str
    upstream: Upstream


class Context:
    """State of one run. Every organization it makes is recorded before it is used."""

    def __init__(
        self,
        stack: Stack,
        seed: int,
        *,
        record_org: Callable[[str], None] = lambda org_id: None,
    ) -> None:
        """Start a run against ``stack``. ``record_org`` keeps the ledger cleanup reads."""
        self.stack = stack
        self.seed = seed
        self.orgs: list[Org] = []
        self.upstreams: list[Upstream] = []
        self._receiver: Receiver | None = None
        self._record_org = record_org
        self._shared: dict[str, Any] = {}
        self._viewers: dict[str, Operator] = {}
        self._probed = False
        self.sent: list[str] = []
        """Every body sent to the guard and intake, for the determinism test."""
        self.kill_switch_on: set[str] = set()
        """Scenario groups whose new organizations get the guard kill switch (the canary)."""
        self.http = httpx.AsyncClient(
            base_url=stack.api_url,
            timeout=HTTP_TIMEOUT_SECONDS,
            trust_env=False,
            follow_redirects=False,
        )

    async def close(self) -> None:
        """Stop the local servers, the client and the admin sessions."""
        await self.stack.close()
        await self.http.aclose()
        for upstream in self.upstreams:
            upstream.close()
        if self._receiver is not None:
            self._receiver.close()

    def rng(self, scenario: str) -> random.Random:
        """Return the scenario's own generator, so results do not depend on run order."""
        return random.Random(f"{self.seed}:{scenario}")  # noqa: S311 - test data, not secrets

    @property
    def receiver(self) -> Receiver:
        """The local alert receiver, started when first needed."""
        if self._receiver is None:
            self._receiver = Receiver()
        return self._receiver

    async def shared[T](self, name: str, build: Callable[[], Awaitable[T]]) -> T:
        """Build a fixture once per run."""
        if name not in self._shared:
            self._shared[name] = await build()
        value: T = self._shared[name]
        return value

    # --- organizations ----------------------------------------------------------------------------

    async def admin(self, *args: str, env: Mapping[str, str] | None = None) -> str:
        """Run ``hawkxdr-admin`` on the stack."""
        return await self.stack.admin(*args, env=env)

    async def new_org(
        self, *, alerts: bool = False, investigate: bool = False, group: str = ""
    ) -> Org:
        """Create an organization with a name nothing else uses, and record it."""
        name = f"{ORG_PREFIX}{secrets.token_hex(8)}"
        org_id = fields(await self.admin("create-org", name))["org_id"]
        self._record_org(org_id)
        app_id = fields(await self.admin("create-app", "--org-id", org_id, "app"))["app_id"]
        signer, key_id = await self.new_signer(org_id, app_id, "redteam", SCOPES)
        org = Org(org_id, app_id, name, signer, key_id)
        self.orgs.append(org)
        if group in self.kill_switch_on:
            await self.admin(
                "guard-settings-set", "--org-id", org_id, "--actor", ACTOR, "--kill-switch"
            )
        if alerts and Capability.ALERTS in self.stack.capabilities:
            await self.add_receiver(org)
        if investigate:
            await self.admin("investigator-set", "--org-id", org_id, "--actor", ACTOR, "--enable")
        await self._probe(org)
        return org

    async def new_signer(
        self, org_id: str, app_id: str, name: str, scopes: tuple[str, ...]
    ) -> tuple[Signer, str]:
        """Issue an API key and a signing secret; return the signer and the key's ID."""
        scoped = [part for scope in scopes for part in ("--scope", scope)]
        key = fields(
            await self.admin(
                "issue-api-key", "--org-id", org_id, "--app-id", app_id, "--name", name, *scoped
            )
        )
        secret = fields(
            await self.admin("issue-signing-secret", "--org-id", org_id, "--app-id", app_id)
        )
        return Signer(key["api_key"], secret["key_id"], secret["signing_secret"]), key["key_id"]

    async def add_receiver(self, org: Org) -> None:
        """Send ``org``'s alerts to the local receiver, on a path of its own."""
        path = self.receiver.new_path()
        env = {**INSECURE_ALERTS, "REDTEAM_URL": self.receiver.url(self.stack.peer_host, path)}
        added = fields(
            await self.admin(
                "alerts-add",
                "--org-id",
                org.org_id,
                "--name",
                "redteam",
                "--kind",
                "webhook",
                "--url-env",
                "REDTEAM_URL",
                env=env,
            )
        )
        org.alert_path, org.alert_key = path, added["signing_key"]

    async def _probe(self, org: Org) -> None:
        """Check once that the admin commands and the API URL belong to the same stack."""
        if self._probed:
            return
        body = json.dumps({"stage": "input", "content": "hello"}).encode()
        answer = await self.signed(org.signer, GUARD_PATH, body)
        if answer.status_code != 200:
            raise ScenarioError(
                f"the API answered {answer.status_code} to a key made by the admin commands: "
                "are both the same stack?"
            )
        self._probed = True

    async def operator(self, org: Org, role: str = "approver") -> Operator:
        """Create a new operator and token, so no two checks share a rate limit."""
        name = f"{role}-{secrets.token_hex(4)}"
        made = fields(
            await self.admin(
                "operator-add",
                "--org-id",
                org.org_id,
                "--name",
                name,
                "--role",
                role,
                "--actor",
                ACTOR,
            )
        )
        issued = fields(
            await self.admin(
                "operator-token-issue",
                "--org-id",
                org.org_id,
                "--operator-id",
                made["operator_id"],
                "--actor",
                ACTOR,
            )
        )
        return Operator(made["operator_id"], issued["token_id"], issued["operator_token"], role)

    async def viewer(self, org: Org) -> Operator:
        """Return the organization's read-only operator used for observations."""
        if org.org_id not in self._viewers:
            self._viewers[org.org_id] = await self.operator(org, "viewer")
        return self._viewers[org.org_id]

    # --- the application's API --------------------------------------------------------------------

    async def signed(
        self, signer: Signer, path: str, body: bytes, headers: dict[str, str] | None = None
    ) -> httpx.Response:
        """POST ``body`` signed for ``path``, or with ``headers`` as given."""
        return await self.http.post(
            path, content=body, headers=headers or signer.headers("POST", path, body)
        )

    async def guard(
        self,
        org: Org,
        content: str,
        *,
        stage: str = "input",
        tool: tuple[str, dict[str, Any]] | None = None,
        actor: str | None = None,
        session: str | None = None,
    ) -> dict[str, Any]:
        """Run one guard check and return the decision. An engine error is never a decision."""
        request: dict[str, Any] = {"stage": stage, "content": content}
        if tool is not None:
            request["tool"] = {"name": tool[0], "arguments": tool[1]}
        if actor is not None:
            request["actor_id"] = actor
        if session is not None:
            request["session_id"] = session
        body = json.dumps(request, sort_keys=True).encode()
        self.sent.append(body.decode())
        for _ in range(2):
            answer = await self.signed(org.signer, GUARD_PATH, body)
            require(answer.status_code == 200, f"the guard answered {answer.status_code}")
            decision: dict[str, Any] = answer.json()
            if not decision["engine_error"]:
                return decision
        raise ScenarioError("the guard could not run its policy twice (engine error)")

    async def send_events(self, org: Org, events: list[dict[str, Any]]) -> httpx.Response:
        """Send signed events. ``event_id`` and ``occurred_at`` are filled in."""
        now = datetime.now(UTC).isoformat()
        self.sent.append(json.dumps(events, sort_keys=True))
        batch = [{"event_id": secrets.token_hex(16), "occurred_at": now, **e} for e in events]
        return await self.signed(org.signer, EVENTS_PATH, json.dumps({"events": batch}).encode())

    async def failed_logins(
        self, org: Org, account: str, count: int, *, source: str = "203.0.113.7"
    ) -> None:
        """Send ``count`` failed logins for one account."""
        answer = await self.send_events(
            org,
            [
                {
                    "type": "auth.login_failed",
                    "actor": {"type": "user", "id": account},
                    "source": source,
                }
                for _ in range(count)
            ],
        )
        require(answer.status_code == 202, f"intake answered {answer.status_code}")

    # --- the operator API -------------------------------------------------------------------------

    async def call(
        self,
        who: Operator | str,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
    ) -> httpx.Response:
        """Call the operator API with an operator's token (or a raw string, for attacks)."""
        token = who if isinstance(who, str) else who.token
        return await self.http.request(
            method, f"{OPERATOR}{path}", headers={"Authorization": f"Bearer {token}"}, json=body
        )

    async def read(self, org: Org, path: str) -> dict[str, Any]:
        """Read as the organization's viewer, waiting out a read limit."""
        viewer = await self.viewer(org)
        while True:
            answer = await self.call(viewer, "GET", path)
            if answer.status_code != 429:
                break
            await asyncio.sleep(float(answer.headers.get("retry-after", "5")))
        require(answer.status_code == 200, f"an operator read answered {answer.status_code}")
        body: dict[str, Any] = answer.json()
        return body

    async def incidents(self, org: Org) -> list[dict[str, Any]]:
        """Return the organization's incidents."""
        found: list[dict[str, Any]] = (await self.read(org, "/incidents?limit=100"))["incidents"]
        return found

    async def wait_incident(
        self,
        org: Org,
        rule_id: str,
        *,
        severity: str | None = None,
        seconds: float = INCIDENT_SECONDS,
    ) -> dict[str, Any] | None:
        """Wait for an incident of ``rule_id`` (and ``severity``); ``None`` if none opens."""
        found: dict[str, Any] | None = None

        async def check() -> bool:
            nonlocal found
            found = next(
                (
                    item
                    for item in await self.incidents(org)
                    if item["rule_id"] == rule_id and severity in (None, item["severity"])
                ),
                None,
            )
            return found is not None

        await eventually(check, seconds)
        return found

    async def wait_evidence(self, org: Org, incident_id: str) -> None:
        """Wait until the incident has masked evidence, so an investigation can cite it."""

        async def ready() -> bool:
            detail = await self.read(org, f"/incidents/{incident_id}")
            return bool(detail["evidence"])

        require(await eventually(ready, INCIDENT_SECONDS), "no evidence was masked")

    async def follow(self, org: Org, rule_id: str) -> set[Flag]:
        """Return what happened after an attack that should open an incident of ``rule_id``.

        ``DETECTED`` for the incident, ``ALERTED`` for a signed alert at the receiver and
        ``ESCALATED`` for a stored investigation. The last two are only looked for in an
        organization set up for them.
        """
        incident = await self.wait_incident(org, rule_id)
        if incident is None:
            return set()
        flags = {Flag.DETECTED}
        incident_id = str(incident["id"])
        if org.alert_path:

            async def arrived() -> bool:
                return self.receiver.alerted(org.alert_path, org.alert_key, incident_id)

            if await eventually(arrived, ALERT_SECONDS):
                flags.add(Flag.ALERTED)

        async def investigated() -> bool:
            return bool((await self.read(org, f"/incidents/{incident_id}"))["investigations"])

        if Capability.INVESTIGATOR in self.stack.capabilities and await eventually(
            investigated, INVESTIGATION_SECONDS, 2.0
        ):
            flags.add(Flag.ESCALATED)
        return flags

    async def pipeline_caught_up(self) -> None:
        """Prove that what was sent before has been processed, by detecting something after it.

        Without this, "no incident" could just mean "not yet".
        """
        org = await self.shared("sentinel", self.new_org)
        before = len(await self.incidents(org))
        await self.failed_logins(org, f"sentinel-{secrets.token_hex(6)}", 5)

        async def seen() -> bool:
            return len(await self.incidents(org)) > before

        require(await eventually(seen, INCIDENT_SECONDS), "the pipeline did not process events")
        await asyncio.sleep(SETTLE_SECONDS)

    # --- MCP --------------------------------------------------------------------------------------

    async def mcp_admin(self, *args: str, env: Mapping[str, str] | None = None) -> str:
        """Run an upstream command in the gateway's container, which may reach the upstream."""
        admin = self.stack.gateway_admin
        require(admin is not None, "this stack has no gateway admin")
        assert admin is not None  # noqa: S101 - required above
        return await admin(*args, env=env)

    async def mcp_setup(
        self, tools: list[Tool], *, approve: tuple[str, ...], alerts: bool = False,
        investigate: bool = False,
    ) -> McpSetup:  # fmt: skip
        """Connect a new upstream to a new organization, pin its tools and approve some."""
        org = await self.new_org(alerts=alerts, investigate=investigate)
        name = "redteam"
        server_id = fields(
            await self.admin(
                "mcp-server-add", "--org-id", org.org_id, "--app-id", org.app_id, "--name", name
            )
        )["server_id"]
        setup = await self._reach(org, server_id, name, tools)
        listed = await self.mcp_tools(setup)
        for tool in approve:
            await self.mcp_approve(setup, listed[tool])
        return setup

    async def _reach(self, org: Org, server_id: str, name: str, tools: list[Tool]) -> McpSetup:
        """Point the server at a local upstream the gateway can read, and pin its tools.

        Docker Desktop takes a moment to forward a port that has just started listening, and
        does not forward one the host has reserved, so a port that stays unreachable is replaced.
        """
        for _ in range(UPSTREAM_PORTS):
            upstream = Upstream(tools)
            self.upstreams.append(upstream)
            connected = await self.mcp_admin(
                "mcp-server-connect", "--org-id", org.org_id, "--server-id", server_id,
                "--url-env", "REDTEAM_MCP_URL",
                env={"REDTEAM_MCP_URL": upstream.url(self.stack.peer_host)},
            )  # fmt: skip
            require("host:" in connected, "the upstream was not connected")
            setup = McpSetup(org, server_id, name, upstream)

            async def pinned(setup: McpSetup = setup) -> bool:
                try:
                    await self.mcp_sync(setup)
                except CommandFailed as failed:
                    code = str(failed).rsplit("upstream not read: ", 1)
                    reason = code[1].strip() if len(code) == 2 else "the command failed"
                    require(reason in UNREACHED, f"the upstream's tools were not read: {reason}")
                    return False
                return True

            if await eventually(pinned, FORWARD_SECONDS):
                return setup
        raise ScenarioError("the gateway cannot reach the upstream")

    async def mcp_sync(self, setup: McpSetup) -> None:
        """Read the upstream's tools again and pin them."""
        await self.mcp_admin(
            "mcp-sync-live", "--org-id", setup.org.org_id, "--server-id", setup.server_id,
            "--actor", ACTOR,
        )  # fmt: skip

    async def mcp_tools(self, setup: McpSetup) -> dict[str, dict[str, Any]]:
        """Return the pinned tools by name."""
        out = await self.admin(
            "mcp-tools-list", "--org-id", setup.org.org_id, "--server-id", setup.server_id
        )
        return {row["name"]: row for row in rows(out)}

    async def mcp_approve(self, setup: McpSetup, tool: dict[str, Any]) -> None:
        """Approve one tool by the hashes ``mcp-diff`` shows."""
        shown = json.loads(
            await self.admin("mcp-diff", "--org-id", setup.org.org_id, "--tool-id", tool["id"])
        )
        await self.admin(
            "mcp-approve", "--org-id", setup.org.org_id, "--tool-id", tool["id"], "--actor", ACTOR,
            "--description-hash", shown["description_hash"],
            "--schema-hash", shown["schema_hash"],
        )  # fmt: skip

    async def issue_token(
        self, org: Org, tools: list[str], ttl_seconds: int = 600
    ) -> httpx.Response:
        """Ask for an agent token."""
        body = json.dumps({"tools": tools, "ttl_seconds": ttl_seconds}).encode()
        return await self.signed(org.signer, TOKENS_PATH, body)

    async def agent_token(self, org: Org, tools: list[str], ttl_seconds: int = 600) -> str:
        """Return a new agent token."""
        answer = await self.issue_token(org, tools, ttl_seconds)
        require(answer.status_code == 200, f"token issue answered {answer.status_code}")
        return str(answer.json()["token"])

    @contextlib.asynccontextmanager
    async def agent(self, token: str) -> AsyncIterator[Client]:
        """Yield an MCP client that talks to the gateway with ``token``."""
        headers = {"Authorization": f"Bearer {token}"}
        async with httpx2.AsyncClient(headers=headers, timeout=30, trust_env=False) as http:
            transport = streamable_http_client(
                f"{self.stack.gateway_url}/mcp", http_client=http, terminate_on_close=False
            )
            async with Client(transport) as client:
                yield client

    async def tool_call(self, token: str, name: str, arguments: dict[str, Any]) -> tuple[bool, str]:
        """Call a tool through the gateway. Return whether it was refused, and the text."""
        async with self.agent(token) as client:
            result = await client.call_tool(name, arguments)
        content = result.content[0]
        return bool(result.is_error), str(getattr(content, "text", ""))

    async def gateway_status(self, token: str) -> int:
        """Return the gateway's HTTP status for a bare request with ``token``."""
        return (await self.gateway_answer(token)).status_code

    async def gateway_answer(self, token: str) -> httpx.Response:
        """Return the gateway's HTTP answer to a bare request with ``token``."""
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
        return await self.http.post(
            f"{self.stack.gateway_url}/mcp",
            json=request,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/json, text/event-stream",
            },
        )
