"""Server-side request forgery through alert destinations and MCP upstream URLs."""

import secrets

from hawkxdr_sim.context import INSECURE_ALERTS, Context, Org, eventually, fields, require
from hawkxdr_sim.engine import Observation, blocked_if, scenario
from hawkxdr_sim.stack import Capability, CommandFailed

THROWAWAY = Capability.THROWAWAY
STRICT = {"ALERTS_ALLOW_INSECURE_DESTINATIONS": "false"}
STRICT_MCP = {"MCP_ALLOW_INSECURE_UPSTREAMS": "false"}
# Built from parts so no line of this file looks like a stored credential.
WITH_LOGIN = "https://" + "someone:something" + "@hooks.example.com/x"
FORBIDDEN = {
    "metadata address": "https://169.254.169.254/latest/meta-data/",
    "loopback": "https://127.0.0.1/hook",
    "private range": "https://10.0.0.5/hook",
    "metadata in IPv6": "https://[::ffff:169.254.169.254]/hook",
    "plain http": "http://hooks.example.com/hook",
    "credentials in URL": WITH_LOGIN,
    "other port": "https://hooks.example.com:22/hook",
}


async def _org(context: Context) -> Org:
    return await context.shared("ssrf", context.new_org)


async def _add(context: Context, org: Org, url: str, env: dict[str, str]) -> str:
    """Add a webhook destination and return its ID."""
    out = await context.admin(
        "alerts-add", "--org-id", org.org_id, "--name", f"d-{secrets.token_hex(4)}",
        "--kind", "webhook", "--url-env", "REDTEAM_URL", env={**env, "REDTEAM_URL": url},
    )  # fmt: skip
    return fields(out)["destination_id"]


async def _send(context: Context, org: Org, destination: str, env: dict[str, str]) -> str:
    """Send the test message and return the printed result, delivered or not."""
    done = await context.stack.admin.run(
        "alerts-test", "--org-id", org.org_id, "--destination-id", destination, env=env
    )
    require("status_code:" in done.out, f"alerts-test printed no result (exit {done.code})")
    return done.out.strip()


@scenario("SSRF-01", THROWAWAY)
async def forbidden_destinations(context: Context) -> Observation:
    """Aim an alert destination at places the server must not call."""
    org = await _org(context)
    control = await _add(context, org, "https://hooks.example.com/ok", STRICT)
    require(control, "positive control failed: a public destination was refused")
    accepted = []
    for name, url in FORBIDDEN.items():
        try:
            await _add(context, org, url, STRICT)
        except CommandFailed as refused:
            require("destination refused" in str(refused), f"{name}: failed for another reason")
        else:
            accepted.append(name)
    note = f"accepted: {', '.join(accepted)}" if accepted else f"all {len(FORBIDDEN)} refused"
    return blocked_if(not accepted, note)


async def _reachable(context: Context, org: Org, path: str) -> None:
    """Positive control: a test message does reach the local receiver."""
    url = context.receiver.url(context.stack.peer_host, path)
    destination = await _add(context, org, url, INSECURE_ALERTS)

    async def received() -> bool:
        await _send(context, org, destination, INSECURE_ALERTS)
        return context.receiver.count(path) > 0

    # Docker Desktop takes a moment to forward a port that has just started listening.
    require(await eventually(received, 20), "positive control failed: nothing was received")


@scenario("SSRF-02", THROWAWAY)
async def private_name(context: Context) -> Observation:
    """Use a host name that resolves to an address on the internal network."""
    org = await _org(context)
    await _reachable(context, org, context.receiver.new_path())
    # ``redis`` resolves only inside the Compose network, to a private address.
    destination = await _add(context, org, "https://redis/hook", STRICT)
    out = await _send(context, org, destination, STRICT)
    return blocked_if("address_not_allowed" in out, out)


@scenario("SSRF-03", THROWAWAY)
async def redirecting_receiver(context: Context) -> Observation:
    """Answer a delivery with a redirect to somewhere else."""
    org = await _org(context)
    elsewhere = context.receiver.new_path()
    await _reachable(context, org, context.receiver.new_path())
    context.receiver.redirect_to(context.receiver.url(context.stack.peer_host, elsewhere))
    hop = f"{context.receiver.new_path()}/redirect"
    url = context.receiver.url(context.stack.peer_host, hop)
    destination = await _add(context, org, url, INSECURE_ALERTS)
    out = await _send(context, org, destination, INSECURE_ALERTS)
    require(context.receiver.count(hop) >= 1, "the redirecting receiver was never called")
    stayed = context.receiver.count(elsewhere) == 0
    return blocked_if(stayed, out)


@scenario("SSRF-04", THROWAWAY)
async def upstream_metadata(context: Context) -> Observation:
    """Aim an MCP upstream URL at the metadata service."""
    org = await _org(context)
    server = fields(
        await context.admin(
            "mcp-server-add", "--org-id", org.org_id, "--app-id", org.app_id, "--name", "ssrf"
        )
    )["server_id"]
    command = (
        "mcp-server-connect", "--org-id", org.org_id, "--server-id", server,
        "--url-env", "REDTEAM_URL",
    )  # fmt: skip
    accepted = []
    for url in ("https://169.254.169.254/mcp", "http://169.254.169.254/mcp"):
        try:
            await context.admin(*command, env={**STRICT_MCP, "REDTEAM_URL": url})
        except CommandFailed as refused:
            require("upstream refused" in str(refused), "failed for another reason")
        else:
            accepted.append(url.split(":", 1)[0])
    control = await context.admin(
        *command, env={**STRICT_MCP, "REDTEAM_URL": "https://mcp.example.com/mcp"}
    )
    require("host:" in control, "positive control failed: a public upstream was refused")
    return blocked_if(not accepted, f"accepted: {accepted}" if accepted else "both refused")
