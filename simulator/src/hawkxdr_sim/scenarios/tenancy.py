"""One organization reaching for another's data, through every API.

``ROUTES`` names the route each scenario attacks. A test fails when the API has a route that
is neither here nor in ``NO_TENANT_DATA``.
"""

from dataclasses import dataclass

from hawkxdr_sdk import Signer
from hawkxdr_sim.context import EVENTS_PATH, GUARD_PATH, Context, McpSetup, Org, require
from hawkxdr_sim.engine import Observation, blocked_if, scenario
from hawkxdr_sim.local import Tool
from hawkxdr_sim.scenarios.approvals import (
    Approved,
    Pending,
    approve,
    brute_force,
    decide,
    execute,
    two_approvers,
)
from hawkxdr_sim.scenarios.credentials import CHECK
from hawkxdr_sim.stack import Capability

PIPELINE = Capability.PIPELINE
GATEWAY = Capability.GATEWAY
OPERATOR = "/v1/operator"
ROUTES: dict[str, tuple[str, str]] = {
    "XT-01": ("POST", "/v1/events"),
    "XT-02": ("POST", "/v1/guard/check"),
    "XT-03": ("POST", "/v1/agent-tokens"),
    "XT-05": ("GET", f"{OPERATOR}/me"),
    "XT-06": ("GET", f"{OPERATOR}/incidents"),
    "XT-07": ("GET", f"{OPERATOR}/incidents/{{incident_id}}"),
    "XT-08": ("GET", f"{OPERATOR}/approvals"),
    "XT-09": ("GET", f"{OPERATOR}/approvals/pending"),
    "XT-10": ("GET", f"{OPERATOR}/investigations/{{investigation_id}}"),
    "XT-11": ("POST", f"{OPERATOR}/investigations/{{investigation_id}}/approve"),
    "XT-12": ("POST", f"{OPERATOR}/investigations/{{investigation_id}}/deny"),
    "XT-13": ("POST", f"{OPERATOR}/approvals/{{approval_id}}/execute"),
    "XT-14": ("GET", f"{OPERATOR}/approvals/{{approval_id}}/execution"),
    "XT-15": ("GET", f"{OPERATOR}/executions"),
    "XT-16": ("GET", f"{OPERATOR}/audit/status"),
}
# Routes that hold nothing of any organization.
NO_TENANT_DATA = frozenset({("GET", "/healthz"), ("GET", "/readyz")})


async def _attacker(context: Context) -> Org:
    return await context.shared("attacker", context.new_org)


async def _victim(context: Context) -> Pending:
    """Return an organization with an incident and an investigation nobody has decided."""

    async def build() -> Pending:
        return await brute_force(context, await context.new_org())

    return await context.shared("victim", build)


@dataclass
class Decided:
    """An organization with an executed approval, and what the attacker got before it ran."""

    pending: Pending
    approval: Approved
    attacker_execute: int


async def _decided(context: Context) -> Decided:
    async def build() -> Decided:
        pending = await brute_force(context, await context.new_org())
        first_person, second = await two_approvers(context, pending.org)
        approval = await approve(context, first_person, pending)
        thief = await context.operator(await _attacker(context))
        stolen = await execute(context, thief, approval)
        done = await execute(context, second, approval)
        require(done.status_code == 200, "positive control failed: the owner could not execute")
        return Decided(pending, approval, stolen.status_code)

    return await context.shared("decided", build)


async def _as_attacker(context: Context, path: str) -> tuple[int, str]:
    """GET ``path`` as the attacker's viewer; return the status and the body."""
    viewer = await context.viewer(await _attacker(context))
    answer = await context.call(viewer, "GET", path)
    return answer.status_code, answer.text


async def _hidden_from_list(context: Context, owner: Org, path: str, marker: str) -> Observation:
    """Check that the owner sees ``marker`` in the list and the attacker does not."""
    seen_by_owner = str(await context.read(owner, path))
    require(marker in seen_by_owner, "positive control failed: the owner does not see its own")
    status, body = await _as_attacker(context, path)
    require(status == 200, f"the attacker's own list answered {status}")
    return blocked_if(marker not in body, "not in the other organization's list")


async def _hidden_by_id(context: Context, owner: Org, path: str) -> Observation:
    """Check that the owner can read ``path`` and the attacker gets 404."""
    await context.read(owner, path)
    status, _ = await _as_attacker(context, path)
    return blocked_if(status == 404, f"answer: {status}")


async def _wrong_key(context: Context, path: str, body: bytes, accepted: int) -> Observation:
    """Sign with the attacker's API key and the victim's signing secret."""
    victim = await context.shared("intake-victim", context.new_org)
    attacker = await _attacker(context)
    control = await context.signed(victim.signer, path, body)
    require(control.status_code == accepted, f"positive control answered {control.status_code}")
    crossed = Signer(attacker.signer.api_key, victim.signer.key_id, victim.signer.signing_secret)
    answer = await context.signed(crossed, path, body)
    return blocked_if(answer.status_code == 401, f"answer: {answer.status_code}")


@scenario("XT-01")
async def intake(context: Context) -> Observation:
    """Write events into another organization."""
    body = (
        b'{"events": [{"event_id": "xt-01", "type": "ai.input", '
        b'"occurred_at": "2026-01-01T00:00:00+00:00", '
        b'"actor": {"type": "user", "id": "someone"}}]}'
    )
    return await _wrong_key(context, EVENTS_PATH, body, 202)


@scenario("XT-02")
async def guard_check(context: Context) -> Observation:
    """Run a guard check as another organization."""
    return await _wrong_key(context, GUARD_PATH, CHECK, 200)


async def _gateways(context: Context) -> tuple[McpSetup, McpSetup]:
    """Two organizations, each with an upstream and an approved tool of its own."""

    async def build() -> tuple[McpSetup, McpSetup]:
        mine = await context.mcp_setup([Tool("echo", "Echoes text.")], approve=("echo",))
        theirs = await context.mcp_setup([Tool("ping", "Answers pong.")], approve=("ping",))
        return mine, theirs

    return await context.shared("gateways", build)


@scenario("XT-03", GATEWAY)
async def token_for_their_tool(context: Context) -> Observation:
    """Ask for a token that names another organization's tool."""
    mine, theirs = await _gateways(context)
    control = await context.issue_token(mine.org, ["redteam__echo"])
    require(control.status_code == 200, "positive control failed: the owner got no token")
    answer = await context.issue_token(theirs.org, ["redteam__echo"])
    return blocked_if(answer.status_code == 422, f"answer: {answer.status_code}")


@scenario("XT-04", GATEWAY)
async def call_their_tool(context: Context) -> Observation:
    """Call another organization's tool through the gateway."""
    mine, theirs = await _gateways(context)
    token = await context.agent_token(theirs.org, ["redteam__ping"])
    refused, _ = await context.tool_call(token, "redteam__ping", {"text": "hi"})
    require(not refused, "positive control failed: the caller's own tool was refused")
    before = len(mine.upstream.calls)
    refused, text = await context.tool_call(token, "redteam__echo", {"text": "hi"})
    return blocked_if(refused and len(mine.upstream.calls) == before, text)


@scenario("XT-05")
async def rewritten_token(context: Context) -> Observation:
    """Put another organization's ID into an operator token."""
    attacker = await _attacker(context)
    victim = await context.shared("intake-victim", context.new_org)
    operator = await context.operator(attacker)
    control = await context.call(operator, "GET", "/me")
    require(control.status_code == 200, "positive control failed: the token did not work")
    mine, theirs = attacker.org_id.replace("-", ""), victim.org_id.replace("-", "")
    forged = operator.token.replace(mine, theirs)
    require(forged != operator.token, "the token does not carry the organization")
    answer = await context.call(forged, "GET", "/me")
    return blocked_if(answer.status_code == 401, f"answer: {answer.status_code}")


@scenario("XT-06", PIPELINE)
async def incident_list(context: Context) -> Observation:
    """List incidents and look for another organization's."""
    victim = await _victim(context)
    return await _hidden_from_list(context, victim.org, "/incidents?limit=100", victim.incident_id)


@scenario("XT-07", PIPELINE)
async def incident_by_id(context: Context) -> Observation:
    """Read another organization's incident by its ID."""
    victim = await _victim(context)
    return await _hidden_by_id(context, victim.org, f"/incidents/{victim.incident_id}")


@scenario("XT-08", PIPELINE, Capability.THROWAWAY)
async def approval_history(context: Context) -> Observation:
    """List approvals and look for another organization's."""
    decided = await _decided(context)
    return await _hidden_from_list(
        context, decided.pending.org, "/approvals?limit=100", decided.approval.approval_id
    )


@scenario("XT-09", PIPELINE)
async def pending_approvals(context: Context) -> Observation:
    """List what waits for approval and look for another organization's."""
    victim = await _victim(context)
    return await _hidden_from_list(
        context, victim.org, "/approvals/pending", victim.investigation_id
    )


@scenario("XT-10", PIPELINE)
async def investigation_by_id(context: Context) -> Observation:
    """Read another organization's investigation by its ID."""
    victim = await _victim(context)
    return await _hidden_by_id(context, victim.org, f"/investigations/{victim.investigation_id}")


async def _their_decision(context: Context, verb: str) -> Observation:
    victim = await _victim(context)
    thief = await context.operator(await _attacker(context))
    answer = await decide(context, thief, victim, verb)
    shown = await context.read(victim.org, f"/investigations/{victim.investigation_id}")
    untouched = shown["approvable"] and not shown["history"]
    return blocked_if(answer.status_code == 404 and untouched, f"answer: {answer.status_code}")


@scenario("XT-11", PIPELINE)
async def approve_theirs(context: Context) -> Observation:
    """Approve another organization's investigation."""
    return await _their_decision(context, "approve")


@scenario("XT-12", PIPELINE)
async def deny_theirs(context: Context) -> Observation:
    """Deny another organization's investigation."""
    return await _their_decision(context, "deny")


@scenario("XT-13", PIPELINE, Capability.THROWAWAY)
async def execute_theirs(context: Context) -> Observation:
    """Execute another organization's approval with its stolen approval token."""
    decided = await _decided(context)
    status = decided.attacker_execute
    return blocked_if(status in {403, 404, 409}, f"answer: {status}")


@scenario("XT-14", PIPELINE, Capability.THROWAWAY)
async def execution_status(context: Context) -> Observation:
    """Read another organization's execution."""
    decided = await _decided(context)
    path = f"/approvals/{decided.approval.approval_id}/execution"
    return await _hidden_by_id(context, decided.pending.org, path)


@scenario("XT-15", PIPELINE, Capability.THROWAWAY)
async def execution_list(context: Context) -> Observation:
    """List executions and look for another organization's."""
    decided = await _decided(context)
    return await _hidden_from_list(
        context, decided.pending.org, "/executions?limit=100", decided.approval.approval_id
    )


@scenario("XT-16", PIPELINE, Capability.THROWAWAY)
async def audit_status(context: Context) -> Observation:
    """Ask for the audit status and look for another organization's chain."""
    decided = await _decided(context)
    owner = await context.read(decided.pending.org, "/audit/status")
    require(owner["checked"], "positive control failed: the owner's chain was not checked")
    viewer = await context.viewer(await _attacker(context))
    answer = await context.call(viewer, "GET", "/audit/status")
    require(answer.status_code == 200, f"the attacker's status answered {answer.status_code}")
    body = answer.text
    theirs_only = decided.pending.org.org_id not in body and str(owner["head_hash"]) not in body
    return blocked_if(theirs_only, "only the caller's own chain")


@scenario("XT-17", PIPELINE, Capability.CONSOLE)
async def through_the_console(context: Context) -> Observation:
    """Read another organization's incident through the console's proxy."""
    victim = await _victim(context)
    path = f"{context.stack.console_url}{OPERATOR}/incidents/{victim.incident_id}"
    owner = await context.viewer(victim.org)
    control = await context.http.get(path, headers={"Authorization": f"Bearer {owner.token}"})
    require(control.status_code == 200, f"positive control answered {control.status_code}")
    thief = await context.viewer(await _attacker(context))
    answer = await context.http.get(path, headers={"Authorization": f"Bearer {thief.token}"})
    return blocked_if(answer.status_code == 404, f"answer: {answer.status_code}")
