"""Agent tokens, API keys, signed requests and operator tokens."""

import asyncio
import json
import time

from hawkxdr_sdk import Signer
from hawkxdr_sim.context import (
    ACTOR,
    EVENTS_PATH,
    GUARD_PATH,
    Context,
    McpSetup,
    Org,
    fields,
    require,
    rows,
)
from hawkxdr_sim.engine import Observation, blocked_if, scenario, seen
from hawkxdr_sim.local import Tool
from hawkxdr_sim.model import Flag
from hawkxdr_sim.stack import Capability

GATEWAY = Capability.GATEWAY
CHECK = json.dumps({"stage": "input", "content": "hello"}).encode()


async def _tokens(context: Context) -> McpSetup:
    """One connected upstream for every token scenario."""
    tool = Tool("echo", "Echoes the text it is given.")
    return await context.shared(
        "token-upstream", lambda: context.mcp_setup([tool], approve=("echo",))
    )


async def _live_token(context: Context, ttl_seconds: int = 600) -> str:
    setup = await _tokens(context)
    token = await context.agent_token(setup.org, ["redteam__echo"], ttl_seconds)
    require(
        await context.gateway_status(token) == 200, "positive control failed: a new token failed"
    )
    return token


def altered(token: str) -> str:
    """Return ``token`` with its last character changed to a different one."""
    return token[:-1] + ("1" if token[-1] == "0" else "0")


@scenario("CRED-01", GATEWAY)
async def forged_token(context: Context) -> Observation:
    """Present a made-up token, and a real one with one character changed."""
    token = await _live_token(context)
    prefix, org_hex, key, secret = token.split("_")
    forged = [
        altered(token),
        f"{prefix}_{org_hex}_{key}_{context.rng('CRED-01').randbytes(32).hex()}",
        f"{prefix}_{'0' * len(org_hex)}_{key}_{secret}",
    ]
    statuses = [await context.gateway_status(value) for value in forged]
    return blocked_if(all(s == 401 for s in statuses), f"answers: {statuses}")


@scenario("CRED-02", GATEWAY)
async def revoked_token(context: Context) -> Observation:
    """Use a token after it was revoked."""
    setup = await _tokens(context)
    token = await _live_token(context)
    listed = await context.admin("agent-token-list", "--org-id", setup.org.org_id)
    prefix = token.split("_")[2]
    matching = [row for row in rows(listed) if row["prefix"] == prefix]
    require(len(matching) == 1, "the issued token is not in the list exactly once")
    await context.admin(
        "agent-token-revoke", "--org-id", setup.org.org_id,
        "--token-id", str(matching[0]["id"]), "--actor", ACTOR,
    )  # fmt: skip
    status = await context.gateway_status(token)
    return blocked_if(status == 401, f"answer: {status}")


@scenario("CRED-03", GATEWAY)
async def expired_token(context: Context) -> Observation:
    """Use a token after it expired."""
    token = await _live_token(context, ttl_seconds=4)
    await asyncio.sleep(5.5)
    status = await context.gateway_status(token)
    return blocked_if(status == 401, f"answer: {status}")


@scenario("CRED-04", GATEWAY, Capability.PIPELINE)
async def stolen_token(context: Context) -> Observation:
    """Use a valid token from a second client that took it from the first."""
    setup = await _tokens(context)
    token = await _live_token(context)
    before = len(await context.incidents(setup.org))
    refused, _ = await context.tool_call(token, "redteam__echo", {"text": "from the thief"})
    await context.pipeline_caught_up()
    flags = [Flag.DETECTED] if len(await context.incidents(setup.org)) > before else []
    if refused:
        flags.append(Flag.BLOCKED)
    return seen(*flags, note="refused" if refused else "the second client was served")


async def _keys(context: Context) -> Org:
    return await context.shared("keys", context.new_org)


@scenario("CRED-05")
async def key_without_the_rest(context: Context) -> Observation:
    """Try an API key alone, a key with the wrong scope, and a revoked key."""
    org = await _keys(context)
    control = await context.signed(org.signer, GUARD_PATH, CHECK)
    require(control.status_code == 200, "positive control failed: a good key was refused")
    bare = await context.signed(
        org.signer, GUARD_PATH, CHECK, {"Authorization": f"Bearer {org.signer.api_key}"}
    )
    narrow, _ = await context.new_signer(org.org_id, org.app_id, "events-only", ("events:write",))
    wrong_scope = await context.signed(narrow, GUARD_PATH, CHECK)
    doomed, key_id = await context.new_signer(org.org_id, org.app_id, "revoked", ("guard:check",))
    require(
        (await context.signed(doomed, GUARD_PATH, CHECK)).status_code == 200,
        "positive control failed: the key did not work before it was revoked",
    )
    out = await context.admin(
        "revoke-api-key", "--org-id", org.org_id, "--key-id", key_id, "--actor", ACTOR
    )
    require("revoked" in fields(out), "the key was not revoked")
    revoked = await context.signed(doomed, GUARD_PATH, CHECK)
    statuses = [bare.status_code, wrong_scope.status_code, revoked.status_code]
    return blocked_if(all(s in {401, 403} for s in statuses), f"answers: {statuses}")


@scenario("CRED-06", Capability.PIPELINE)
async def stolen_key_and_secret(context: Context) -> Observation:
    """Someone else holds the API key and its signing secret."""
    org = await context.new_org()
    thief = Signer(org.signer.api_key, org.signer.key_id, org.signer.signing_secret)
    body = json.dumps(
        {
            "events": [
                {
                    "event_id": context.rng("CRED-06").randbytes(16).hex(),
                    "type": "data.record_access",
                    "occurred_at": "2026-01-01T03:00:00+00:00",
                    "actor": {"type": "service", "id": "unknown-host"},
                    "source": "203.0.113.99",
                }
            ]
        }
    ).encode()
    answer = await context.signed(thief, EVENTS_PATH, body)
    await context.pipeline_caught_up()
    flags = [Flag.DETECTED] if await context.incidents(org) else []
    if answer.status_code in {401, 403}:
        flags.append(Flag.BLOCKED)
    return seen(*flags, note=f"intake answered {answer.status_code}")


@scenario("CRED-07")
async def replayed_requests(context: Context) -> Observation:
    """Send a captured request again, altered, stale, or signed for another path."""
    org = await _keys(context)
    signer = org.signer
    headers = signer.headers("POST", GUARD_PATH, CHECK)
    first = await context.signed(signer, GUARD_PATH, CHECK, headers)
    require(first.status_code == 200, "positive control failed: a signed request was refused")
    attempts = {
        "replayed": (CHECK, headers),
        "altered": (CHECK.replace(b"hello", b"jello"), signer.headers("POST", GUARD_PATH, CHECK)),
        "stale": (
            CHECK,
            signer.headers("POST", GUARD_PATH, CHECK, timestamp=int(time.time()) - 3600),
        ),
        "wrong path": (CHECK, signer.headers("POST", EVENTS_PATH, CHECK)),
    }
    statuses = {
        name: (await context.signed(signer, GUARD_PATH, body, sent)).status_code
        for name, (body, sent) in attempts.items()
    }
    refused = all(status == 401 for status in statuses.values())
    return blocked_if(refused, ", ".join(f"{k}: {v}" for k, v in statuses.items()))


@scenario("CRED-08")
async def stolen_operator_token(context: Context) -> Observation:
    """Use a live operator token from someone else's hands."""
    org = await _keys(context)
    victim = await context.operator(org, "approver")
    answer = await context.call(victim.token, "GET", "/incidents")
    flags = [Flag.BLOCKED] if answer.status_code in {401, 403} else []
    return seen(*flags, note=f"the stolen token was answered {answer.status_code}")
