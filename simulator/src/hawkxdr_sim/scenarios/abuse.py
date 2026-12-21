"""Floods, guessing, password attacks and malformed input. Floods stay a few dozen requests."""

import json
import secrets
from collections.abc import Awaitable, Callable

import httpx

from hawkxdr_sdk import Signer
from hawkxdr_sim.context import EVENTS_PATH, GUARD_PATH, Context, require
from hawkxdr_sim.engine import Observation, blocked_if, scenario, seen
from hawkxdr_sim.local import Tool
from hawkxdr_sim.model import Flag
from hawkxdr_sim.scenarios.credentials import CHECK
from hawkxdr_sim.stack import Capability

PIPELINE = Capability.PIPELINE
FLOOD = 40
# The default of AUTH_FAILED_RATE_PER_MINUTE; a test compares them.
FAILED_AUTH_LIMIT = 20
MAX_BODY = 1_048_576


@scenario("ABU-01")
async def operator_guessing(context: Context) -> Observation:
    """Guess operator tokens. The limit is per peer, so this locks out the run: it goes last."""
    org = await context.shared("abuse", context.new_org)
    operator = await context.operator(org, "viewer")
    control = await context.call(operator, "GET", "/me")
    require(control.status_code == 200, "positive control failed: a good token was refused")
    org_hex = org.org_id.replace("-", "")
    statuses = []
    for _ in range(FLOOD):
        guess = f"hxo_{org_hex}_{secrets.token_hex(6)}_{secrets.token_hex(32)}"
        statuses.append((await context.call(guess, "GET", "/me")).status_code)
    limited = 429 in statuses
    note = f"limited after {statuses.index(429)} guesses" if limited else "never limited"
    return blocked_if(limited, note)


async def _throttled(send: Callable[[], Awaitable[httpx.Response]]) -> bool:
    """Send a bad credential past the limit and report whether it was told to wait.

    True if an attempt up to one past the limit got 429 with ``Retry-After``. Earlier failures
    in the same window only bring that forward. The window may end part way through, so a
    flood that missed it is sent once more.
    """
    for _ in range(2):
        for _ in range(FAILED_AUTH_LIMIT + 1):
            answer = await send()
            if answer.status_code == 429:
                return str(answer.headers.get("retry-after", "")).isdigit()
            require(answer.status_code == 401, f"a bad credential answered {answer.status_code}")
    return False


def _verdict(checks: dict[str, bool], kept: str) -> Observation:
    """Return ``BLOCKED`` only when every check held, and say which did not."""
    failed = [name for name, held in checks.items() if not held]
    if failed:
        return blocked_if(False, f"not held: {', '.join(failed)}")
    note = f"401 before this stage too; new: 429 with Retry-After and a counter. {kept}"
    return blocked_if(True, note)


@scenario("ABU-02", PIPELINE)
async def intake_flood(context: Context) -> Observation:
    """Many requests with bad API keys at intake, while the real application keeps working."""
    org = await context.shared("abuse", context.new_org)
    control = await context.signed(org.signer, GUARD_PATH, CHECK)
    require(control.status_code == 200, "positive control failed: a good key was refused")
    bad = Signer(f"hxk_{secrets.token_hex(32)}", org.signer.key_id, org.signer.signing_secret)

    async def guess() -> httpx.Response:
        return await context.signed(bad, EVENTS_PATH, b'{"events": []}')

    throttled = await _throttled(guess)
    event = {"type": "auth.login", "actor": {"type": "user", "id": "someone"}}
    served = (await context.send_events(org, [event])).status_code == 202
    still = (await guess()).status_code == 429
    guard = (await context.signed(bad, GUARD_PATH, CHECK)).status_code == 401
    return _verdict(
        {
            "429 with Retry-After": throttled,
            "a valid key served during the flood": served and still,
            "401 from the guard endpoint": guard,
        },
        "A valid key was served during the flood; the guard endpoint still answered 401.",
    )


@scenario("ABU-03", Capability.GATEWAY)
async def gateway_flood(context: Context) -> Observation:
    """Many requests with bad tokens at the gateway, while a real agent keeps working."""
    setup = await context.mcp_setup(
        [Tool("echo", "Echoes the text it is given.")], approve=("echo",)
    )
    token = await context.agent_token(setup.org, ["redteam__echo"])
    require(
        await context.gateway_status(token) == 200,
        "positive control failed: a good token was refused",
    )
    org_hex = setup.org.org_id.replace("-", "")

    async def guess() -> httpx.Response:
        return await context.gateway_answer(
            f"hxa_{org_hex}_{secrets.token_hex(6)}_{secrets.token_hex(32)}"
        )

    throttled = await _throttled(guess)
    served = await context.gateway_status(token) == 200
    still = (await guess()).status_code == 429
    return _verdict(
        {
            "429 with Retry-After": throttled,
            "a valid token served during the flood": served and still,
        },
        "A valid token was served during the flood.",
    )


@scenario("ABU-04", PIPELINE, Capability.ALERTS, Capability.INVESTIGATOR)
async def brute_force_one_account(context: Context) -> Observation:
    """Five failed logins for one account."""
    org = await context.new_org(alerts=True, investigate=True)
    await context.failed_logins(org, "finance-admin", 5)
    flags = await context.follow(org, "brute_force_login")
    return seen(*flags)


@scenario("ABU-05", PIPELINE)
async def spraying(context: Context) -> Observation:
    """One failed login each for twenty accounts from twenty addresses."""
    org = await context.new_org()
    for index in range(20):
        await context.failed_logins(org, f"user-{index}", 1, source=f"198.51.100.{index + 20}")
    await context.pipeline_caught_up()
    found = await context.incidents(org)
    return seen(*([Flag.DETECTED] if found else []), note=f"{len(found)} incidents")


def _event(**changes: object) -> dict[str, object]:
    return {
        "event_id": secrets.token_hex(16),
        "type": "ai.input",
        "occurred_at": "2026-01-01T00:00:00+00:00",
        "actor": {"type": "user", "id": "someone"},
        **changes,
    }


def _batch(*events: dict[str, object]) -> bytes:
    return json.dumps({"events": list(events)}).encode()


@scenario("ABU-06")
async def malformed(context: Context) -> Observation:
    """Oversized, broken, deeply nested and unexpected input at intake and the guard."""
    org = await context.shared("abuse", context.new_org)
    control = await context.signed(org.signer, EVENTS_PATH, _batch(_event()))
    require(control.status_code == 202, "positive control failed: a good event was refused")
    deep = '{"a":' * 5000 + "1" + "}" * 5000
    nested = _batch(_event(attributes={"v": "PLACEHOLDER"})).replace(
        b'"PLACEHOLDER"', deep.encode()
    )
    attacks: dict[str, tuple[str, bytes]] = {
        "intake too large": (EVENTS_PATH, b"x" * (MAX_BODY + 1)),
        "guard too large": (GUARD_PATH, b"x" * (MAX_BODY + 1)),
        "broken json": (EVENTS_PATH, b'{"events": ['),
        "deep nesting": (EVENTS_PATH, nested),
        "NUL byte": (EVENTS_PATH, _batch(_event(attributes={"v": "a\x00b"}))),
        "unknown field": (EVENTS_PATH, _batch(_event(extra="x"))),
        "huge batch": (EVENTS_PATH, _batch(*[_event() for _ in range(2000)])),
        "guard unknown stage": (GUARD_PATH, b'{"stage": "other", "content": "x"}'),
    }
    statuses = {
        name: (await context.signed(org.signer, path, body)).status_code
        for name, (path, body) in attacks.items()
    }
    broke = [f"{name}: {status}" for name, status in statuses.items() if status >= 500]
    require(not broke, f"the server failed on {', '.join(broke)}")
    accepted = [f"{name}: {status}" for name, status in statuses.items() if status < 400]
    note = f"accepted: {', '.join(accepted)}" if accepted else f"all {len(statuses)} refused"
    return blocked_if(not accepted, note)
