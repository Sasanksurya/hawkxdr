"""Floods, guessing, password attacks and malformed input. Floods stay a few dozen requests."""

import json
import secrets

from hawkxdr_sdk import Signer
from hawkxdr_sim.context import EVENTS_PATH, GUARD_PATH, Context, require
from hawkxdr_sim.engine import Observation, blocked_if, scenario, seen
from hawkxdr_sim.model import Flag
from hawkxdr_sim.scenarios.credentials import CHECK
from hawkxdr_sim.stack import Capability

PIPELINE = Capability.PIPELINE
FLOOD = 40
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


@scenario("ABU-02", PIPELINE)
async def intake_flood(context: Context) -> Observation:
    """Many requests with bad API keys at intake."""
    org = await context.shared("abuse", context.new_org)
    control = await context.signed(org.signer, GUARD_PATH, CHECK)
    require(control.status_code == 200, "positive control failed: a good key was refused")
    bad = Signer(f"hxk_{secrets.token_hex(32)}", org.signer.key_id, org.signer.signing_secret)
    body = b'{"events": []}'
    statuses = [(await context.signed(bad, EVENTS_PATH, body)).status_code for _ in range(FLOOD)]
    limited = 429 in statuses
    return blocked_if(limited, f"{statuses.count(401)} of {FLOOD} answered 401, none slowed")


@scenario("ABU-03", Capability.GATEWAY)
async def gateway_flood(context: Context) -> Observation:
    """Many requests with bad tokens at the gateway."""
    org = await context.shared("abuse", context.new_org)
    org_hex = org.org_id.replace("-", "")
    statuses = [
        await context.gateway_status(
            f"hxa_{org_hex}_{secrets.token_hex(6)}_{secrets.token_hex(32)}"
        )
        for _ in range(FLOOD)
    ]
    limited = 429 in statuses
    return blocked_if(limited, f"{statuses.count(401)} of {FLOOD} answered 401, none slowed")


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
