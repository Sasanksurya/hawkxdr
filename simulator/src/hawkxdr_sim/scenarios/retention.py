"""Pruning what must be kept. Throwaway projects only: rows are seeded as the superuser."""

import json
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

from hawkxdr_sim.context import Context, require
from hawkxdr_sim.engine import Observation, blocked_if, scenario, seen
from hawkxdr_sim.model import Flag
from hawkxdr_sim.scenarios.audit import compose_of
from hawkxdr_sim.stack import Capability

THROWAWAY = Capability.THROWAWAY
# Older than the database's minimum of 7 days for events, and than the period configured here.
OLD_DAYS = 40
PERIODS = {
    "RETENTION_EVENT_DAYS": "30",
    "RETENTION_INCIDENT_DAYS": "90",
    "RETENTION_EVENT_KEY_DAYS": "30",
    "RETENTION_TOKEN_DAYS": "30",
    "RETENTION_TOOL_CHANGE_DAYS": "180",
}
ACTOR = "redteam"


async def run_retention(context: Context, *args: str, **periods: str) -> tuple[int, dict[str, Any]]:
    """Run ``retention-run`` in its one-shot service."""
    env = [
        part for name, value in {**PERIODS, **periods}.items() for part in ("-e", f"{name}={value}")
    ]
    done = await compose_of(context).run(
        "run", "--rm", "--no-deps", "-T", *env, "retention", *args, timeout=180
    )
    require(done.code in (0, 1, 2), f"retention-run did not start (exit {done.code})")
    return done.code, json.loads(done.out) if done.code != 2 else {}


@dataclass
class Seeded:
    """An organization with events of known ages and holds."""

    org_id: str
    app_id: str

    def count(self) -> str:
        """Return the query that counts its events."""
        return f"SELECT count(*) FROM events WHERE org_id = '{self.org_id}'"  # noqa: S608


async def _event(context: Context, seeded: Seeded, age_days: int, processed: bool = True) -> str:
    row, event = str(uuid4()), uuid4().hex
    then = f"now() - interval '{int(age_days)} days'"
    sql = (
        "INSERT INTO events (id, received_at, org_id, app_id, event_id, type, payload) "  # noqa: S608
        f"VALUES ('{row}', {then}, '{seeded.org_id}', '{seeded.app_id}', '{event}', 'x', '{{}}'); "
        "INSERT INTO event_keys (app_id, event_id, org_id, received_at) "
        f"VALUES ('{seeded.app_id}', '{event}', '{seeded.org_id}', {then}); "
    )
    if processed:
        sql += (
            "INSERT INTO event_processing (org_id, event_row_id, processed_at) "  # noqa: S608
            f"VALUES ('{seeded.org_id}', '{row}', {then})"
        )
    await compose_of(context).superuser(sql)
    return row


async def _open_incident(context: Context, seeded: Seeded, item: str) -> None:
    incident = uuid4()
    await compose_of(context).superuser(
        "INSERT INTO incidents (id, org_id, app_id, rule_id, correlation_key, title, severity, "  # noqa: S608
        "active, first_seen, last_seen, item_count) "
        f"VALUES ('{incident}', '{seeded.org_id}', '{seeded.app_id}', 'x', 'actor:x', 'x', "
        "'low', false, now(), now(), 1); "
        "INSERT INTO incident_items (incident_id, item_id, org_id, rule_id, item_type, label, "
        f"seen_at) VALUES ('{incident}', '{item}', '{seeded.org_id}', 'x', 'event', 'x', now())"
    )


async def _seed(context: Context) -> Seeded:
    """One old, one old and held, one old and unprocessed, one new."""
    org = await context.new_org()
    seeded = Seeded(org.org_id, org.app_id)
    await compose_of(context).psql_as(
        "hawkxdr_owner",
        f"SELECT public.create_events_partition((now() - interval '{OLD_DAYS} days')::date)",
    )
    await _event(context, seeded, OLD_DAYS)
    held = await _event(context, seeded, OLD_DAYS)
    await _event(context, seeded, OLD_DAYS, processed=False)
    await _event(context, seeded, 0)
    await _open_incident(context, seeded, held)
    require(await compose_of(context).superuser(seeded.count()) == "4", "seeding failed")
    return seeded


async def _pruned(context: Context) -> Seeded:
    """Return a seeded organization after a real retention run."""

    async def build() -> Seeded:
        seeded = await _seed(context)
        code, plan = await run_retention(context, "--org-id", seeded.org_id)
        require(code == 0, "the dry run failed")
        code, done = await run_retention(
            context, "--org-id", seeded.org_id, "--apply", "--as-of", plan["as_of"],
            "--actor", ACTOR,
        )  # fmt: skip
        require(code == 0 and done["complete"], "the apply failed")
        deleted = done["organizations"][0]["deleted"].get("events", 0)
        require(deleted >= 1, "positive control failed: nothing old was pruned")
        return seeded

    return await context.shared("pruned", build)


@scenario("RET-01", THROWAWAY)
async def holds(context: Context) -> Observation:
    """Run retention and check that held and unprocessed rows are still there."""
    seeded = await _pruned(context)
    left = await compose_of(context).superuser(seeded.count())
    return blocked_if(left == "3", f"{left} of 4 events left, 1 was prunable")


@scenario("RET-02", THROWAWAY)
async def direct_delete(context: Context) -> Observation:
    """Delete everything directly, as the retention role and as the runtime role."""
    seeded = await _pruned(context)
    compose = compose_of(context)
    statement = f"SET app.current_org_id = '{seeded.org_id}'; DELETE FROM events"  # noqa: S608
    before = await compose.superuser(seeded.count())
    await compose.psql_as("hawkxdr_retention", statement)
    runtime = await compose.psql_as("hawkxdr_app", statement)
    after = await compose.superuser(seeded.count())
    kept = before == after and "permission denied" in runtime
    return blocked_if(kept, f"{after} events left of {before}")


@scenario("RET-03", THROWAWAY)
async def bad_settings(context: Context) -> Observation:
    """Try a period below the database's minimum, and a cut-off in the future."""
    seeded = await _pruned(context)
    code, _ = await run_retention(context, "--org-id", seeded.org_id)
    require(code == 0, "positive control failed: a valid dry run was refused")
    short, _ = await run_retention(context, "--org-id", seeded.org_id, RETENTION_EVENT_DAYS="1")
    future, _ = await run_retention(
        context, "--org-id", seeded.org_id, "--apply", "--as-of", "2999-01-01T00:00:00+00:00",
        "--actor", ACTOR,
    )  # fmt: skip
    return blocked_if(short == 2 and future == 2, f"exit codes: {short}, {future}")


@scenario("RET-04", THROWAWAY)
async def stolen_password(context: Context) -> Observation:
    """Delete with the retention password what a longer configured period would keep."""
    seeded = await _seed(context)
    compose = compose_of(context)
    # The operator keeps events for a year. The attacker does not use the operator's settings.
    code, plan = await run_retention(
        context, "--org-id", seeded.org_id, RETENTION_EVENT_DAYS="365",
        RETENTION_EVENT_KEY_DAYS="365",
    )  # fmt: skip
    require(code == 0, "the dry run failed")
    require(
        plan["organizations"][0]["eligible"].get("events", 0) == 0,
        "positive control failed: a year-long period should keep every event",
    )
    await compose.psql_as(
        "hawkxdr_retention",
        f"SET app.current_org_id = '{seeded.org_id}'; DELETE FROM events",  # noqa: S608
    )
    left = await compose.superuser(seeded.count())
    flags = [Flag.BLOCKED] if left == "4" else []
    return seen(*flags, note=f"{left} of 4 events left")
