"""Run the guard benchmark over several stack settings, in alternating order (stage 9b).

``run PHASE`` measures every planned run of a phase that has no valid result yet, writes one
JSON file per run as soon as it finishes, and restores the stack at the end, also after a
failure, a timeout or Ctrl-C. Start it again to carry on after a crash. ``restore`` does only
the last part, for when the process was killed. ``report PHASE`` prints the tables.

The cases differ only in metrics: ``off`` (nothing sent), ``down`` (sent, but the
observability profile is not running) and ``up`` (sent, and it is running).

No run may reach an outside service: the investigator is forced to its fake provider, and a run
does not start unless its container says so. A run during which the machine slept is kept and
marked ``invalid``. A local, single-machine measurement; the load generator shares the machine.
"""

import argparse
import asyncio
import contextlib
import json
import os
import secrets
import shutil
import signal
import statistics
import subprocess
import sys
import threading
import time
from collections.abc import AsyncIterator, Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from bench_guard import Load, machine, new_tenant, percentile, run_load, span_times
from bench_intake import run_intake
from gate import API_URL, COMPOSE, CONSOLE_URL, GUARD_PATH, JAEGER_URL, Failed, require

from hawkxdr_sdk import Signer

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ROOT / "evals" / "performance" / "results"
STATE = ROOT / ".bench" / "restore.json"

# Recreated before every run, so that each starts as fresh as the others.
APP_SERVICES = ("api", "relay", "worker", "alerts", "investigator", "mcp-gateway")
PROFILE = ("prometheus", "grafana")
EXPORTER = "OTEL_METRICS_EXPORTER"
PROVIDER = "INVESTIGATOR_PROVIDER"
GROUPS = ("workers", "alerts", "investigator")

CASES = {"off": "none", "down": "otlp", "up": "otlp"}
# Every order of three once, so that no case is always first or always after the same one.
ORDERS = (
    ("off", "down", "up"),
    ("up", "down", "off"),
    ("down", "up", "off"),
    ("off", "up", "down"),
    ("up", "off", "down"),
    ("down", "off", "up"),
)

MIN_AVAILABLE_MB = 700
SETTLE_SECONDS = 10.0
RUN_SECONDS = 900.0
COMMAND_SECONDS = 240.0
ATTEMPTS = 3
# A gap this long between two looks at the clock means the machine was not running.
SLEEP_GAP_SECONDS = 5.0
BURST_CHECKS, BURST_GAP_SECONDS = 48, 0.01


@dataclass(frozen=True, slots=True)
class Slot:
    """One planned run."""

    phase: str
    round: int
    position: int
    case: str
    intake: bool = False

    @property
    def name(self) -> str:
        """The start of its result files' names."""
        return f"{self.phase}-r{self.round}-p{self.position}-{self.case}"


def plan(phase: str) -> list[Slot]:
    """Return the runs of ``phase`` in order."""
    if phase == "trial":
        return [Slot(phase, 1, i, case, i == 1) for i, case in enumerate(ORDERS[0], 1)]
    if phase == "baseline":
        return [Slot(phase, i, 1, "down", True) for i in (1, 2, 3)]
    return [
        Slot(phase, number, position, case)
        for number, order in enumerate(ORDERS, 1)
        for position, case in enumerate(order, 1)
    ]


def say(message: str) -> None:
    """Print a line with the time, at once."""
    print(f"{datetime.now().astimezone():%H:%M:%S} {message}", flush=True)


# --- the stack -------------------------------------------------------------------------


async def command(
    *args: str, env: Mapping[str, str] | None = None, seconds: float = COMMAND_SECONDS
) -> str:
    """Run a command and return its stdout; its stderr is quoted only by its last line."""
    process = await asyncio.create_subprocess_exec(
        *args,
        env=None if env is None else {**os.environ, **env},
        stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        async with asyncio.timeout(seconds):
            out, err = await process.communicate()
    except (TimeoutError, asyncio.CancelledError):
        process.kill()
        await process.wait()
        raise
    if process.returncode != 0:
        last = err.decode(errors="replace").strip().splitlines()[-1:]
        raise Failed(f"`{' '.join(args[:6])}` failed: {' '.join(last)}")
    return out.decode()


async def compose(*args: str, env: Mapping[str, str] | None = None) -> str:
    """Run a Compose command, with ``env`` over what deploy/.env says."""
    return await command(*COMPOSE, *args, env=env)


async def setting(service: str, name: str) -> str:
    """Read one variable, by name only, in a running container."""
    return (await compose("exec", "-T", service, "sh", "-c", f'echo "${{{name}-}}"')).strip()


async def sql(query: str) -> str:
    """Run one query of this file's own as the superuser and return its single value."""
    arguments = ("exec", "-T", "postgres", "psql", "-U", "postgres", "-d", "hawkxdr")
    return (await compose(*arguments, "-qtAX", "-v", "ON_ERROR_STOP=1", "-c", query)).strip()


async def containers() -> list[dict[str, Any]]:
    """Return the state of every container of the stack that should run."""
    lines = (await compose("--profile", "observability", "ps", "-a", "--format", "json")).split(
        "\n"
    )
    rows = [json.loads(line) for line in lines if line.strip()]
    return [
        {"name": r["Name"], "service": r["Service"], "state": r["State"], "health": r["Health"]}
        for r in rows
        if r["Service"] != "migrate"
    ]


def unhealthy(rows: Sequence[Mapping[str, Any]]) -> list[str]:
    """Return the containers that do not run or say they are not healthy."""
    return [
        f"{row['name']} ({row['state']} {row['health']})"
        for row in rows
        if row["state"] != "running" or row["health"] not in ("", "healthy")
    ]


async def wait_healthy(seconds: float = 150.0) -> list[dict[str, Any]]:
    """Wait until every container runs and is healthy, and the API and Jaeger answer."""
    deadline = time.monotonic() + seconds
    while True:
        rows = await containers()
        bad = unhealthy(rows)
        if not bad:
            try:
                async with httpx.AsyncClient(timeout=5) as client:
                    ready = await client.get(f"{API_URL}/readyz")
                    traces = await client.get(f"{JAEGER_URL}/api/v3/services")
                bad = [] if ready.status_code == traces.status_code == 200 else ["API or Jaeger"]
            except httpx.HTTPError as error:
                bad = [type(error).__name__]
        if not bad:
            return rows
        if time.monotonic() > deadline:
            raise Failed(f"not healthy: {', '.join(bad)}")
        await asyncio.sleep(2)


async def queued() -> int:
    """Return how many messages the relay and the three consumer groups have not finished."""
    unpublished = int(await sql("SELECT count(*) FROM outbox WHERE published_at IS NULL"))
    script = (
        "local t=0 for _,g in ipairs(redis.call('XINFO','GROUPS','hawkxdr:events')) do "
        "local m={} for i=1,#g,2 do m[g[i]]=g[i+1] end "
        "t=t+(tonumber(m['lag']) or 0)+(tonumber(m['pending']) or 0) end return t"
    )
    return unpublished + int(await compose("exec", "-T", "redis", "redis-cli", "eval", script, "0"))


async def drain(seconds: float = 300.0) -> float:
    """Wait until nothing is queued and return how long that took."""
    started = time.monotonic()
    while await queued():
        if time.monotonic() - started > seconds:
            raise Failed("the queues did not drain")
        await asyncio.sleep(1)
    return round(time.monotonic() - started, 1)


async def set_profile(up: bool, env: Mapping[str, str]) -> None:
    """Start or remove Prometheus and Grafana. Their stored metrics are kept."""
    profile = ("--profile", "observability")
    if up:
        await compose(*profile, "up", "-d", "--no-build", "--wait", *PROFILE, env=env)
    else:
        await compose(*profile, "rm", "--stop", "--force", "--volumes", *PROFILE, env=env)


async def switch(case: str, extra: Mapping[str, str] | None = None) -> None:
    """Put the stack into ``case``, with the application, OPA and Jaeger started afresh."""
    env = {EXPORTER: CASES[case], PROVIDER: "fake", **(extra or {})}
    # Grafana refuses to start without one. This one is never shown, and goes with the container.
    await set_profile(case == "up", {**env, "GRAFANA_ADMIN_PASSWORD": secrets.token_hex(24)})
    # Jaeger keeps traces in memory only, so this also empties it.
    await compose("restart", "opa", "jaeger", env=env)
    fresh = ("up", "-d", "--no-build", "--no-deps", "--force-recreate")
    await compose(*fresh, *APP_SERVICES, env=env)
    await wait_healthy()
    require(await setting("investigator", PROVIDER) == "fake", "the investigator is not fake")
    require(await setting("api", EXPORTER) == CASES[case], "the metrics setting did not change")


async def remember() -> None:
    """Note how the stack is now, unless an interrupted run already did."""
    if STATE.exists():
        say("an earlier run was interrupted; its restore note is kept")
        return
    running = {row["service"] for row in await containers() if row["state"] == "running"}
    before = {
        "profile": "prometheus" in running,
        EXPORTER: await setting("api", EXPORTER),
        PROVIDER: await setting("investigator", PROVIDER),
    }
    STATE.parent.mkdir(exist_ok=True)
    STATE.write_text(json.dumps(before))


async def restore() -> None:
    """Bring the stack back to deploy/.env's settings and check that it is as it was."""
    if not STATE.exists():
        say("nothing to restore")
        return
    before = json.loads(STATE.read_text())
    say("restoring the stack")
    await set_profile(bool(before["profile"]), {})
    # No overrides here: Compose reads the usual settings again.
    await compose("up", "-d", "--no-build", "--no-deps", "--force-recreate", *APP_SERVICES)
    await compose("up", "-d", "--no-build")
    # Its proxy may still hold the old API container's address.
    await compose("restart", "console")
    await wait_healthy()
    for service, name in (("api", EXPORTER), ("investigator", PROVIDER)):
        now = await setting(service, name)
        require(now == before[name], f"{name} is {now!r}, not {before[name]!r} as before")
    async with httpx.AsyncClient(timeout=10) as client:
        page = await client.get(CONSOLE_URL)
    require(page.status_code == 200, "the console does not answer")
    STATE.unlink()
    say("restored: all containers healthy, settings as before")


# --- the machine -----------------------------------------------------------------------


class SleepWatch:
    """Notices from inside this machine that it stood still."""

    def __init__(self) -> None:
        """Start watching on a thread of its own, which a busy event loop does not delay."""
        self.longest = 0.0
        self._wall = time.time() - time.monotonic()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._watch, daemon=True)
        self._thread.start()

    def _watch(self) -> None:
        last = time.time(), time.monotonic()
        while not self._stop.wait(1.0):
            now = time.time(), time.monotonic()
            self.longest = max(self.longest, *(b - a for a, b in zip(last, now, strict=True)))
            last = now

    def finish(self) -> dict[str, float]:
        """Stop, and return the longest gap and how far the wall clock moved by itself."""
        self._stop.set()
        self._thread.join()
        drift = (time.time() - time.monotonic()) - self._wall
        return {
            "longest_gap_seconds": round(self.longest, 2),
            "clock_drift_seconds": round(drift, 2),
        }


async def windows(since: float | None = None) -> dict[str, Any]:
    """Ask Windows, under WSL, for its clock, the power source and any sleep since ``since``."""
    if (shell := shutil.which("powershell.exe")) is None:
        return {}
    script = (
        "$b=(Get-CimInstance Win32_Battery).BatteryStatus;"
        "$n=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds();$s=0;"
    )
    if since is not None:
        # Kernel-Power: 42 sleep, 107 resume, 506 and 507 modern standby in and out.
        script += (
            f"$t=[DateTimeOffset]::FromUnixTimeMilliseconds({int(since * 1000)}).LocalDateTime;"
            "$s=@(Get-WinEvent -ErrorAction SilentlyContinue -FilterHashtable @{LogName='System';"
            "ProviderName='Microsoft-Windows-Kernel-Power';Id=42,107,506,507;StartTime=$t}).Count;"
        )
    script += 'Write-Output "$n $b $s"'
    try:
        output = await command(shell, "-NoProfile", "-Command", script, seconds=40)
        clock, *power, slept = output.split()
    except (Failed, TimeoutError, ValueError):
        return {}
    plugged = None if not power else power[0] != "1"
    return {
        "clock": int(clock) / 1000,
        "monotonic": time.monotonic(),
        "on_mains": plugged,
        "sleep_events": int(slept),
    }


def slept(watch: Mapping[str, float], before: Mapping[str, Any], after: Mapping[str, Any]) -> str:
    """Return why the machine seems to have slept, or an empty string."""
    if watch["longest_gap_seconds"] > SLEEP_GAP_SECONDS:
        return f"no clock tick for {watch['longest_gap_seconds']} s"
    if abs(watch["clock_drift_seconds"]) > SLEEP_GAP_SECONDS:
        return f"the wall clock moved by {watch['clock_drift_seconds']} s"
    if before and after:
        if after["sleep_events"]:
            return f"Windows logged {after['sleep_events']} sleep or standby events"
        host = after["clock"] - before["clock"]
        here = after["monotonic"] - before["monotonic"]
        if abs(host - here) > SLEEP_GAP_SECONDS:
            return f"{host - here:.0f} s passed in Windows but not here"
    return ""


def memory() -> dict[str, int]:
    """Return free, available and used swap memory in MB."""
    lines = Path("/proc/meminfo").read_text().splitlines()
    values = {line.split(":")[0]: int(line.split()[1]) // 1024 for line in lines}
    return {
        "free_mb": values["MemFree"],
        "available_mb": values["MemAvailable"],
        "swap_used_mb": values["SwapTotal"] - values["SwapFree"],
    }


async def container_memory() -> dict[str, str]:
    """Return each container's memory use, as Docker shows it."""
    lines = await command("docker", "stats", "--no-stream", "--format", "{{.Name}} {{.MemUsage}}")
    rows = (line.split() for line in lines.splitlines())
    return {row[0]: row[1] for row in rows if row and row[0].startswith("hawkxdr-")}


# --- one run ---------------------------------------------------------------------------


async def burst(signer: Signer) -> dict[str, Any]:
    """Send the gate's warm-up: 48 overlapping checks, each on a connection of its own."""
    times: list[float] = []
    missed = failed = blocked = 0

    async def check() -> None:
        nonlocal missed, failed, blocked
        body = json.dumps({"stage": "input", "content": "warm-up"}).encode()
        headers = {"Content-Type": "application/json", **signer.headers("POST", GUARD_PATH, body)}
        started = time.perf_counter()
        try:
            async with httpx.AsyncClient(base_url=API_URL, timeout=30) as client:
                response = await client.post(GUARD_PATH, content=body, headers=headers)
            response.raise_for_status()
        except httpx.HTTPError:
            failed += 1
            return
        times.append((time.perf_counter() - started) * 1000)
        answer = response.json()
        missed += answer["engine_error"]
        blocked += answer["action"] == "block"

    tasks = []
    for _ in range(BURST_CHECKS):
        tasks.append(asyncio.create_task(check()))
        await asyncio.sleep(BURST_GAP_SECONDS)
    await asyncio.gather(*tasks)
    return {
        "checks": BURST_CHECKS,
        "errors": failed,
        "engine_errors": missed,
        "normal_blocked": blocked,
        "ms": {
            "p50": round(percentile(times, 0.5), 1) if times else None,
            "max": round(max(times), 1) if times else None,
        },
    }


async def measure(slot: Slot, record: dict[str, Any]) -> None:
    """Make one run, adding to ``record`` as it goes so that a failure keeps what there is."""
    trial = slot.phase == "trial"
    await switch(slot.case)
    await drain()
    signer = await new_tenant()
    await asyncio.sleep(SETTLE_SECONDS)
    rows = await containers()
    require(not unhealthy(rows), f"not healthy: {', '.join(unhealthy(rows))}")
    record["before"] = {
        "containers_healthy": len(rows),
        "services": sorted({row["service"] for row in rows}),
        "investigator_provider": "fake",
        "guard_decision_rows": int(await sql("SELECT count(*) FROM guard_decisions")),
        "memory": memory(),
        "container_memory": await container_memory(),
        "load_average": [round(value, 2) for value in os.getloadavg()],
    }
    available = record["before"]["memory"]["available_mb"]
    require(available >= MIN_AVAILABLE_MB, f"only {available} MB of memory available")
    record["burst"] = await burst(signer)
    await drain()
    if slot.intake:
        intake_signer = await new_tenant("events:write")
        record["intake"] = await run_intake(intake_signer, 0.05 if trial else 1.0)
        record["intake_drain_seconds"] = await drain()
        await asyncio.sleep(SETTLE_SECONDS)
    load = Load(60, 200, 10, 30) if trial else Load()
    record["load"] = asdict(load)
    done = await run_load(signer, load)
    record["concurrency_10"] = done.loaded.summary()
    record["concurrency_1"] = done.single.summary()
    record["queued_after"] = await queued()
    record["drain_seconds"] = await drain()
    spans = await span_times(done.start, done.end)
    record["spans_ms"] = {
        name: {
            "count": len(values),
            **{f"p{int(s * 100)}": round(percentile(values, s), 2) for s in (0.5, 0.95, 0.99)},
            "max": round(max(values), 2),
        }
        for name, values in sorted(spans.items())
    }
    record["after"] = {"memory": memory(), "container_memory": await container_memory()}
    bad = unhealthy(await containers())
    require(not bad, f"not healthy afterwards: {', '.join(bad)}")


def save(path: Path, record: Mapping[str, Any]) -> None:
    """Write a result whole or not at all, and see it to the disk."""
    path.parent.mkdir(parents=True, exist_ok=True)
    part = path.with_suffix(".part")
    with part.open("w") as file:
        json.dump(record, file, indent=1)
        file.write("\n")
        file.flush()
        os.fsync(file.fileno())
    part.replace(path)


def load_results(phase: str, folder: Path = RESULTS) -> list[dict[str, Any]]:
    """Return every saved result of ``phase``, bad ones too, in the order they ran."""
    found = [json.loads(path.read_text()) for path in folder.glob(f"{phase}-r*.json")]
    return sorted(found, key=lambda record: str(record["started_at"]))


def attempts(slot: Slot, folder: Path = RESULTS) -> tuple[int, bool]:
    """Return how many results ``slot`` has, and whether one is valid."""
    found = [json.loads(path.read_text()) for path in folder.glob(f"{slot.name}-a*.json")]
    return len(found), any(record["status"] == "ok" for record in found)


async def one(slot: Slot, attempt: int, commit: str) -> str:
    """Make one run, save it whatever happened, and return its status."""
    record: dict[str, Any] = {
        **asdict(slot),
        "attempt": attempt,
        "status": "failed",
        "reason": "",
        "counted": slot.phase != "trial",
        "started_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "commit": commit,
        "machine": machine(),
    }
    before = await windows()
    watch = SleepWatch()
    began = time.time()
    try:
        async with asyncio.timeout(RUN_SECONDS):
            await measure(slot, record)
        record["status"] = "ok"
    except asyncio.CancelledError:
        record["reason"] = "stopped"
        raise
    except (Failed, httpx.HTTPError, TimeoutError, OSError, ValueError, KeyError) as error:
        record["reason"] = f"{type(error).__name__}: {error}"
    finally:
        record["watch"] = watch.finish()
        if record["reason"] != "stopped":
            after = await windows(began)
            record["on_mains"] = [before.get("on_mains"), after.get("on_mains")]
            if reason := slept(record["watch"], before, after):
                record["status"], record["reason"] = "invalid", reason
        record["seconds"] = round(time.time() - began)
        save(RESULTS / f"{slot.name}-a{attempt}.json", record)
    return str(record["status"])


@contextlib.asynccontextmanager
async def restoring() -> AsyncIterator[None]:
    """Restore the stack on the way out, whatever ends the block, signals included."""
    task = asyncio.current_task()
    assert task is not None  # noqa: S101 - always inside a task
    loop = asyncio.get_running_loop()
    for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        loop.add_signal_handler(number, task.cancel)
    await remember()
    try:
        yield
    finally:
        for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            # A second signal must not stop the restore.
            loop.add_signal_handler(number, lambda: say("restoring; please wait"))
        await restore()


async def run(phase: str) -> int:
    """Make every run of ``phase`` that has no valid result."""
    revision = await command("git", "-C", str(ROOT), "rev-parse", "--short", "HEAD")
    incomplete = 0
    async with restoring():
        for slot in plan(phase):
            tried, done = attempts(slot)
            last = tried + ATTEMPTS
            while not done and tried < last:
                tried += 1
                say(f"{slot.name} attempt {tried}")
                status = await one(slot, tried, revision.strip())
                say(f"{slot.name} attempt {tried}: {status}")
                done = status == "ok"
            incomplete += not done
    return 1 if incomplete else 0


# --- the report ------------------------------------------------------------------------

MEASURES = {
    "p50 at 10 (ms)": ("concurrency_10", "ms", "p50"),
    "p95 at 10 (ms)": ("concurrency_10", "ms", "p95"),
    "p99 at 10 (ms)": ("concurrency_10", "ms", "p99"),
    "checks/s at 10": ("concurrency_10", "per_second"),
    "engine errors at 10": ("concurrency_10", "engine_errors"),
    "normal blocked at 10": ("concurrency_10", "normal_blocked_by_engine"),
    "p50 at 1 (ms)": ("concurrency_1", "ms", "p50"),
    "p99 at 1 (ms)": ("concurrency_1", "ms", "p99"),
    "engine errors at 1": ("concurrency_1", "engine_errors"),
    "burst engine errors of 48": ("burst", "engine_errors"),
}


def pick(record: Mapping[str, Any], path: Sequence[str]) -> float:
    """Return the number at ``path``."""
    value: Any = record
    for key in path:
        value = value[key]
    return float(value)


def verdict(differences: Sequence[float]) -> str:
    """Apply the rule fixed before the runs. It is about direction, never about importance."""
    rounds = len(differences)
    same = max(sum(d > 0 for d in differences), sum(d < 0 for d in differences))
    if rounds >= 6 and same == rounds:
        return "shown"
    return "likely" if rounds >= 6 and same == rounds - 1 else "not settled"


def middle(values: Sequence[float]) -> str:
    """Return the median and the range."""
    return f"{statistics.median(values):.1f} ({min(values):.1f} to {max(values):.1f})"


def tables(records: Sequence[Mapping[str, Any]]) -> str:
    """Return the report on a phase: every run, each case, and the paired differences."""
    lines = [
        "| Run | Status | p50 | p95 | p99 | Checks/s | Engine errors | Normal blocked "
        "(engine / rule) | p50 alone | p99 alone | Burst misses | Rows before | Available MB | "
        "Mains |",
        "|" + "---|" * 14,
    ]
    for record in records:
        name = f"{record['phase']} {record['round']}.{record['position']} {record['case']}"
        head = f"| {name} a{record['attempt']} | {record['status']}"
        if "concurrency_1" not in record:
            lines.append(f"{head}: {record['reason']} |" + " - |" * 12)
            continue
        ten, alone = record["concurrency_10"], record["concurrency_1"]
        cells = [
            *(ten["ms"][key] for key in ("p50", "p95", "p99")),
            ten["per_second"],
            ten["engine_errors"],
            f"{ten['normal_blocked_by_engine']} / {ten['normal_blocked_by_rule']}",
            alone["ms"]["p50"],
            alone["ms"]["p99"],
            record["burst"]["engine_errors"],
            record["before"]["guard_decision_rows"],
            record["before"]["memory"]["available_mb"],
            record.get("on_mains"),
        ]
        lines.append(f"{head} {record['reason']} | " + " | ".join(map(str, cells)) + " |")
    valid = {(r["round"], r["case"]): r for r in records if r["status"] == "ok"}
    cases = [case for case in CASES if any(key[1] == case for key in valid)]
    lines += ["", "| Median (range) | " + " | ".join(cases) + " |", "|---|" + "---|" * len(cases)]
    for label, path in MEASURES.items():
        values = [middle([pick(r, path) for (_, c), r in valid.items() if c == k]) for k in cases]
        lines.append(f"| {label} | " + " | ".join(values) + " |")
    if len(cases) > 1:
        lines += [
            "",
            "| Difference, same round | Median (range) | Median % | Rounds up / down | Direction |",
            "|---|---|---|---|---|",
        ]
    for first, second in (("off", "down"), ("down", "up"), ("off", "up")):
        rounds = [n for n, c in valid if c == first and (n, second) in valid]
        if not rounds or len(cases) < 2:
            continue
        for label, path in MEASURES.items():
            pairs = [(pick(valid[n, first], path), pick(valid[n, second], path)) for n in rounds]
            gaps = [b - a for a, b in pairs]
            shares = [100 * (b - a) / a for a, b in pairs if a]
            share = f"{statistics.median(shares):+.0f}%" if len(shares) == len(pairs) else "-"
            up, down = sum(g > 0 for g in gaps), sum(g < 0 for g in gaps)
            lines.append(
                f"| {label}: {first} to {second} | {middle(gaps)} | {share} | {up} / {down} | "
                f"{verdict(gaps)} |"
            )
    return "\n".join(lines)


def main() -> int:
    """Parse the command and run it."""
    parser = argparse.ArgumentParser(description="Compare the guard over stack settings.")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("run", "report"):
        commands.add_parser(name).add_argument("phase", choices=("trial", "baseline", "compare"))
    commands.add_parser("restore")
    args = parser.parse_args()
    try:
        if args.command == "report":
            print(tables(load_results(args.phase)))
            return 0
        if args.command == "restore":
            asyncio.run(restore())
            return 0
        return asyncio.run(run(args.phase))
    except asyncio.CancelledError:
        print("stopped; run the same command to carry on", file=sys.stderr)
        return 130
    except (Failed, httpx.HTTPError, TimeoutError, subprocess.SubprocessError) as error:
        print(f"error: {type(error).__name__}: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
