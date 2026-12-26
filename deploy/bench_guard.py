"""Measure guard check latency against the running stack (`make bench-guard`).

Creates a tenant through the admin CLI, warms up, then sends signed checks at a
fixed concurrency and again one at a time, timing each call end to end. The time
spent inside the API, including the OPA call, comes from a sample of Jaeger traces.
Writes the results into docs/EVALS.md. A local, single-machine measurement.
"""

import argparse
import asyncio
import json
import math
import os
import platform
import random
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
from gate import API_URL, JAEGER_URL, Failed, admin, compose, require

from hawkxdr_sdk import HawkXDRClient, HawkXDRError, Signer

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "backend" / "tests" / "data" / "guard_corpus.json"
EVALS = ROOT / "docs" / "EVALS.md"
START, END = "<!-- guard-latency:start -->", "<!-- guard-latency:end -->"

TARGET_P99_MS = 50.0
ATTACK_SHARE = 0.2
# One normal check in this many carries a document of about LONG_BYTES.
LONG_EVERY = 8
LONG_BYTES = 4096
SEED = 7
TRACES_SAMPLED = 500
# Longer than the API's span batch delay.
EXPORT_WAIT_SECONDS = 8.0


@dataclass(frozen=True, slots=True)
class Sample:
    """One request to send."""

    stage: Any
    content: str
    tool: Any
    attack: bool


@dataclass(slots=True)
class Run:
    """Latencies and failures of one batch of checks."""

    milliseconds: list[float] = field(default_factory=list)
    errors: int = 0
    engine_errors: int = 0
    actions: dict[str, int] = field(default_factory=dict)
    blocked_by_engine: int = 0
    """Normal checks blocked only because the policy engine did not answer."""
    blocked_by_rule: int = 0
    """Normal checks blocked by a rule: a false positive."""
    answers: list[str] = field(default_factory=list)
    """One letter per check in the order given: the action's first, ``e`` for an engine
    error, ``x`` for no answer. The mix is fixed, so two runs differ only in ``e`` and ``x``."""
    seconds: float = 0.0

    def summary(self) -> dict[str, Any]:
        """Return the counts and percentiles as JSON-ready values."""
        times = self.milliseconds
        shares = {"p50": 0.5, "p90": 0.9, "p95": 0.95, "p99": 0.99, "max": 1.0}
        return {
            "checks": len(times) + self.errors,
            "errors": self.errors,
            "engine_errors": self.engine_errors,
            "normal_blocked_by_engine": self.blocked_by_engine,
            "normal_blocked_by_rule": self.blocked_by_rule,
            "actions": dict(sorted(self.actions.items())),
            "seconds": round(self.seconds, 3),
            "per_second": round(len(times) / self.seconds, 2) if self.seconds else 0.0,
            "ms": {name: round(percentile(times, share), 2) for name, share in shares.items()}
            if times
            else {},
            "answers": "".join(self.answers),
        }


@dataclass(frozen=True, slots=True)
class Load:
    """How many checks to send, and how many at once."""

    warmup: int = 200
    requests: int = 5000
    concurrency: int = 10
    single: int = 500


@dataclass(frozen=True, slots=True)
class Measured:
    """The two counted batches, what was sent in the first, and when."""

    loaded: Run
    single: Run
    samples: Sequence[Sample]
    start: datetime
    end: datetime


def _text(content: str | list[str]) -> str:
    # The corpus splits fake secrets, so that none is stored whole.
    return content if isinstance(content, str) else "".join(content)


def mix(count: int) -> list[Sample]:
    """Return ``count`` requests, mostly normal, the same on every run."""
    corpus = json.loads(CORPUS.read_text())["samples"]
    pools: dict[bool, list[Sample]] = {True: [], False: []}
    for item in corpus:
        attack = item["category"] != "normal"
        pools[attack].append(
            Sample(item["stage"], _text(item["content"]), item.get("tool"), attack)
        )
    document = " ".join(sample.content for sample in pools[False] if sample.stage == "input")
    document = (document * (LONG_BYTES // max(len(document), 1) + 1))[:LONG_BYTES]
    chooser = random.Random(SEED)  # noqa: S311 - a repeatable mix, not a secret
    samples: list[Sample] = []
    normal = 0
    for _ in range(count):
        attack = chooser.random() < ATTACK_SHARE
        sample = chooser.choice(pools[attack])
        if not attack:
            normal += 1
            if normal % LONG_EVERY == 0:
                sample = Sample("input", document, None, False)
        samples.append(sample)
    return samples


async def send(client: HawkXDRClient, samples: Sequence[Sample], concurrency: int) -> Run:
    """Send every sample, ``concurrency`` at a time."""
    run = Run(answers=["x"] * len(samples))
    queue = iter(enumerate(samples))

    async def worker() -> None:
        for index, sample in queue:
            started = time.perf_counter()
            try:
                result = await client.guard.check(sample.stage, sample.content, sample.tool)
            except HawkXDRError:
                run.errors += 1
                continue
            elapsed = (time.perf_counter() - started) * 1000
            if result.client_failure is not None:
                run.errors += 1
                continue
            run.milliseconds.append(elapsed)
            run.engine_errors += result.engine_error
            run.actions[result.action] = run.actions.get(result.action, 0) + 1
            run.answers[index] = "e" if result.engine_error else result.action[0]
            if result.action == "block" and not sample.attack:
                run.blocked_by_engine += result.engine_error
                run.blocked_by_rule += not result.engine_error

    started = time.perf_counter()
    await asyncio.gather(*(worker() for _ in range(concurrency)))
    run.seconds = time.perf_counter() - started
    return run


def percentile(values: Sequence[float], share: float) -> float:
    """Return the nearest-rank percentile."""
    ordered = sorted(values)
    return ordered[max(math.ceil(share * len(ordered)) - 1, 0)]


def quantiles(values: Sequence[float]) -> str:
    """Return p50, p95, p99 and max as table cells."""
    if not values:
        return "- | - | - | -"
    cells = [percentile(values, share) for share in (0.50, 0.95, 0.99, 1.0)]
    return " | ".join(f"{cell:.1f}" for cell in cells)


async def span_times(start: datetime, end: datetime) -> dict[str, list[float]]:
    """Return durations in milliseconds by span name, from sampled guard traces."""
    await asyncio.sleep(EXPORT_WAIT_SECONDS)
    query: dict[str, str | int] = {
        "query.service_name": "hawkxdr-api",
        "query.operation_name": "guard.opa",
        "query.start_time_min": start.isoformat().replace("+00:00", "Z"),
        "query.start_time_max": end.isoformat().replace("+00:00", "Z"),
        "query.search_depth": TRACES_SAMPLED,
    }
    async with httpx.AsyncClient(timeout=60) as client:
        response = await client.get(f"{JAEGER_URL}/api/v3/traces", params=query)
    if response.status_code != 200:
        print(f"warning: Jaeger answered {response.status_code}; no span timings", file=sys.stderr)
        return {}
    times: dict[str, list[float]] = {}
    for resource in response.json()["result"]["resourceSpans"]:
        attributes = resource["resource"]["attributes"]
        service = {a["key"]: a["value"].get("stringValue") for a in attributes}
        # Only the request itself, not what the relay and workers did later.
        if service.get("service.name") != "hawkxdr-api":
            continue
        for scope in resource["scopeSpans"]:
            for span in scope["spans"]:
                nanos = int(span["endTimeUnixNano"]) - int(span["startTimeUnixNano"])
                times.setdefault(span["name"], []).append(nanos / 1e6)
    return times


def machine() -> str:
    """Describe this machine from what the system reports."""
    release = platform.release()
    system = f"{platform.system()} {release}"
    if "microsoft" in release.lower():
        system = f"WSL ({system})"
    cpu = "unknown CPU"
    memory = "unknown"
    if Path("/proc/cpuinfo").exists():
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    if Path("/proc/meminfo").exists():
        kilobytes = int(Path("/proc/meminfo").read_text().split()[1])
        memory = f"{kilobytes / 1024 / 1024:.1f} GiB"
    return f"{system}; {cpu}; {os.cpu_count()} logical CPUs; {memory} RAM visible"


def report(
    args: argparse.Namespace,
    loaded: Run,
    single: Run,
    spans: dict[str, list[float]],
    samples: Sequence[Sample],
    workers: int,
    processes: str,
) -> str:
    """Return the results as the Markdown block for docs/EVALS.md."""
    sizes = sorted(len(sample.content.encode()) for sample in samples)
    attacks = sum(sample.attack for sample in samples)
    p99 = percentile(loaded.milliseconds, 0.99)
    verdict = "within" if p99 <= TARGET_P99_MS else "**over**"
    actions = ", ".join(f"{name} {count}" for name, count in sorted(loaded.actions.items()))
    lines = [
        f"Measured {datetime.now(UTC):%Y-%m-%d} with `make bench-guard`. This is a local "
        "single-machine measurement, not a production claim.",
        "",
        f"- Machine: {machine()}.",
        f"- Stack: Docker Compose on that machine, API_WORKERS={processes}, {workers} event "
        "workers, tracing on for every request. The load generator runs on the same machine.",
        f"- Load: {args.warmup} warm-up checks (not counted), then {args.requests} at "
        f"concurrency {args.concurrency}, then {args.single} one at a time.",
        f"- Mix: {attacks / len(samples):.0%} attack samples from the synthetic corpus, the "
        f"rest normal; content median {sizes[len(sizes) // 2]} bytes, largest {sizes[-1]} "
        "bytes.",
        f"- Answers at concurrency {args.concurrency}: {actions}; "
        f"{len(loaded.milliseconds) / loaded.seconds:.0f} checks per second.",
        "",
        f"p99 at concurrency {args.concurrency} is {p99:.1f} ms, {verdict} the "
        f"{TARGET_P99_MS:.0f} ms target.",
        "",
        "End to end, from the SDK call to its result (ms):",
        "",
        "Normal checks blocked are the harmless ones refused, by an engine error or by a rule.",
        "",
        "| Run | Checks | p50 | p95 | p99 | max | Errors | Engine errors | "
        "Normal blocked (engine / rule) |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for label, run in ((f"concurrency {args.concurrency}", loaded), ("concurrency 1", single)):
        total = len(run.milliseconds) + run.errors
        lines.append(
            f"| {label} | {total} | {quantiles(run.milliseconds)} | {run.errors} | "
            f"{run.engine_errors} | {run.blocked_by_engine} / {run.blocked_by_rule} |"
        )
    if spans:
        lines += [
            "",
            f"Inside the API during the concurrency {args.concurrency} run, from up to "
            f"{TRACES_SAMPLED} sampled Jaeger traces (ms). `guard.opa` is the OPA call alone. "
            "Nested spans overlap, so rows do not add up.",
            "",
            "| Span | Count | p50 | p95 | p99 | max |",
            "|---|---|---|---|---|---|",
        ]
        ordered = sorted(spans.items(), key=lambda item: -percentile(item[1], 0.5))
        lines += [f"| `{name}` | {len(v)} | {quantiles(v)} |" for name, v in ordered]
    return "\n".join(lines)


def write(block: str) -> None:
    """Replace the latency block of docs/EVALS.md."""
    text = EVALS.read_text()
    require(START in text and END in text, "docs/EVALS.md has no guard-latency markers")
    head, rest = text.split(START, 1)
    EVALS.write_text(f"{head}{START}\n{block}\n{END}{rest.split(END, 1)[1]}")


async def new_tenant(scope: str = "guard:check") -> Signer:
    """Create a tenant with default guard settings, and a key for ``scope``."""
    org = (await admin("create-org", f"bench-{uuid4().hex[:12]}"))["org_id"]
    app = (await admin("create-app", "--org-id", org, "bench"))["app_id"]
    ids = ["--org-id", org, "--app-id", app]
    key = await admin("issue-api-key", *ids, "--name", "bench", "--scope", scope)
    secret = await admin("issue-signing-secret", *ids)
    return Signer(key["api_key"], secret["key_id"], secret["signing_secret"])


async def run_load(signer: Signer, load: Load) -> Measured:
    """Warm up, then send the checks at ``load.concurrency`` and then one at a time."""
    samples = mix(load.warmup + load.requests + load.single)
    warmup = samples[: load.warmup]
    main_part = samples[load.warmup : load.warmup + load.requests]
    single_part = samples[load.warmup + load.requests :]
    # A long timeout, so slow checks are measured instead of cut off.
    async with HawkXDRClient(API_URL, signer, guard_timeout_seconds=30.0) as client:
        await send(client, warmup, load.concurrency)
        start = datetime.now(UTC) - timedelta(seconds=1)
        loaded = await send(client, main_part, load.concurrency)
        end = datetime.now(UTC) + timedelta(seconds=1)
        single = await send(client, single_part, 1)
    require(loaded.milliseconds and single.milliseconds, "every check failed")
    return Measured(loaded, single, main_part, start, end)


async def measure(args: argparse.Namespace) -> None:
    """Run the benchmark and report it."""
    signer = await new_tenant()
    workers = len((await compose("ps", "--format", "json", "worker")).splitlines())
    processes = (await compose("exec", "-T", "api", "printenv", "API_WORKERS")).strip()
    load = Load(args.warmup, args.requests, args.concurrency, args.single)
    done = await run_load(signer, load)
    spans = await span_times(done.start, done.end)
    block = report(args, done.loaded, done.single, spans, done.samples, workers, processes)
    print(block)
    if not args.no_write:
        write(block)


def main() -> int:
    """Parse the options and run."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--warmup", type=int, default=200)
    parser.add_argument("--requests", type=int, default=5000)
    parser.add_argument("--concurrency", type=int, default=10)
    parser.add_argument("--single", type=int, default=500)
    parser.add_argument("--no-write", action="store_true", help="Do not edit docs/EVALS.md.")
    try:
        asyncio.run(measure(parser.parse_args()))
    except (Failed, httpx.HTTPError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
