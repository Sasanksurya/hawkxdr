"""A small load test of event intake (``POST /v1/events``), against the running stack.

Sends normal, synthetic events only: none should open an incident. Run by
``bench_compare.py``. A local, single-machine measurement.
"""

import asyncio
import random
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

from bench_guard import SEED, percentile
from gate import API_URL

from hawkxdr_sdk import Event, HawkXDRClient, HawkXDRError, Signer


@dataclass(frozen=True, slots=True)
class Step:
    """One batch of requests: how many, how large and how many at once."""

    name: str
    requests: int
    events_each: int
    concurrency: int


WARMUP = Step("warm-up", 100, 1, 10)
STEPS = (
    Step("single events, concurrency 10", 1000, 1, 10),
    Step("single events, concurrency 1", 200, 1, 1),
    Step("batches of 20, concurrency 10", 300, 20, 10),
)


@dataclass(slots=True)
class Intake:
    """Latencies and refusals of one step."""

    step: Step
    milliseconds: list[float] = field(default_factory=list)
    refused: dict[str, int] = field(default_factory=dict)
    accepted_events: int = 0
    seconds: float = 0.0

    def summary(self) -> dict[str, Any]:
        """Return the counts and percentiles as JSON-ready values."""
        shares = {"p50": 0.5, "p95": 0.95, "p99": 0.99, "max": 1.0}
        times = self.milliseconds
        return {
            "requests": self.step.requests,
            "events_each": self.step.events_each,
            "concurrency": self.step.concurrency,
            "accepted_events": self.accepted_events,
            "refused": self.refused,
            "seconds": round(self.seconds, 3),
            "events_per_second": round(self.accepted_events / self.seconds, 1),
            "ms": {name: round(percentile(times, share), 2) for name, share in shares.items()}
            if times
            else {},
        }


def events(count: int, chooser: random.Random) -> list[Event]:
    """Return ``count`` normal events with new IDs."""
    made: list[Event] = []
    for _ in range(count):
        user = f"user-{chooser.randrange(200)}"
        event: Event = {
            "event_id": uuid4().hex,
            "type": chooser.choice(("auth.login", "ai.input", "ai.output")),
            "occurred_at": datetime.now(UTC).isoformat(),
            "actor": {"type": "user", "id": user},
            "session_id": f"session-{user}",
            "attributes": {"channel": "web", "note": "How do I change my delivery address? " * 4},
        }
        made.append(event)
    return made


async def send(client: HawkXDRClient, step: Step) -> Intake:
    """Send every request of ``step``."""
    chooser = random.Random(SEED)  # noqa: S311 - a repeatable mix, not a secret
    batches: Sequence[list[Event]] = [
        events(step.events_each, chooser) for _ in range(step.requests)
    ]
    done = Intake(step)
    queue = iter(batches)

    async def worker() -> None:
        for batch in queue:
            started = time.perf_counter()
            try:
                results = await client.send_events(batch)
            except HawkXDRError as error:
                key = str(error.status_code)
                done.refused[key] = done.refused.get(key, 0) + 1
                continue
            done.milliseconds.append((time.perf_counter() - started) * 1000)
            done.accepted_events += sum(result.status == "accepted" for result in results)

    started = time.perf_counter()
    await asyncio.gather(*(worker() for _ in range(step.concurrency)))
    done.seconds = time.perf_counter() - started
    return done


async def run_intake(signer: Signer, share: float = 1.0) -> dict[str, Any]:
    """Warm up, run each step in turn and return the results by step name.

    ``share`` below 1 sends fewer requests, for a trial.
    """
    async with HawkXDRClient(API_URL, signer, timeout_seconds=30.0) as client:
        await send(client, WARMUP)
        results = {}
        for step in STEPS:
            small = Step(
                step.name, max(int(step.requests * share), 10), step.events_each, step.concurrency
            )
            results[step.name] = (await send(client, small)).summary()
    return results
