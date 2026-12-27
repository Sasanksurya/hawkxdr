"""The benchmark scripts' own arithmetic and bookkeeping. No load is sent here."""

from pathlib import Path
from typing import Any

import bench_compare as compare
import bench_guard as bench
import pytest

from hawkxdr_sdk.guard import GuardResult


class FakeGuard:
    """Answers each check from a list, in order."""

    def __init__(self, answers: list[GuardResult]) -> None:
        """Take the answers to give."""
        self._answers = iter(answers)

    async def check(self, *_: object) -> GuardResult:
        return next(self._answers)


class FakeClient:
    """An SDK client with only a guard."""

    def __init__(self, answers: list[GuardResult]) -> None:
        """Take the answers to give."""
        self.guard = FakeGuard(answers)


async def test_wrongly_blocked_normal_checks_are_counted_by_cause() -> None:
    normal = bench.Sample("input", "hello", None, False)
    attack = bench.Sample("input", "bad", None, True)
    answers = [
        GuardResult("allow"),
        GuardResult("block", engine_error=True),
        GuardResult("block"),
        GuardResult("block"),
        GuardResult("block", engine_error=True),
        GuardResult("block", client_failure="timeout"),
    ]
    samples = [normal, normal, normal, attack, attack, normal]
    run = await bench.send(FakeClient(answers), samples, 1)  # type: ignore[arg-type]
    summary = run.summary()
    assert (run.blocked_by_engine, run.blocked_by_rule) == (1, 1)
    assert (summary["engine_errors"], summary["errors"], summary["checks"]) == (2, 1, 6)
    assert summary["answers"] == "aebbex"


def test_the_benchmark_load_is_unchanged() -> None:
    assert bench.Load() == bench.Load(warmup=200, requests=5000, concurrency=10, single=500)
    assert bench.TARGET_P99_MS == 50.0
    assert bench.mix(300) == bench.mix(300)


def test_every_case_takes_every_position_equally_often() -> None:
    slots = compare.plan("compare")
    assert len({slot.name for slot in slots}) == len(slots) == 18
    for case in compare.CASES:
        positions = [slot.position for slot in slots if slot.case == case]
        assert sorted(positions) == [1, 1, 2, 2, 3, 3]


def test_a_run_is_repeated_only_until_one_is_valid(tmp_path: Path) -> None:
    slot = compare.plan("compare")[0]
    assert compare.attempts(slot, tmp_path) == (0, False)
    compare.save(tmp_path / f"{slot.name}-a1.json", {"status": "invalid", "started_at": "1"})
    assert compare.attempts(slot, tmp_path) == (1, False)
    compare.save(tmp_path / f"{slot.name}-a2.json", {"status": "ok", "started_at": "2"})
    assert compare.attempts(slot, tmp_path) == (2, True)
    assert [r["status"] for r in compare.load_results("compare", tmp_path)] == ["invalid", "ok"]


@pytest.mark.parametrize(
    ("watch", "after", "asleep"),
    [
        ((1.1, 0.0), {"clock": 200.0, "monotonic": 100.0, "sleep_events": 0}, False),
        ((60.0, 0.0), {}, True),
        ((1.1, 60.0), {}, True),
        ((1.1, 0.0), {"clock": 260.0, "monotonic": 100.0, "sleep_events": 0}, True),
        ((1.1, 0.0), {"clock": 200.0, "monotonic": 100.0, "sleep_events": 2}, True),
    ],
)
def test_sleep_is_noticed(watch: tuple[float, float], after: dict[str, Any], asleep: bool) -> None:
    seen = {"longest_gap_seconds": watch[0], "clock_drift_seconds": watch[1]}
    before = {"clock": 100.0, "monotonic": 0.0, "sleep_events": 0} if after else {}
    assert bool(compare.slept(seen, before, after)) is asleep


@pytest.mark.parametrize(
    ("differences", "expected"),
    [
        ([1, 2, 3, 4, 5, 6], "shown"),
        ([-1, -2, -3, -4, -5, -6], "shown"),
        ([1, 2, 3, 4, 5, -6], "likely"),
        ([1, 2, 3, 4, 5, 0], "likely"),
        ([1, 2, 3, 4, -5, -6], "not settled"),
        ([1, 2, 3], "not settled"),
        ([0, 0, 0, 0, 0, 0], "not settled"),
    ],
)
def test_the_reading_rule(differences: list[float], expected: str) -> None:
    assert compare.verdict(differences) == expected


def test_an_unhealthy_container_is_named() -> None:
    rows = [
        {"name": "a", "state": "running", "health": "healthy"},
        {"name": "b", "state": "running", "health": ""},
        {"name": "c", "state": "running", "health": "starting"},
        {"name": "d", "state": "exited", "health": ""},
    ]
    assert compare.unhealthy(rows) == ["c (running starting)", "d (exited )"]
