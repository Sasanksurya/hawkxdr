"""docs/THREAT_MODEL.md stays tied to the red-team scoreboard and to things that exist.

This cannot tell that a cited control works. It does keep a gap from being left out, and a
control from pointing at a file or test that is gone.
"""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MODEL = (ROOT / "docs/THREAT_MODEL.md").read_text()

QUOTED = re.compile(r"`([^`\n]+)`")
GAP = re.compile(r"\*\*(MISS|ACCEPTED)\*\* ([A-Z]+-\d+(?:, [A-Z]+-\d+)*)")


def test_every_missed_and_accepted_scenario_is_listed_once_as_what_it_is() -> None:
    scoreboard = json.loads((ROOT / "simulator/results/scoreboard.json").read_text())
    expected = {
        scenario["id"]: scenario["outcome"]
        for scenario in scoreboard["scenarios"]
        if scenario["outcome"] in {"MISS", "ACCEPTED"}
    }
    listed = [
        (identifier, outcome)
        for outcome, identifiers in GAP.findall(MODEL)
        for identifier in identifiers.split(", ")
    ]
    assert sorted(listed) == sorted(expected.items())


def test_every_cited_test_exists() -> None:
    cited = [name.split("::") for name in QUOTED.findall(MODEL) if "::" in name]
    assert len(cited) > 50
    for file, test in cited:
        source = (ROOT / "backend/tests" / file).read_text()
        assert re.search(rf"^(async )?def {test}\(", source, re.MULTILINE), f"{file}::{test}"


def test_every_cited_file_exists() -> None:
    for name in QUOTED.findall(MODEL):
        if "::" in name or " " in name or name.startswith("/"):
            continue
        if name.endswith(".md"):
            assert (ROOT / "docs" / name).is_file() or (ROOT / name).is_file(), name
        elif "/" in name:
            assert (ROOT / name).exists(), name
