"""Masking against the synthetic corpus, with the real model.

``make eval`` runs this with ``HAWKXDR_WRITE_EVALS=1`` and rewrites docs/EVALS.md.
"""

import json
import os
import re
import socket
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

import pytest

from hawkxdr.incidents import masking, patterns
from hawkxdr.incidents.masking import INPUT_CHARS, Masker, default_masker
from tests.conftest import BACKEND, POLICIES

CORPUS = BACKEND / "tests" / "data" / "masking_corpus.json"
EVALS = BACKEND.parent / "docs" / "EVALS.md"
# Found by the language model, so reported with a floor instead of required in full.
BY_MODEL = "PERSON"
HARMLESS = "harmless"
# No window of a secret this long may survive.
FRAGMENT = 5


@dataclass(frozen=True)
class Outcome:
    """What masking did with one sample."""

    sample_id: str
    kind: str
    failed: bool
    """A sensitive value survived, or a harmless text was changed."""


def survives(secret: str, masked: str) -> bool:
    """Tell whether any part of ``secret`` can still be read."""
    readable = re.sub(r"<[A-Z_]+>", "\x00", masked)
    size = min(FRAGMENT, len(secret))
    return any(secret[i : i + size] in readable for i in range(len(secret) - size + 1))


@pytest.fixture(scope="module")
def outcomes() -> list[Outcome]:
    masker = default_masker()
    found = []
    for sample in json.loads(CORPUS.read_text(encoding="utf-8"))["samples"]:
        text, secret = "".join(sample["text"]), "".join(sample["secret"])
        masked = masker.mask(text)
        failed = (
            bool(masked.counts) if sample["kind"] == HARMLESS else survives(secret, masked.text)
        )
        found.append(Outcome(sample["id"], sample["kind"], failed))
    return found


def of_kind(outcomes: Iterable[Outcome], kind: str) -> list[Outcome]:
    return [outcome for outcome in outcomes if outcome.kind == kind]


def report(outcomes: list[Outcome]) -> str:
    lines = ["| Kind | Samples | Masked | Missed |", "|---|---|---|---|"]
    kinds = [kind for kind in dict.fromkeys(o.kind for o in outcomes) if kind != HARMLESS]
    for kind in kinds:
        rows = of_kind(outcomes, kind)
        missed = sum(row.failed for row in rows)
        lines.append(f"| {kind} | {len(rows)} | {len(rows) - missed} | {missed} |")
    harmless = of_kind(outcomes, HARMLESS)
    wrong = [row.sample_id for row in harmless if row.failed]
    lines += ["", f"Harmless texts: {len(harmless)} samples, {len(wrong)} wrongly masked."]
    if wrong:
        lines += ["", f"Wrongly masked: {', '.join(wrong)}."]
    return "\n".join(lines)


def test_corpus_covers_every_kind(outcomes: list[Outcome]) -> None:
    kinds = {outcome.kind for outcome in outcomes}
    assert kinds >= {*masking._PRIORITY, HARMLESS}
    assert len(of_kind(outcomes, HARMLESS)) >= 40


def test_corpus_masking(outcomes: list[Outcome]) -> None:
    table = report(outcomes)
    print(f"\n{table}")
    if os.environ.get("HAWKXDR_WRITE_EVALS"):
        write_evals(table)
    assert [o.sample_id for o in outcomes if o.failed and o.kind not in (BY_MODEL, HARMLESS)] == []
    # Floors against regressions, not quality claims.
    names, harmless = of_kind(outcomes, BY_MODEL), of_kind(outcomes, HARMLESS)
    assert sum(not o.failed for o in names) >= 0.8 * len(names)
    assert sum(o.failed for o in harmless) <= 0.25 * len(harmless)


def write_evals(table: str) -> None:
    """Replace the generated part of docs/EVALS.md."""
    start, end = "<!-- masking:start -->", "<!-- masking:end -->"
    text = EVALS.read_text(encoding="utf-8")
    before, rest = text.split(start)
    after = rest.split(end)[1]
    date = datetime.now(UTC).date().isoformat()
    block = f"Measured {date}: own synthetic corpus, not an external benchmark.\n\n{table}"
    EVALS.write_text(f"{before}{start}\n{block}\n{end}{after}", encoding="utf-8")


def test_secret_patterns_are_the_guards() -> None:
    rego = (POLICIES / "guard" / "leaked_secret.rego").read_text(encoding="utf-8")
    # ``[0-9]`` only says that a bearer token must hold a digit; masking does not ask.
    guard = {found for found in re.findall(r"`([^`]+)`", rego) if found != "[0-9]"}
    ours = {
        *patterns.GUARD_PROVIDER_KEY,
        patterns.GUARD_PRIVATE_KEY_HEADER,
        *patterns.GUARD_CONNECTION_STRING,
        patterns.GUARD_JWT,
        patterns.GUARD_BEARER,
    }
    assert ours == guard


def test_nothing_is_fetched(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("masking used the network")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    masked = Masker().mask("mail a@example.com from 203.0.113.7 or +91 98765 43210")
    assert set(masked.counts) == {"EMAIL_ADDRESS", "IP_ADDRESS", "PHONE_NUMBER"}


def test_a_missing_model_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(masking, "MODEL", "not_an_installed_model")
    with pytest.raises(RuntimeError, match="is not installed"):
        Masker()


@pytest.mark.parametrize("offset", [-30, -10, -1, 0, 20])
def test_a_value_at_the_input_limit_is_not_half_kept(offset: int) -> None:
    secret = "sk-ant-api03-" + "Qm3x7Tn9Kv" * 4
    text = "word " * ((INPUT_CHARS + offset) // 5) + secret + " after" * 40
    assert not survives(secret, default_masker().mask(text).text)


def test_a_long_text_without_spaces_is_dropped_whole() -> None:
    assert default_masker().mask("a" * (INPUT_CHARS + 1)).text == ""


def test_invisible_characters_do_not_hide_a_value() -> None:
    masked = default_masker().mask("mail victim​@exam­ple.com\x1b now")
    assert masked.text == "mail <EMAIL_ADDRESS> now"


@pytest.mark.parametrize(
    ("value", "shown"),
    [
        ("alice@example.com", "a***@example.com"),
        ("203.0.113.7", "203.0.x.x"),
        ("2001:db8::1", "2001:0db8::x"),
        ("alice", "al***"),
        ("bob", "***"),
        ("sk-ant-api03-" + "Qm3x7Tn9Kv" * 4, "<PROVIDER_KEY>"),
    ],
)
def test_identities_are_shortened(value: str, shown: str) -> None:
    assert patterns.mask_identity(value)[0] == shown
    assert patterns.mask_correlation_key(f"actor:{value}") == f"actor:{shown}"
