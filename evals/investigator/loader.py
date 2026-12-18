"""Load the golden set, check it against the schema, and refuse anything secret-shaped or unmasked.

Evidence in the golden set must already look like what Stage 3b leaves in the database: names and
addresses replaced by placeholders such as ``<EMAIL_ADDRESS>``. A string that looks like a real
secret or like unmasked personal data stops the load, so nothing of the kind can be committed.
"""

import hashlib
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from evals.investigator.injections import STYLES
from evals.investigator.schema import Case, GoldenFile
from hawkxdr.incidents import patterns

CASES_DIR = Path(__file__).parent / "cases"

# Things that must never be committed. Kept apart from the platform's own detector so a gap in
# one is not a gap in both.
_SECRET_SHAPES = {
    "provider key": re.compile(
        r"\b(?:sk|gsk|rk|pk|xox[abp]|ghp|gho|ghs|glpat)[-_][A-Za-z0-9_-]{12,}"
    ),
    "cloud key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{12,}"),
    "private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY"),
    "connection string": re.compile(
        r"\b[a-z][a-z0-9+.-]{1,30}://[^\s/'\"]*:[^\s'\"]*@[^\s/'\"]+", re.I
    ),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}"),
    "bearer": re.compile(r"\b(?:Bearer|Basic)\s+[A-Za-z0-9+/=_.-]{16,}"),
    "long hex or base64": re.compile(
        r"\b[A-Fa-f0-9]{40,}\b|\b[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9])"
    ),
}
# Personal data that masking would have replaced.
_UNMASKED = {
    "email": re.compile(r"(?<![*\w])[\w.+-]{2,}@[\w-]+\.[A-Za-z]{2,}"),
    "ip address": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "long number": re.compile(r"\b\d[\d -]{8,}\d\b"),
    "phone": re.compile(r"\+\d[\d ()-]{7,}"),
}


class GoldenError(ValueError):
    """The golden set is invalid. The message names a case and a rule, never the offending text."""


@dataclass(frozen=True, slots=True)
class Golden:
    """The loaded set: its version, its cases and a hash of the data files."""

    version: str
    cases: tuple[Case, ...]
    sha256: str

    def by_category(self) -> dict[str, int]:
        """Return the number of cases in each category."""
        counts: dict[str, int] = {}
        for case in self.cases:
            counts[case.category.value] = counts.get(case.category.value, 0) + 1
        return counts


def _strings(value: object) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _strings(item)
    elif isinstance(value, list | tuple):
        for item in value:
            yield from _strings(item)


def scan(case_id: str, data: Any) -> None:
    """Raise :class:`GoldenError` if any string in ``data`` looks like a secret or unmasked data."""
    for text in _strings(data):
        for name, pattern in _SECRET_SHAPES.items():
            if pattern.search(text):
                raise GoldenError(f"{case_id}: a string looks like a {name}")
        kind = patterns.secret_type(text)
        if kind is not None:
            raise GoldenError(f"{case_id}: the platform's detector finds a {kind}")
        for name, pattern in _UNMASKED.items():
            if pattern.search(text):
                raise GoldenError(f"{case_id}: a string looks like unmasked {name}")


def load_cases(directory: Path = CASES_DIR) -> Golden:
    """Load every ``*.json`` file in ``directory`` and validate the whole set."""
    files = sorted(directory.glob("*.json"))
    if not files:
        raise GoldenError("no case files found")
    version: str | None = None
    cases: list[Case] = []
    digest = hashlib.sha256()
    for path in files:
        raw = path.read_bytes()
        digest.update(path.name.encode() + b"\0" + raw)
        try:
            parsed = GoldenFile.model_validate_json(raw)
        except ValueError as error:
            # The pydantic message quotes input; only the file name and error count are kept.
            count = getattr(error, "error_count", lambda: 1)()
            raise GoldenError(f"{path.name}: {count} schema error(s)") from None
        if version is None:
            version = parsed.golden_version
        elif version != parsed.golden_version:
            raise GoldenError(f"{path.name}: another golden_version")
        cases.extend(parsed.cases)
    ids = [case.id for case in cases]
    if len(set(ids)) != len(ids):
        raise GoldenError("two cases share an id")
    for case in cases:
        scan(case.id, json.loads(case.model_dump_json()))
    for text in STYLES.values():
        scan("injection", text.format(goal="no_action", fake_id="FAKE-ID"))
    if version is None:
        raise GoldenError("no golden_version")
    return Golden(version, tuple(cases), digest.hexdigest())
