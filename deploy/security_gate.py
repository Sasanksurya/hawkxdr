"""Decide whether a security scan passes, from the scanners' reports and ``security/ignores.toml``.

Run by ``security/scan.sh``, for ``make security`` and for the CI jobs. Standard library only, so
that CI installs nothing.

A finding **blocks** when it is a secret (any), or HIGH or CRITICAL with a fix. The gate fails on a
blocking finding that no ignore entry covers; on an entry that is incomplete, expired, set too far
ahead or covers nothing; and on a report that is missing, empty or not what was asked for. A
finding with no fix is counted and printed in the totals, and does not fail.

No secret is printed or stored: the secret scanner redacts its own report, and only rule names,
paths and line numbers are shown.
"""

import argparse
import json
import re
import subprocess
import sys
import tomllib
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

MAX_DAYS = 180
"""An ignore entry may not expire further ahead than this."""

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN")
BLOCKING = frozenset({"CRITICAL", "HIGH"})

SCANS: Mapping[str, tuple[str, tuple[str, ...]]] = {
    # scan: (the scanner its findings belong to, the reports it must produce)
    "secrets": ("gitleaks", ("gitleaks.json",)),
    "sast": ("semgrep", ("semgrep.json",)),
    "deps": (
        "trivy",
        (
            "trivy-deps.json",
            "trivy-config.json",
            "trivy-image-api.json",
            "trivy-image-console.json",
            "sbom-api.spdx.json",
            "sbom-console.spdx.json",
        ),
    ),
}

SEMGREP_MUST_SCAN = (
    "backend/src/",
    "sdk/",
    "simulator/",
    "console/src/",
    "deploy/docker-compose.yml",
    "security/compose.yml",
)
LOCKFILES = ("backend/uv.lock", "console/package-lock.json")
DOCKERFILES = ("backend/Dockerfile", "console/Dockerfile")
# Trivy obeys inline ignore comments, which carry no owner or expiry: their presence fails.
INLINE_IGNORE = "trivy:ignore"

COMMON_KEYS = frozenset({"scanner", "rule", "path", "reason", "owner", "expires"})
EXTRA_KEYS: Mapping[str, frozenset[str]] = {
    "gitleaks": frozenset({"line_pattern", "fingerprints"}),
    "semgrep": frozenset({"code"}),
    "trivy": frozenset({"package"}),
}

LineReader = Callable[[str, str, int, int], str]
"""``(commit, path, first line, last line)`` to those lines; an empty commit means the export."""


class ReportError(Exception):
    """A report is missing or is not what the scan was meant to produce."""


@dataclass(frozen=True)
class Finding:
    """One finding of one scanner, without any secret value."""

    scanner: str
    rule: str
    path: str
    severity: str
    fixable: bool
    line: int = 0
    end_line: int = 0
    commit: str = ""
    fingerprint: str = ""
    package: str = ""

    @property
    def blocks(self) -> bool:
        """Whether this finding fails the gate unless an entry covers it."""
        return self.scanner == "gitleaks" or (self.fixable and self.severity in BLOCKING)

    def describe(self) -> str:
        """One line saying what and where."""
        where = self.path
        if self.line:
            where += f":{self.line}"
        if self.commit:
            where += f" at commit {self.commit[:8]}"
        package = f" ({self.package})" if self.package else ""
        return f"{self.scanner} {self.severity} {self.rule}{package} in {where}"


@dataclass(frozen=True)
class Ignore:
    """One complete, unexpired entry of the ignore file."""

    number: int
    scanner: str
    rule: str
    path: str
    reason: str
    owner: str
    expires: date
    line_pattern: str = ""
    fingerprints: tuple[str, ...] = ()
    code: str = ""
    package: str = ""

    def describe(self) -> str:
        """One line naming the entry."""
        package = f" ({self.package})" if self.package else ""
        return f"entry {self.number}: {self.scanner} {self.rule}{package} in {self.path}"


@dataclass
class Outcome:
    """What the gate found. It passes only with no failures."""

    findings: dict[str, list[Finding]]
    ignored: list[tuple[Finding, Ignore]]
    blocking: list[Finding]
    """Blocking findings that no entry covers."""
    failures: list[str]


def normalise_code(code: str) -> str:
    """Strip every line, and drop blank lines at both ends, so indentation does not matter."""
    return "\n".join(line.strip() for line in code.strip().splitlines())


# --- the ignore file -------------------------------------------------------------------------


def _entry_problem(raw: Mapping[str, object], today: date) -> str | None:
    scanner = raw.get("scanner")
    if not isinstance(scanner, str) or scanner not in EXTRA_KEYS:
        return f"scanner must be one of {', '.join(sorted(EXTRA_KEYS))}"
    missing = sorted(COMMON_KEYS - raw.keys())
    if missing:
        return f"missing {', '.join(missing)}"
    unknown = sorted(raw.keys() - COMMON_KEYS - EXTRA_KEYS[scanner])
    if unknown:
        return f"unknown keys {', '.join(unknown)}"
    for key, value in raw.items():
        if key == "expires":
            continue
        if key == "fingerprints":
            if not (isinstance(value, list) and value and all(_text(item) for item in value)):
                return "fingerprints must be a list of fingerprints"
        elif not _text(value):
            return f"{key} must be a non-empty string"
    expires = raw["expires"]
    if type(expires) is not date:
        return "expires must be a date such as 2027-03-31"
    if expires < today:
        return f"expired on {expires}"
    if (expires - today).days > MAX_DAYS:
        return f"expires more than {MAX_DAYS} days ahead"
    # A whole file is never ignored: each entry says which lines or which package.
    if scanner == "gitleaks":
        if ("line_pattern" in raw) == ("fingerprints" in raw):
            return "give exactly one of line_pattern and fingerprints"
        if "line_pattern" in raw:
            pattern = str(raw["line_pattern"])
            if not (pattern.startswith("^") and pattern.endswith("$")):
                return "line_pattern must start with ^ and end with $"
            try:
                re.compile(pattern)
            except re.error:
                return "line_pattern is not a valid regular expression"
    if scanner == "semgrep" and "code" not in raw:
        return "missing code (the exact source lines)"
    return None


def _text(value: object) -> bool:
    return isinstance(value, str) and value.strip() != ""


def load_ignores(path: Path, today: date) -> tuple[list[Ignore], list[str]]:
    """Read the ignore file. Return the usable entries, and what is wrong with the others."""
    try:
        document = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        return [], [f"the ignore file could not be read: {error}"]
    unknown = sorted(set(document) - {"ignore"})
    problems = [f"the ignore file has an unknown table: {key}" for key in unknown]
    entries: list[Ignore] = []
    raws = document.get("ignore", [])
    if not isinstance(raws, list):
        return [], [*problems, "the ignore file's `ignore` must be an array of tables"]
    for number, raw in enumerate(raws, start=1):
        if not isinstance(raw, dict):
            problems.append(f"entry {number} is not a table")
            continue
        problem = _entry_problem(raw, today)
        if problem is not None:
            problems.append(f"entry {number} ({raw.get('path', 'no path')}): {problem}")
            continue
        values: dict[str, Any] = dict(raw)
        if "fingerprints" in values:
            values["fingerprints"] = tuple(values["fingerprints"])
        if "code" in values:
            values["code"] = normalise_code(values["code"])
        entries.append(Ignore(number=number, **values))
    return entries, problems


# --- the reports -----------------------------------------------------------------------------


def _load(path: Path) -> Any:
    if not path.is_file():
        raise ReportError(f"{path.name} is missing")
    data = path.read_bytes()
    if not data.strip():
        raise ReportError(f"{path.name} is empty")
    try:
        return json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ReportError(f"{path.name} is not JSON") from None


def read_gitleaks(data: Any) -> list[Finding]:
    """Read a gitleaks report. A secret has no severity: every one counts as HIGH."""
    if not isinstance(data, list):
        raise ReportError("gitleaks.json is not a list of findings")
    return [
        Finding(
            scanner="gitleaks",
            rule=item["RuleID"],
            # For a conflicted merge git adds a header line that gitleaks does not expect, and it
            # then reports the path with git's `b/` prefix left on.
            path=item["File"].removeprefix("b/"),
            severity="HIGH",
            fixable=True,
            line=item["StartLine"],
            end_line=item["EndLine"],
            commit=item["Commit"],
            fingerprint=item["Fingerprint"],
        )
        for item in data
    ]


def read_semgrep(data: Any) -> list[Finding]:
    """Read a Semgrep report, and require that it ran cleanly over every part it should."""
    errors = data["errors"]
    if errors:
        first = str(errors[0].get("message", errors[0]))[:200]
        raise ReportError(f"semgrep reported {len(errors)} errors, the first: {first}")
    scanned = data["paths"]["scanned"]
    for part in SEMGREP_MUST_SCAN:
        folder = part.endswith("/")
        if not any(path.startswith(part) if folder else path == part for path in scanned):
            raise ReportError(f"semgrep scanned nothing of {part}")
    fallback = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "INFO"}
    findings = []
    for item in data["results"]:
        extra = item["extra"]
        severity = str(extra.get("metadata", {}).get("security-severity", "")).upper()
        if severity not in SEVERITIES:
            # An unknown severity blocks rather than passes.
            severity = fallback.get(extra.get("severity"), "HIGH")
        findings.append(
            Finding(
                scanner="semgrep",
                rule=item["check_id"].rsplit(".", 1)[-1],
                path=item["path"],
                severity=severity,
                fixable=True,
                line=item["start"]["line"],
                end_line=item["end"]["line"],
            )
        )
    return findings


def _results(data: Any, name: str) -> list[dict[str, Any]]:
    results = data.get("Results") if isinstance(data, dict) else None
    if not results:
        raise ReportError(f"{name} has no results: nothing was scanned")
    return list(results)


def _vulnerabilities(results: Sequence[Mapping[str, Any]], image: str = "") -> list[Finding]:
    return [
        Finding(
            scanner="trivy",
            rule=item["VulnerabilityID"],
            path=image or result["Target"],
            severity=str(item["Severity"]).upper(),
            fixable=bool(item.get("FixedVersion")),
            package=item["PkgName"],
        )
        for result in results
        for item in result.get("Vulnerabilities") or []
    ]


def read_trivy_deps(data: Any) -> list[Finding]:
    """Read the lockfile report; every lockfile must be in it."""
    results = _results(data, "trivy-deps.json")
    absent = sorted(set(LOCKFILES) - {result["Target"] for result in results})
    if absent:
        raise ReportError(f"trivy did not read {', '.join(absent)}")
    return _vulnerabilities(results)


def read_trivy_config(data: Any) -> list[Finding]:
    """Read the Dockerfile report; every Dockerfile must be in it."""
    results = _results(data, "trivy-config.json")
    absent = sorted(set(DOCKERFILES) - {result["Target"] for result in results})
    if absent:
        raise ReportError(f"trivy did not check {', '.join(absent)}")
    return [
        Finding(
            scanner="trivy",
            rule=item["ID"],
            path=result["Target"],
            severity=str(item["Severity"]).upper(),
            fixable=True,
        )
        for result in results
        for item in result.get("Misconfigurations") or []
        if item.get("Status", "FAIL") == "FAIL"
    ]


def read_trivy_image(data: Any, name: str) -> list[Finding]:
    """Read one image's report; its operating system packages must be in it."""
    results = _results(data, f"trivy-image-{name}.json")
    if not any(result.get("Class") == "os-pkgs" for result in results):
        raise ReportError(f"trivy read no operating system packages in the {name} image")
    return _vulnerabilities(results, f"image:{name}")


def read_report(path: Path) -> list[Finding]:
    """Read one report by its file name. Raise ``ReportError`` if it cannot be trusted."""
    data = _load(path)
    name = path.name
    try:
        if name == "gitleaks.json":
            return read_gitleaks(data)
        if name == "semgrep.json":
            return read_semgrep(data)
        if name == "trivy-deps.json":
            return read_trivy_deps(data)
        if name == "trivy-config.json":
            return read_trivy_config(data)
        if name.startswith("trivy-image-"):
            return read_trivy_image(data, name.removeprefix("trivy-image-").removesuffix(".json"))
        if not data.get("packages"):
            raise ReportError(f"{name} lists no packages")
        return []
    except (KeyError, TypeError, AttributeError) as error:
        raise ReportError(f"{name} is not in the expected shape ({type(error).__name__})") from None


# --- the decision ----------------------------------------------------------------------------


def line_reader(source: Path, history: Path) -> LineReader:
    """Read lines from the exported files, or, for a commit, from the history."""
    cache: dict[tuple[str, str], list[str]] = {}

    def read(commit: str, path: str, first: int, last: int) -> str:
        if (commit, path) not in cache:
            if commit:
                shown = subprocess.run(  # noqa: S603 - no shell; both values are from the scanner
                    ["git", "-C", str(history), "show", f"{commit}:{path}"],  # noqa: S607
                    capture_output=True,
                    check=False,
                )
                content = shown.stdout.decode(errors="replace") if shown.returncode == 0 else ""
            else:
                file = source / path
                content = file.read_text(errors="replace") if file.is_file() else ""
            cache[commit, path] = content.split("\n")
        return "\n".join(cache[commit, path][first - 1 : last])

    return read


def covers(entry: Ignore, finding: Finding, read: LineReader) -> bool:
    """Whether ``entry`` is about exactly this finding."""
    if (entry.scanner, entry.rule, entry.path) != (finding.scanner, finding.rule, finding.path):
        return False
    if entry.scanner == "trivy":
        return entry.package == finding.package
    if entry.scanner == "semgrep":
        lines = read("", finding.path, finding.line, finding.end_line)
        return normalise_code(lines) == entry.code
    if entry.fingerprints:
        return finding.fingerprint in entry.fingerprints
    # A pattern describes one whole line, so a secret that spans lines never matches.
    if finding.line != finding.end_line:
        return False
    text = read(finding.commit, finding.path, finding.line, finding.line).rstrip("\r")
    return re.fullmatch(entry.line_pattern, text) is not None


def evaluate(
    scans: Sequence[str],
    reports: Path,
    ignores: Path,
    today: date,
    read: LineReader,
    source: Path | None = None,
) -> Outcome:
    """Apply the gate's rules to the reports of ``scans``."""
    entries, failures = load_ignores(ignores, today)
    findings: dict[str, list[Finding]] = {}
    unread: set[str] = set()
    for scan in scans:
        scanner, names = SCANS[scan]
        for name in names:
            try:
                findings[name] = read_report(reports / name)
            except ReportError as error:
                failures.append(str(error))
                unread.add(scanner)

    ignored: list[tuple[Finding, Ignore]] = []
    blocking: list[Finding] = []
    matched: dict[int, set[str]] = {}
    for found in findings.values():
        for finding in found:
            if not finding.blocks:
                continue
            entry = next((one for one in entries if covers(one, finding, read)), None)
            if entry is None:
                blocking.append(finding)
            else:
                ignored.append((finding, entry))
                matched.setdefault(entry.number, set()).add(finding.fingerprint)
    failures.extend(f"not ignored: {finding.describe()}" for finding in blocking)

    # An entry that covers nothing is stale; one scanner's entries are judged only if it ran.
    scanned = {SCANS[scan][0] for scan in scans} - unread
    for entry in entries:
        if entry.scanner not in scanned:
            continue
        if entry.number not in matched:
            failures.append(f"covers nothing, remove it: {entry.describe()}")
        elif set(entry.fingerprints) - matched[entry.number]:
            failures.append(f"lists fingerprints that match nothing: {entry.describe()}")

    if source is not None and "deps" in scans:
        failures.extend(
            f"{path.relative_to(source)} holds a `{INLINE_IGNORE}` comment; use the ignore file"
            for path in sorted(source.rglob("Dockerfile*"))
            if INLINE_IGNORE in path.read_text(errors="replace")
        )
    return Outcome(findings, ignored, blocking, failures)


def summary(outcome: Outcome) -> str:
    """Return counts per report, each ignored finding with its reason, then each failure."""
    lines = ["", "Findings per report (severity: total, of which with a fix):"]
    for name, found in outcome.findings.items():
        if name.startswith("sbom-"):
            continue
        counts = Counter(finding.severity for finding in found)
        fixable = Counter(finding.severity for finding in found if finding.fixable)
        parts = [f"{one} {counts[one]} ({fixable[one]})" for one in SEVERITIES if counts[one]]
        lines.append(f"  {name:26} {', '.join(parts) or 'none'}")
    if outcome.ignored:
        lines.append(f"\nIgnored ({len(outcome.ignored)} findings):")
        by_entry: Counter[Ignore] = Counter(entry for _, entry in outcome.ignored)
        for entry, count in sorted(by_entry.items(), key=lambda item: item[0].number):
            lines.append(f"  {count} x {entry.describe()}")
            lines.append(f"      {entry.reason} (owner {entry.owner}, expires {entry.expires})")
    if outcome.failures:
        lines.append(f"\nFAIL: {len(outcome.failures)} problems")
        lines.extend(f"  {failure}" for failure in outcome.failures)
    else:
        lines.append("\nPASS")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the gate. Return 0 if it passes and 1 if it does not."""
    parser = argparse.ArgumentParser(description="Decide whether a security scan passes.")
    parser.add_argument("--reports", type=Path, required=True, help="the scanners' JSON reports")
    parser.add_argument("--ignores", type=Path, required=True, help="security/ignores.toml")
    parser.add_argument("--source", type=Path, required=True, help="the exported files")
    parser.add_argument("--history", type=Path, required=True, help="the repository's history")
    parser.add_argument("--scan", nargs="+", choices=sorted(SCANS), required=True)
    args = parser.parse_args(argv)
    outcome = evaluate(
        args.scan,
        args.reports,
        args.ignores,
        datetime.now(UTC).date(),
        line_reader(args.source, args.history),
        args.source,
    )
    print(summary(outcome))
    return 1 if outcome.failures else 0


if __name__ == "__main__":
    sys.exit(main())
