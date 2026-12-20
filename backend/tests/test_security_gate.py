"""The security gate (deploy/security_gate.py) and the ignore file it reads.

Most tests feed it made-up reports. The last ones run the pinned secret scanner through
``security/scan.sh`` over a small repository, with the real ``security/ignores.toml``.
"""

import base64
import hashlib
import json
import shutil
import subprocess
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pytest
import security_gate as gate

ROOT = Path(__file__).resolve().parents[2]
TODAY = date(2027, 1, 10)
LATER = TODAY + timedelta(days=30)
ALL_SCANS = ["secrets", "sast", "deps"]


def semgrep_report(*results: dict[str, Any]) -> dict[str, Any]:
    scanned = [
        "backend/src/a.py",
        "sdk/src/b.py",
        "simulator/src/c.py",
        "console/src/d.ts",
        "deploy/docker-compose.yml",
        "security/compose.yml",
    ]
    return {"results": list(results), "errors": [], "paths": {"scanned": scanned}}


def semgrep_result(severity: str, rule: str = "rule-x", line: int = 2) -> dict[str, Any]:
    return {
        "check_id": f"security.semgrep.{rule}",
        "path": "backend/src/a.py",
        "start": {"line": line},
        "end": {"line": line},
        "extra": {"severity": "WARNING", "metadata": {"security-severity": severity}},
    }


def vulnerability(severity: str, fixed: str | None, package: str = "libx") -> dict[str, Any]:
    found = {"VulnerabilityID": "CVE-0000-1", "Severity": severity, "PkgName": package}
    return found if fixed is None else {**found, "FixedVersion": fixed}


def image_report(*found: dict[str, Any]) -> dict[str, Any]:
    target = {"Target": "/img/x.tar (debian 13)", "Class": "os-pkgs"}
    return {"Results": [{**target, "Vulnerabilities": list(found)}]}


def clean_reports() -> dict[str, Any]:
    """Every report a full run writes, with nothing found."""
    return {
        "gitleaks.json": [],
        "semgrep.json": semgrep_report(),
        "trivy-deps.json": {"Results": [{"Target": name} for name in gate.LOCKFILES]},
        "trivy-config.json": {"Results": [{"Target": name} for name in gate.DOCKERFILES]},
        "trivy-image-api.json": image_report(),
        "trivy-image-console.json": image_report(),
        "sbom-api.spdx.json": {"packages": [{"name": "libx"}]},
        "sbom-console.spdx.json": {"packages": [{"name": "libx"}]},
    }


def entry(**changes: object) -> str:
    """One ignore entry for the planted image vulnerability, with ``changes`` (None drops a key)."""
    values: dict[str, object] = {
        "scanner": "trivy",
        "rule": "CVE-0000-1",
        "path": "image:api",
        "package": "libx",
        "reason": "test",
        "owner": "tester",
        "expires": LATER,
        **changes,
    }
    lines = ["[[ignore]]"]
    for key, value in values.items():
        if value is None:
            continue
        lines.append(f"{key} = {value if isinstance(value, date) else json.dumps(value)}")
    return "\n".join(lines) + "\n"


def run_gate(
    tmp_path: Path,
    reports: dict[str, Any],
    ignores: str = "",
    scans: list[str] | None = None,
) -> gate.Outcome:
    directory = tmp_path / "reports"
    directory.mkdir(exist_ok=True)
    for name, data in reports.items():
        content = data if isinstance(data, str) else json.dumps(data)
        (directory / name).write_text(content)
    (tmp_path / "ignores.toml").write_text(ignores)
    source = tmp_path / "source"
    (source / "backend/src").mkdir(parents=True, exist_ok=True)
    (source / "backend/src/a.py").write_text("import x\n    run(query)\n")
    return gate.evaluate(
        scans or ALL_SCANS,
        directory,
        tmp_path / "ignores.toml",
        TODAY,
        gate.line_reader(source, tmp_path),
        source,
    )


def with_vulnerability(severity: str = "HIGH", fixed: str | None = "2.0") -> dict[str, Any]:
    reports = clean_reports()
    reports["trivy-image-api.json"] = image_report(vulnerability(severity, fixed))
    return reports


def test_clean_reports_pass(tmp_path: Path) -> None:
    assert run_gate(tmp_path, clean_reports()).failures == []


@pytest.mark.parametrize("severity", ["HIGH", "CRITICAL"])
def test_a_planted_finding_with_a_fix_fails(tmp_path: Path, severity: str) -> None:
    outcome = run_gate(tmp_path, with_vulnerability(severity))
    assert [f.rule for f in outcome.blocking] == ["CVE-0000-1"]
    assert outcome.failures == [f"not ignored: trivy {severity} CVE-0000-1 (libx) in image:api"]


def test_a_planted_code_finding_fails(tmp_path: Path) -> None:
    reports = clean_reports()
    reports["semgrep.json"] = semgrep_report(semgrep_result("High"))
    assert [f.scanner for f in run_gate(tmp_path, reports).blocking] == ["semgrep"]


def test_a_dockerfile_finding_fails(tmp_path: Path) -> None:
    reports = clean_reports()
    bad = {"ID": "DS-0002", "Severity": "HIGH", "Status": "FAIL"}
    reports["trivy-config.json"]["Results"][0]["Misconfigurations"] = [bad]
    assert [f.rule for f in run_gate(tmp_path, reports).blocking] == ["DS-0002"]


def test_a_finding_with_no_fix_is_counted_and_does_not_fail(tmp_path: Path) -> None:
    outcome = run_gate(tmp_path, with_vulnerability("CRITICAL", fixed=None))
    assert outcome.failures == []
    assert len(outcome.findings["trivy-image-api.json"]) == 1
    assert "CRITICAL 1 (0)" in gate.summary(outcome)


def test_a_medium_finding_with_a_fix_does_not_fail(tmp_path: Path) -> None:
    assert run_gate(tmp_path, with_vulnerability("MEDIUM")).failures == []


def test_an_entry_covers_its_finding_and_it_is_still_printed(tmp_path: Path) -> None:
    outcome = run_gate(tmp_path, with_vulnerability(), entry())
    assert outcome.failures == []
    assert "test (owner tester, expires" in gate.summary(outcome)


def test_an_entry_covers_only_its_package_and_place(tmp_path: Path) -> None:
    for changes in ({"package": "other"}, {"path": "image:console"}, {"rule": "CVE-0000-2"}):
        outcome = run_gate(tmp_path, with_vulnerability(), entry(**changes))
        assert len(outcome.blocking) == 1, changes


def test_an_expired_entry_fails_and_covers_nothing(tmp_path: Path) -> None:
    old = entry(expires=TODAY - timedelta(days=1))
    outcome = run_gate(tmp_path, with_vulnerability(), old)
    assert any("expired on" in failure for failure in outcome.failures)
    assert len(outcome.blocking) == 1


def test_an_entry_is_good_on_the_day_it_expires(tmp_path: Path) -> None:
    assert run_gate(tmp_path, with_vulnerability(), entry(expires=TODAY)).failures == []


def test_an_expiry_too_far_ahead_fails(tmp_path: Path) -> None:
    far = entry(expires=TODAY + timedelta(days=gate.MAX_DAYS + 1))
    outcome = run_gate(tmp_path, with_vulnerability(), far)
    assert any("days ahead" in failure for failure in outcome.failures)


def test_an_unused_entry_fails(tmp_path: Path) -> None:
    outcome = run_gate(tmp_path, clean_reports(), entry())
    assert outcome.failures == [
        "covers nothing, remove it: entry 1: trivy CVE-0000-1 (libx) in image:api"
    ]


def test_an_entry_of_a_scan_that_did_not_run_is_not_called_unused(tmp_path: Path) -> None:
    reports: dict[str, Any] = {"gitleaks.json": []}
    assert run_gate(tmp_path, reports, entry(), scans=["secrets"]).failures == []


@pytest.mark.parametrize("key", ["scanner", "rule", "path", "reason", "owner", "expires"])
def test_an_incomplete_entry_fails(tmp_path: Path, key: str) -> None:
    outcome = run_gate(tmp_path, with_vulnerability(), entry(**{key: None}))
    assert any(failure.startswith("entry 1") for failure in outcome.failures)
    assert len(outcome.blocking) == 1


@pytest.mark.parametrize(
    ("changes", "problem"),
    [
        ({"reason": "  "}, "non-empty"),
        ({"expires": "soon"}, "must be a date"),
        ({"note": "x"}, "unknown keys"),
        ({"scanner": "other"}, "scanner must be"),
        ({"scanner": "gitleaks", "package": None}, "exactly one of"),
        ({"scanner": "semgrep", "package": None}, "missing code"),
        ({"scanner": "gitleaks", "package": None, "line_pattern": "key"}, "start with"),
    ],
)
def test_a_wrong_entry_fails(tmp_path: Path, changes: dict[str, object], problem: str) -> None:
    outcome = run_gate(tmp_path, clean_reports(), entry(**changes))
    assert len(outcome.failures) == 1
    assert problem in outcome.failures[0]


def test_an_unreadable_ignore_file_fails(tmp_path: Path) -> None:
    outcome = run_gate(tmp_path, clean_reports(), "[[ignore]\n")
    assert any("could not be read" in failure for failure in outcome.failures)


def test_a_semgrep_entry_is_about_its_exact_lines(tmp_path: Path) -> None:
    reports = clean_reports()
    reports["semgrep.json"] = semgrep_report(semgrep_result("High"))
    common = {"scanner": "semgrep", "rule": "rule-x", "path": "backend/src/a.py", "package": None}
    assert run_gate(tmp_path, reports, entry(**common, code="run(query)")).failures == []
    changed = run_gate(tmp_path, reports, entry(**common, code="run(other)"))
    assert len(changed.blocking) == 1


@pytest.mark.parametrize("name", sorted(clean_reports()))
def test_a_missing_report_fails(tmp_path: Path, name: str) -> None:
    reports = clean_reports()
    del reports[name]
    assert f"{name} is missing" in run_gate(tmp_path, reports).failures


@pytest.mark.parametrize("name", sorted(clean_reports()))
@pytest.mark.parametrize("content", ["", "  \n", "not json", "{}"])
def test_empty_or_broken_output_fails(tmp_path: Path, name: str, content: str) -> None:
    reports = {**clean_reports(), name: content}
    assert run_gate(tmp_path, reports).failures != []


def test_a_scan_that_skipped_a_part_fails(tmp_path: Path) -> None:
    skipped = clean_reports()
    skipped["semgrep.json"]["paths"]["scanned"].remove("console/src/d.ts")
    skipped["trivy-deps.json"]["Results"].pop()
    skipped["trivy-config.json"]["Results"].pop()
    skipped["trivy-image-api.json"] = {"Results": [{"Target": "x", "Class": "lang-pkgs"}]}
    assert len(run_gate(tmp_path, skipped).failures) == 4


def test_semgrep_errors_fail(tmp_path: Path) -> None:
    reports = clean_reports()
    reports["semgrep.json"]["errors"] = [{"message": "a rule did not parse"}]
    assert any("1 errors" in failure for failure in run_gate(tmp_path, reports).failures)


def test_an_inline_trivy_comment_fails(tmp_path: Path) -> None:
    (tmp_path / "source/console").mkdir(parents=True)
    (tmp_path / "source/console/Dockerfile").write_text("# trivy:ignore:DS-0002\nFROM x\n")
    failures = run_gate(tmp_path, clean_reports()).failures
    assert any("trivy:ignore" in failure for failure in failures)


def test_main_returns_the_verdict(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "gitleaks.json").write_text("[]")
    (tmp_path / "ignores.toml").write_text("")
    args = [
        "--reports", str(tmp_path), "--ignores", str(tmp_path / "ignores.toml"),
        "--source", str(tmp_path), "--history", str(tmp_path), "--scan", "secrets",
    ]  # fmt: skip
    assert gate.main(args) == 0
    (tmp_path / "gitleaks.json").unlink()
    assert gate.main(args) == 1
    assert "gitleaks.json is missing" in capsys.readouterr().out


# --- the real secret scanner with the real ignore file ----------------------------------------

EVAL_FILE = "evals/investigator/baseline.json"


def made_up(label: str) -> str:
    """64 hex characters that look random. No secret, real or fake, is written in this file."""
    return hashlib.sha256(label.encode()).hexdigest()


def aws_key() -> str:
    return "AKIA" + base64.b32encode(hashlib.sha256(b"planted").digest()).decode()[:16]


def git(repo: Path, *args: str) -> None:
    identity = ["-c", "user.name=test", "-c", "user.email=test@example.invalid"]
    command = [shutil.which("git") or "git", "-C", str(repo), *identity, *args]
    subprocess.run(command, check=True, capture_output=True)


def scan_with_gitleaks(repo: Path, work: Path) -> gate.Outcome:
    """Run the scan exactly as security/scan.sh does, then the gate with the real ignore file."""
    scanned = subprocess.run(
        [str(ROOT / "security/scan.sh"), "gitleaks", str(repo / ".git")],
        check=True,
        capture_output=True,
        timeout=600,
    )
    reports = work / "reports"
    reports.mkdir()
    (reports / "gitleaks.json").write_bytes(scanned.stdout)
    return gate.evaluate(
        ["secrets"],
        reports,
        ROOT / "security/ignores.toml",
        date.today(),
        gate.line_reader(repo, repo / ".git"),
    )


def eval_repo(tmp_path: Path, planted: list[str]) -> tuple[Path, list[str]]:
    """Make a repository holding a real eval result file with ``planted`` lines added to it."""
    repo = tmp_path / "repo"
    (repo / EVAL_FILE).parent.mkdir(parents=True)
    lines = (ROOT / EVAL_FILE).read_text().split("\n")
    at = next(number for number, line in enumerate(lines) if '"cache_key"' in line)
    lines[at:at] = planted
    (repo / EVAL_FILE).write_text("\n".join(lines))
    git(repo, "init", "--quiet", "--initial-branch=main")
    git(repo, "add", "-A")
    git(repo, "commit", "--quiet", "-m", "eval results")
    return repo, lines


def test_a_planted_key_in_an_eval_result_file_is_reported(tmp_path: Path) -> None:
    planted = [
        f'   "api_key": "{made_up("another field")}",',
        f'   "cache_key": "ghp_{made_up("another kind")[:36]}",',
        f'   "cache_key": "{made_up("a harmless one")}", "aws": "{aws_key()}",',
        f'   "note": "aws_access_key_id = {aws_key()}",',
    ]
    repo, lines = eval_repo(tmp_path, planted)
    outcome = scan_with_gitleaks(repo, tmp_path)

    reported = {lines[finding.line - 1] for finding in outcome.blocking}
    assert reported == set(planted)
    # The file's own cache keys are passed over, and nothing else is.
    assert len(outcome.ignored) > 50
    assert all('"cache_key"' in lines[finding.line - 1] for finding, _ in outcome.ignored)


def test_keys_typed_while_resolving_a_merge_are_reported(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    names = ["first.txt", "second.txt"]
    git(repo, "init", "--quiet", "--initial-branch=main")

    def commit(text: str) -> None:
        for name in names:
            (repo / name).write_text(f"{text}\n")
        git(repo, "add", "-A")
        git(repo, "commit", "--quiet", "-m", "change")

    commit("base")
    git(repo, "checkout", "--quiet", "-b", "other")
    commit("theirs")
    git(repo, "checkout", "--quiet", "main")
    commit("ours")
    with pytest.raises(subprocess.CalledProcessError):
        git(repo, "merge", "other")
    commit(f"aws_access_key_id = {aws_key()}")

    outcome = scan_with_gitleaks(repo, tmp_path)
    assert sorted(finding.path for finding in outcome.blocking) == names
