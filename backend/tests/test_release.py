"""The release check (deploy/release_check.py) and the scripts inside release.yml.

The workflow runs only on a real tag, so its scripts are taken out of the file and run here with
stand-ins for ``docker`` and ``gh`` that record what they are asked to do.
"""

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import release_check
import yaml  # type: ignore[import-untyped]

ROOT = Path(__file__).resolve().parents[2]
TEXT = (ROOT / ".github/workflows/release.yml").read_text()
JOBS: dict[str, dict[str, Any]] = yaml.safe_load(TEXT)["jobs"]
COMMIT = "a" * 40
NOT_FOUND = "Error response from daemon: error from registry: denied"


def script(job: str, name: str) -> str:
    """Return one named step's script."""
    return str(next(step["run"] for step in JOBS[job]["steps"] if step.get("name") == name))


def run(
    text: str, folder: Path, stand_ins: dict[str, str], **env: str
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    """Run a step as GitHub does, with these programs in front, and return their calls too."""
    programs = folder / "bin"
    programs.mkdir()
    calls = folder / "calls"
    calls.touch()
    for program, body in stand_ins.items():
        path = programs / program
        path.write_text(f'#!/usr/bin/env bash\necho "{program} $*" >> "{calls}"\n{body}\n')
        path.chmod(0o755)
    bash = shutil.which("bash") or "bash"
    done = subprocess.run(
        [bash, "--noprofile", "--norc", "-eo", "pipefail", "-c", text],
        cwd=folder,
        env={"PATH": f"{programs}:{os.environ['PATH']}", "HOME": str(folder), **env},
        capture_output=True,
        text=True,
        check=False,
    )
    return done, calls.read_text().splitlines()


def test_the_tag_must_match_every_package_and_have_a_changelog_text() -> None:
    versions = release_check.package_versions(ROOT)
    assert len(versions) == 4
    assert len(set(versions.values())) == 1, versions
    version = versions["sdk/pyproject.toml"]
    assert release_check.release_text((ROOT / "CHANGELOG.md").read_text(), version)
    with pytest.raises(release_check.Refused, match="does not match"):
        release_check.check(ROOT, "v999.0.0")


@pytest.mark.parametrize("tag", ["0.1.0", "v0.1", "v0.1.0-rc1", "v0.1.0.1", "v01.1.0", "v0.1.0\n"])
def test_only_a_plain_version_is_a_release_tag(tag: str) -> None:
    with pytest.raises(release_check.Refused):
        release_check.tag_version(tag)


def test_the_release_text_is_one_version_and_never_empty() -> None:
    changelog = "# C\n\n## [0.2.0] - 2027-01-01\n\n- new\n\n## [0.1.0] - 2026-12-27\n\n- old\n"
    assert release_check.release_text(changelog, "0.2.0") == "- new\n"
    assert release_check.release_text(changelog, "0.1.0") == "- old\n"
    for text in ("## [0.1.0] - unreleased\n\n- x\n", "## [0.1.0] - 2026-12-27\n\n## [0.0.1]\n"):
        with pytest.raises(release_check.Refused):
            release_check.release_text(text, "0.1.0")


def test_a_commit_that_is_not_on_main_is_refused(tmp_path: Path) -> None:
    def git(*arguments: str) -> None:
        identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        command = ["git", "-C", str(tmp_path), *identity, *arguments]
        subprocess.run(command, check=True, capture_output=True)

    git("init", "-b", "main")
    git("commit", "--allow-empty", "-m", "one")
    assert not release_check.is_on_main(tmp_path)  # no origin/main: it cannot be told
    git("update-ref", "refs/remotes/origin/main", "HEAD")
    assert release_check.is_on_main(tmp_path)
    git("commit", "--allow-empty", "-m", "two")
    assert not release_check.is_on_main(tmp_path)


def test_each_job_may_do_only_what_it_needs() -> None:
    assert yaml.safe_load(TEXT)["permissions"] == {}
    assert {name: job["permissions"] for name, job in JOBS.items()} == {
        "check": {"contents": "read"},
        "sdk": {"contents": "read"},
        "images": {"contents": "read"},
        "publish-images": {"packages": "write"},
        "release": {"contents": "write"},
    }
    for name, job in JOBS.items():
        for step in job["steps"]:
            assert "${{" not in step.get("run", ""), f"{name}: a value pasted into a script"
            if "uses" in step:
                assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", step["uses"])
            if "checkout" in step.get("uses", ""):
                assert name not in {"publish-images", "release"}
                assert step["with"]["persist-credentials"] is False
    secrets = re.findall(r"secrets\.(\w+)", TEXT)
    assert set(secrets) == {"GITHUB_TOKEN"}


PUSH = script("publish-images", "Push the images that are not there yet")
PUSH_ENV = {
    "ACTOR": "someone",
    "COMMIT": COMMIT,
    "OWNER": "SomeOne",
    "REGISTRY_TOKEN": "t",
    "VERSION": "0.1.0",
}


def docker(pull: str, revision: str = "") -> str:
    """Return a stand-in whose ``pull`` runs ``pull`` and whose images carry ``revision``."""
    return f'case "$1" in pull) {pull} ;; image) echo "{revision}" ;; login) cat > token ;; esac'


def test_a_first_run_pushes_both_images(tmp_path: Path) -> None:
    done, calls = run(
        PUSH, tmp_path, {"docker": docker(f"echo '{NOT_FOUND}' >&2; exit 1")}, **PUSH_ENV
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert [call for call in calls if call.startswith("docker push")] == [
        "docker push ghcr.io/someone/hawkxdr-api:0.1.0",
        "docker push ghcr.io/someone/hawkxdr-console:0.1.0",
    ]
    assert calls[-1] == "docker logout ghcr.io"


def test_a_second_run_pushes_only_what_is_missing(tmp_path: Path) -> None:
    pull = f"case \"$*\" in *api*) ;; *) echo '{NOT_FOUND}' >&2; exit 1 ;; esac"
    done, calls = run(PUSH, tmp_path, {"docker": docker(pull, COMMIT)}, **PUSH_ENV)
    assert done.returncode == 0, done.stdout + done.stderr
    assert [call for call in calls if call.startswith("docker push")] == [
        "docker push ghcr.io/someone/hawkxdr-console:0.1.0"
    ]


@pytest.mark.parametrize(
    ("pull", "revision"),
    [("true", "b" * 40), ("true", ""), ("echo 'connection refused' >&2; exit 1", COMMIT)],
    ids=["another commit", "no commit named", "the registry does not answer"],
)
def test_nothing_is_pushed_over_an_unknown_image(tmp_path: Path, pull: str, revision: str) -> None:
    done, calls = run(PUSH, tmp_path, {"docker": docker(pull, revision)}, **PUSH_ENV)
    assert done.returncode != 0
    assert not [call for call in calls if call.startswith("docker push")]


@pytest.mark.parametrize(
    ("answer", "allowed"),
    [("HTTP/2.0 404 Not Found", True), ("HTTP/2.0 200 OK", False), ("", False)],
    ids=["no release", "released", "no answer"],
)
def test_the_run_goes_on_only_when_there_is_no_release(
    tmp_path: Path, answer: str, allowed: bool
) -> None:
    text = script("check", "Refuse a release that already exists")
    gh = f"echo '{answer}'; exit {0 if '200' in answer else 1}"
    done, _ = run(text, tmp_path, {"gh": gh}, GH_TOKEN="t", REPOSITORY="o/r", TAG="v0.1.0")
    assert (done.returncode == 0) is allowed, done.stdout


def github(tagged: str) -> str:
    """Return a stand-in for ``gh`` that finds commits only where GitHub does.

    The tag ``v0.1.0`` is on ``tagged`` and a branch of the same name is on another commit. The
    answers are those GitHub gave in December 2026: the short name is the branch, and
    ``tags/v0.1.0`` is refused although the documentation names that form.
    """
    commits = "api repos/o/r/commits"
    return f"""case "$*" in
      "{commits}/refs/tags/v0.1.0 --jq .sha") echo {tagged} ;;
      "{commits}/v0.1.0 --jq .sha" | "{commits}/heads/v0.1.0 --jq .sha" | \\
        "{commits}/refs/heads/v0.1.0 --jq .sha") echo {"c" * 40} ;;
      api*) echo "gh: No commit found for SHA: ${{2#*/commits/}} (HTTP 422)" >&2; exit 1 ;;
    esac"""


@pytest.mark.parametrize("tagged", [COMMIT, "b" * 40], ids=["same commit", "tag moved"])
def test_a_tag_that_moved_since_the_build_is_not_released(tmp_path: Path, tagged: str) -> None:
    text = script("release", "Create the GitHub Release")
    env = {"COMMIT": COMMIT, "GH_TOKEN": "t", "REPOSITORY": "o/r", "TAG": "v0.1.0"}
    done, calls = run(text, tmp_path, {"gh": github(tagged)}, **env)
    created = [call for call in calls if call.startswith("gh release create")]
    assert (done.returncode == 0) is (tagged == COMMIT), done.stdout + done.stderr
    assert (f"now names another commit ({tagged})" in done.stdout) is (tagged != COMMIT)
    assert len(created) == (1 if tagged == COMMIT else 0)
    assert not [call for call in calls if "delete" in call or "edit" in call or "upload" in call]
