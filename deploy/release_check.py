"""Check that a release tag may be released, and take its text from CHANGELOG.md.

``.github/workflows/release.yml`` runs this before it builds anything. Before tagging, run it
yourself on an up-to-date ``main``; it reads files and git, and changes nothing::

    git fetch origin && python3 deploy/release_check.py --tag v0.1.0

It needs only Python 3.12 and git.
"""

import argparse
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAIN = "origin/main"
TAG = re.compile(r"v((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))")
API = "backend/src/hawkxdr/api/app.py"
API_VERSION = re.compile(r'\bFastAPI\([^)]*\bversion="([^"]+)"')


class Refused(Exception):
    """The tag must not be released."""


def tag_version(tag: str) -> str:
    """Return the version a tag names: ``v1.2.3`` and nothing else, so no ``v1.2.3-rc1``."""
    match = TAG.fullmatch(tag)
    if match is None:
        raise Refused(f"the tag {tag!r} is not of the form v1.2.3")
    return match[1]


def package_versions(root: Path) -> dict[str, str]:
    """Return the version each released part states, by file."""
    versions = {
        name: str(tomllib.loads((root / name).read_text())["project"]["version"])
        for name in ("sdk/pyproject.toml", "backend/pyproject.toml")
    }
    versions["console/package.json"] = str(
        json.loads((root / "console/package.json").read_text())["version"]
    )
    stated = API_VERSION.search((root / API).read_text())
    if stated is None:
        raise Refused(f"no API version found in {API}")
    versions[API] = stated[1]
    return versions


def release_text(changelog: str, version: str) -> str:
    """Return the text under ``## [version] - date``, up to the next version."""
    heading = re.compile(rf"^## \[{re.escape(version)}\] - \d{{4}}-\d{{2}}-\d{{2}}$", re.MULTILINE)
    found = heading.search(changelog)
    if found is None:
        raise Refused(f"CHANGELOG.md has no dated section for {version}")
    text = re.split(r"^## ", changelog[found.end() :], maxsplit=1, flags=re.MULTILINE)[0].strip()
    if not text:
        raise Refused(f"the CHANGELOG.md section for {version} is empty")
    return text + "\n"


def is_on_main(root: Path) -> bool:
    """Whether the checked-out commit is part of ``origin/main``. An error counts as no."""
    git = ["git", "-C", str(root), "merge-base", "--is-ancestor", "HEAD", MAIN]
    return subprocess.run(git, check=False).returncode == 0  # noqa: S603 - fixed arguments


def check(root: Path, tag: str) -> str:
    """Return the release text for ``tag``, or raise :class:`Refused`."""
    version = tag_version(tag)
    wrong = {name: found for name, found in package_versions(root).items() if found != version}
    if wrong:
        listed = ", ".join(f"{name} says {found}" for name, found in wrong.items())
        raise Refused(f"the tag {tag} does not match the packages: {listed}")
    if not is_on_main(root):
        raise Refused(f"the tagged commit is not on {MAIN}")
    return release_text((root / "CHANGELOG.md").read_text(), version)


def main() -> int:
    """Check one tag. Exits 1, with the reason, when it must not be released."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--tag", required=True)
    parser.add_argument("--notes", type=Path, help="write the release text here")
    arguments = parser.parse_args()
    try:
        text = check(ROOT, arguments.tag)
    except Refused as refused:
        print(f"release refused: {refused}", file=sys.stderr)
        return 1
    if arguments.notes is not None:
        arguments.notes.write_text(text)
    print(f"{arguments.tag} may be released")
    return 0


if __name__ == "__main__":
    sys.exit(main())
