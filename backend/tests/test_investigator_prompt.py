"""A prompt file may not change without a new version name."""

import hashlib
from pathlib import Path

from hawkxdr.investigator import prompt

# One pinned hash per released version. To change the prompt, add a NEW version file and a new
# line here; never edit a hash to match an edited file.
PINNED = {
    "investigator_v1": "8a60aed2c8bf0783cb153b42c0ef67753b5fd9f96577a2d106766ac22ee04c73",
    "investigator_v2": "746b9222e7e91a4bd343071468f46e4f5422898aaf959eeddd44af25a905567a",
}


def test_the_current_prompt_matches_its_pinned_hash() -> None:
    current = prompt.load()
    assert current.version in PINNED, "a new prompt version needs a pinned hash"
    assert current.sha256 == PINNED[current.version], (
        "the prompt file changed without a new version: bump VERSION and pin the new hash"
    )


def test_every_prompt_file_is_pinned_and_matches() -> None:
    folder = Path(prompt.__file__).parent / "prompts"
    found = {
        path.stem: hashlib.sha256(path.read_bytes()).hexdigest() for path in folder.glob("*.md")
    }
    assert found == PINNED
