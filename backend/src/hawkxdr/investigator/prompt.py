"""The versioned prompt: a file in the repository, its hash stored with each result."""

import hashlib
from dataclasses import dataclass
from pathlib import Path

VERSION = "investigator_v1"
_FILE = Path(__file__).parent / "prompts" / f"{VERSION}.md"


@dataclass(frozen=True, slots=True)
class Prompt:
    """The system prompt, its version name and the SHA-256 of its exact bytes."""

    version: str
    text: str
    sha256: str


def load() -> Prompt:
    """Read the prompt file of the current version."""
    data = _FILE.read_bytes()
    return Prompt(VERSION, data.decode(), hashlib.sha256(data).hexdigest())
