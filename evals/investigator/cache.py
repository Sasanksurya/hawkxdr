"""A per-run result cache on disk, so a run can stop and resume and a model is never paid twice."""

import json
import os
import tempfile
from pathlib import Path
from typing import Any


class Cache:
    """Files named by a SHA-256 key. A damaged file is a miss, never an error."""

    def __init__(self, directory: Path) -> None:
        """Use ``directory``, created on first write."""
        self.directory = directory

    def _path(self, key: str) -> Path:
        if len(key) != 64 or not all(c in "0123456789abcdef" for c in key):
            raise ValueError("a cache key is 64 hex characters")
        return self.directory / f"{key}.json"

    def get(self, key: str) -> dict[str, Any] | None:
        """Return the stored entry, or ``None``."""
        try:
            data = json.loads(self._path(key).read_text())
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def put(self, key: str, entry: dict[str, Any]) -> None:
        """Store ``entry`` atomically."""
        self.directory.mkdir(parents=True, exist_ok=True)
        handle, name = tempfile.mkstemp(dir=self.directory, suffix=".tmp")
        try:
            with os.fdopen(handle, "w") as stream:
                json.dump(entry, stream, sort_keys=True)
            Path(name).replace(self._path(key))
        except BaseException:
            Path(name).unlink(missing_ok=True)
            raise
