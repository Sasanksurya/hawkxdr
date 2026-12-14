"""The Alembic helper reports why it failed, and retries only a lost connection."""

import subprocess
from typing import Any

import pytest

from tests.conftest import AlembicError, Postgres, alembic


def _count_runs(monkeypatch: pytest.MonkeyPatch) -> list[Any]:
    runs: list[Any] = []
    real = subprocess.run

    def run(*args: Any, **kwargs: Any) -> Any:
        runs.append(args)
        return real(*args, **kwargs)

    monkeypatch.setattr(subprocess, "run", run)
    return runs


def test_unreachable_server_is_retried_once_and_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    runs = _count_runs(monkeypatch)
    # Nothing listens on port 1.
    with pytest.raises(AlembicError) as failed:
        alembic("postgresql+asyncpg://owner:s3cret@127.0.0.1:1/db", "upgrade", "head")
    assert len(runs) == 2
    assert "ConnectionRefusedError" in str(failed.value)
    assert "s3cret" not in str(failed.value)


def test_migration_error_is_raised_at_once(
    postgres: Postgres, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs = _count_runs(monkeypatch)
    # A wrong password reaches the server, so it is not a lost connection.
    with pytest.raises(AlembicError) as failed:
        alembic(postgres.url("hawkxdr_app", "wrong-s3cret"), "upgrade", "head")
    assert len(runs) == 1
    assert "password authentication failed" in str(failed.value)
    assert "wrong-s3cret" not in str(failed.value)
