"""The admin CLI, end to end."""

import asyncio
import io
import logging
from contextlib import redirect_stderr

import pytest
from typer.testing import CliRunner

from hawkxdr.core.db.engine import create_engine, create_session_factory
from hawkxdr.core.logging import configure_logging
from hawkxdr.core.settings import DatabaseSettings
from hawkxdr.tenants import service
from hawkxdr.tenants.cli import app
from tests.conftest import Postgres, restored_logging

runner = CliRunner()


def _invoke(*args: str) -> dict[str, str]:
    result = runner.invoke(app, list(args))
    assert result.exit_code == 0, result.output
    return dict(line.split(": ", 1) for line in result.stdout.splitlines() if ": " in line)


def _is_valid(url: str, raw: str) -> bool:
    async def verify() -> bool:
        engine = create_engine(DatabaseSettings(database_url=url))
        try:
            return await service.verify_api_key(create_session_factory(engine), raw) is not None
        finally:
            await engine.dispose()

    return asyncio.run(verify())


def test_full_key_lifecycle(monkeypatch: pytest.MonkeyPatch, postgres: Postgres) -> None:
    monkeypatch.setenv("DATABASE_URL", postgres.app_url)
    org = _invoke("create-org", "Acme")["org_id"]
    application = _invoke("create-app", "--org-id", org, "web")["app_id"]
    issued = _invoke(
        "issue-api-key", "--org-id", org, "--app-id", application, "--name", "ci",
        "--scope", "events:write", "--expires-in-days", "7",
    )  # fmt: skip
    assert _is_valid(postgres.app_url, issued["api_key"])

    rotated = _invoke("rotate-api-key", "--org-id", org, "--key-id", issued["key_id"])
    assert _is_valid(postgres.app_url, issued["api_key"])
    _invoke("revoke-api-key", "--org-id", org, "--key-id", issued["key_id"], "--actor", "ana")
    assert not _is_valid(postgres.app_url, issued["api_key"])
    assert _is_valid(postgres.app_url, rotated["api_key"])


def test_refusal_exits_nonzero(monkeypatch: pytest.MonkeyPatch, postgres: Postgres) -> None:
    monkeypatch.setenv("DATABASE_URL", postgres.app_url)
    missing = "00000000-0000-0000-0000-000000000000"
    result = runner.invoke(app, ["create-app", "--org-id", missing, "web"])
    assert result.exit_code == 1
    assert "organization not found" in result.output


def test_logging_is_put_back_after_a_command() -> None:
    """Commands and servers change process-wide logging; the next test must not inherit it."""
    root, server = logging.getLogger(), logging.getLogger("uvicorn.error")
    level = server.level
    stream = io.StringIO()
    with restored_logging(), redirect_stderr(stream):
        configure_logging()
        server.setLevel(logging.CRITICAL)
        assert any(getattr(h, "stream", None) is stream for h in root.handlers)
    assert not any(getattr(h, "stream", None) is stream for h in root.handlers)
    assert server.level == level


def test_missing_configuration_is_named(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DATABASE_URL", raising=False)
    result = runner.invoke(app, ["create-org", "Acme"])
    assert result.exit_code == 2
    assert "DATABASE_URL" in result.output
