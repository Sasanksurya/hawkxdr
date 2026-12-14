"""Health probes, request IDs, configuration and shutdown."""

import json
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import httpx
import pytest
from pydantic import ValidationError

from hawkxdr.api.app import create_app
from hawkxdr.api.resources import get_resources
from hawkxdr.core.settings import ApiSettings, MigrationSettings

# Nothing listens on port 1.
DOWN_DATABASE = "postgresql+asyncpg://hawkxdr_app:unused@127.0.0.1:1/hawkxdr"
DOWN_REDIS = "redis://127.0.0.1:1/0"


@asynccontextmanager
async def client_for(settings: ApiSettings) -> AsyncIterator[httpx.AsyncClient]:
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield client


async def test_healthz_is_200(api_settings: ApiSettings) -> None:
    async with client_for(api_settings) as client:
        response = await client.get("/healthz")
    assert (response.status_code, response.json()) == (200, {"status": "ok"})


async def test_readyz_is_200_when_dependencies_are_up(api_settings: ApiSettings) -> None:
    async with client_for(api_settings) as client:
        response = await client.get("/readyz")
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "checks": {"postgres": "ok", "redis": "ok"}}


@pytest.mark.parametrize(
    ("field", "url", "failed"),
    [("database_url", DOWN_DATABASE, "postgres"), ("redis_url", DOWN_REDIS, "redis")],
)
async def test_readyz_is_503_when_a_dependency_is_down(
    api_settings: ApiSettings, field: str, url: str, failed: str
) -> None:
    values = {
        "database_url": api_settings.database_url,
        "redis_url": api_settings.redis_url,
        field: url,
    }
    async with client_for(ApiSettings.model_validate(values)) as client:
        ready = await client.get("/readyz")
        alive = await client.get("/healthz")
    assert ready.status_code == 503
    assert ready.json()["checks"][failed] == "failed"
    assert alive.status_code == 200


@pytest.mark.parametrize(
    ("supplied", "echoed"), [("abc-123", True), ("bad id\twith spaces", False), ("x" * 129, False)]
)
async def test_request_id(api_settings: ApiSettings, supplied: str, echoed: bool) -> None:
    async with client_for(api_settings) as client:
        response = await client.get("/healthz", headers={"X-Request-ID": supplied})
    assert (response.headers["x-request-id"] == supplied) is echoed


async def test_logs_are_json_with_request_id(
    api_settings: ApiSettings, capsys: pytest.CaptureFixture[str]
) -> None:
    async with client_for(api_settings) as client:
        await client.get("/healthz", headers={"X-Request-ID": "trace-me"})
        logging.getLogger("uvicorn.error").warning("third party")
    records = [json.loads(line) for line in capsys.readouterr().err.splitlines()]
    completed = next(r for r in records if r["event"] == "request_completed")
    assert (completed["request_id"], completed["status"]) == ("trace-me", 200)
    assert any(r["event"] == "third party" for r in records)


async def test_shutdown_closes_pools(api_settings: ApiSettings) -> None:
    app = create_app(api_settings)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            await client.get("/readyz")
        engine = get_resources(app).engine
        pool = engine.pool
    assert engine.pool is not pool  # dispose() replaces the pool


@pytest.mark.parametrize("missing", ["DATABASE_URL", "REDIS_URL"])
def test_missing_required_variable_fails_fast(
    monkeypatch: pytest.MonkeyPatch, missing: str
) -> None:
    monkeypatch.setenv("DATABASE_URL", DOWN_DATABASE)
    monkeypatch.setenv("REDIS_URL", DOWN_REDIS)
    monkeypatch.delenv(missing)
    with pytest.raises(ValidationError, match=missing.lower()):
        ApiSettings()


def test_migration_url_is_required(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MIGRATION_DATABASE_URL", raising=False)
    with pytest.raises(ValidationError, match="migration_database_url"):
        MigrationSettings()


def test_startup_error_does_not_print_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://u:hunter2@db/x")
    monkeypatch.delenv("REDIS_URL", raising=False)
    with pytest.raises(ValidationError) as error:
        ApiSettings()
    assert "hunter2" not in str(error.value)
