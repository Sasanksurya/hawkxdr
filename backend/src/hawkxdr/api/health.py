"""Liveness and readiness probes, served at the root for orchestrators."""

import asyncio
from collections.abc import Awaitable
from typing import Literal

import structlog
from fastapi import APIRouter, Request, Response, status
from opentelemetry.instrumentation.utils import suppress_instrumentation
from pydantic import BaseModel
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine

from hawkxdr.api.resources import get_resources

router = APIRouter(tags=["health"])
log = structlog.get_logger(__name__)

CheckResult = Literal["ok", "failed"]


class Liveness(BaseModel):
    """Liveness response."""

    status: Literal["ok"] = "ok"


class Readiness(BaseModel):
    """Readiness response. Failure details go to the log, not to the caller."""

    status: Literal["ready", "not_ready"]
    checks: dict[str, CheckResult]


async def _ping_postgres(engine: AsyncEngine) -> None:
    async with engine.connect() as connection:
        await connection.execute(text("SELECT 1"))


async def _check(name: str, probe: Awaitable[object], timeout_seconds: float) -> CheckResult:
    try:
        async with asyncio.timeout(timeout_seconds):
            await probe
    except Exception as error:
        log.warning("readiness_check_failed", check=name, error=type(error).__name__)
        return "failed"
    return "ok"


@router.get("/healthz")
async def healthz() -> Liveness:
    """Report that the process is up. Checks no dependencies."""
    return Liveness()


@router.get("/readyz", responses={503: {"model": Readiness}})
async def readyz(request: Request, response: Response) -> Readiness:
    """Report whether Postgres and Redis are reachable."""
    resources = get_resources(request.app)
    limit = resources.settings.readiness_timeout_seconds
    # Probes are frequent and uninteresting; keep them out of the traces.
    with suppress_instrumentation():
        postgres, redis = await asyncio.gather(
            _check("postgres", _ping_postgres(resources.engine), limit),
            _check("redis", resources.redis.ping(), limit),
        )
    checks: dict[str, CheckResult] = {"postgres": postgres, "redis": redis}
    ready = all(result == "ok" for result in checks.values())
    if not ready:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return Readiness(status="ready" if ready else "not_ready", checks=checks)
