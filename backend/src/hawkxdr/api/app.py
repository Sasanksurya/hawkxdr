"""FastAPI application factory."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import structlog
from fastapi import FastAPI

from hawkxdr.api import health
from hawkxdr.api.middleware import RequestContextMiddleware
from hawkxdr.api.resources import Resources
from hawkxdr.api.v1.router import router as v1_router
from hawkxdr.core import metrics, tracing
from hawkxdr.core.logging import configure_logging
from hawkxdr.core.metric_catalogue import (
    AUTH_FAILURES,
    GUARD_DECISIONS,
    INTAKE_EVENTS,
    INTAKE_REQUESTS,
)
from hawkxdr.core.settings import ApiSettings

log = structlog.get_logger(__name__)


def create_app(settings: ApiSettings | None = None) -> FastAPI:
    """Build the API. Raises immediately if required configuration is missing."""
    config = settings or ApiSettings()
    configure_logging(config.log_level)
    tracing.configure("hawkxdr-api")
    for surface in ("events", "guard", "agent_tokens"):
        metrics.zero(INTAKE_REQUESTS, surface=surface)
    metrics.zero(INTAKE_EVENTS)
    metrics.zero(AUTH_FAILURES, surface="api")
    metrics.zero(AUTH_FAILURES, surface="operator")
    metrics.zero(GUARD_DECISIONS, surface="api", outcome="enforced")

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        resources = Resources.create(config)
        app.state.resources = resources
        log.info("api_started")
        try:
            yield
        finally:
            await resources.close()
            tracing.flush()
            log.info("api_stopped")

    app = FastAPI(title="HawkXDR", version="0.1.0", lifespan=lifespan)
    app.add_middleware(RequestContextMiddleware)
    app.include_router(health.router)
    app.include_router(v1_router)
    tracing.instrument_api(app)
    return app
