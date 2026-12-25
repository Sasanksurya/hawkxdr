"""``POST /v1/events``: authenticate the raw bytes, then validate, then store."""

from typing import Annotated

import structlog
from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials
from opentelemetry import trace

from hawkxdr.api import signed
from hawkxdr.api.resources import Resources
from hawkxdr.api.schemas import ValidationIssue
from hawkxdr.api.v1.events import ingest
from hawkxdr.api.v1.events.schemas import EventBatch, IngestResponse
from hawkxdr.core import metrics
from hawkxdr.core.metric_catalogue import INTAKE_EVENTS
from hawkxdr.tenants.service import VerifiedKey

REQUIRED_SCOPE = "events:write"

router = APIRouter(tags=["events"])
log = structlog.get_logger(__name__)


def _parse(body: bytes, resources: Resources) -> EventBatch | JSONResponse:
    settings = resources.settings
    batch = signed.parse(EventBatch, body)
    if isinstance(batch, JSONResponse):
        return batch
    if len(batch.events) > settings.intake_max_batch_events:
        message = f"at most {settings.intake_max_batch_events} events per batch"
        return signed.invalid([ValidationIssue(loc=["events"], msg=message, type="too_long")])
    for index, event in enumerate(batch.events):
        if event.attributes_size() > settings.intake_max_attributes_bytes:
            message = f"at most {settings.intake_max_attributes_bytes} bytes of attributes"
            location: list[str | int] = ["events", index, "attributes"]
            return signed.invalid([ValidationIssue(loc=location, msg=message, type="too_long")])
    return batch


async def _store(
    resources: Resources, identity: VerifiedKey, body: bytes
) -> IngestResponse | JSONResponse:
    span = trace.get_current_span()
    if await resources.backlog_gate.overloaded() or await resources.outbox_gate.overloaded():
        span.set_attribute("hawkxdr.outcome", "backpressure")
        log.warning("intake_backpressure", org_id=str(identity.org_id))
        return signed.busy(resources.settings.backpressure_retry_after_seconds)
    batch = _parse(body, resources)
    if isinstance(batch, JSONResponse):
        return batch
    results = await ingest.store_events(
        resources.sessions, identity.org_id, identity.app_id, batch.events
    )
    span.set_attributes({"hawkxdr.outcome": "accepted", "hawkxdr.count": len(results)})
    for result in results:
        metrics.add(INTAKE_EVENTS, outcome=result.status)
    return IngestResponse(results=results)


@router.post(
    "/events",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=IngestResponse,
    responses=signed.responses(
        "A dependency is unavailable or processing is behind. Retry later.", throttled=True
    ),
    openapi_extra=signed.openapi_extra(EventBatch),
)
async def ingest_events(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(signed.bearer)],
) -> IngestResponse | JSONResponse:
    """Accept a signed batch of events. The API key needs the `events:write` scope.

    Resubmitting an `event_id` is safe: it is reported as `duplicate` and not stored
    again. Sign each attempt afresh, since a nonce is accepted only once.
    """
    return await signed.handle(
        request,
        credentials,
        surface="events",
        scope=REQUIRED_SCOPE,
        max_bytes=lambda resources: resources.settings.intake_max_body_bytes,
        work=_store,
    )
