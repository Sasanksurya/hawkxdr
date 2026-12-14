"""``POST /v1/events``: authenticate the raw bytes, then validate, then store.

The body is not declared as a parameter, because FastAPI would parse it before
authentication. Its schema is added to OpenAPI by hand instead.
"""

from typing import Annotated, Any

import structlog
from fastapi import APIRouter, Depends, Request, status
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from opentelemetry import trace
from pydantic import ValidationError
from sqlalchemy.exc import DBAPIError, SQLAlchemyError

from hawkxdr.api.resources import Resources, get_resources
from hawkxdr.api.v1.events import auth, ingest
from hawkxdr.api.v1.events.schemas import (
    ErrorResponse,
    EventBatch,
    IngestResponse,
    ValidationErrorResponse,
    ValidationIssue,
)
from hawkxdr.core.crypto import DecryptionError
from hawkxdr.event_bus import BusUnavailableError

router = APIRouter(tags=["events"])
log = structlog.get_logger(__name__)

bearer = HTTPBearer(
    auto_error=False,
    scheme_name="ApiKey",
    description="`Authorization: Bearer <API key>` with the `events:write` scope.",
)

_HEADER_HELP = {
    auth.KEY_ID_HEADER: "ID of the signing secret used.",
    auth.TIMESTAMP_HEADER: "Unix time in seconds when the request was signed.",
    auth.NONCE_HEADER: "Random value, never reused: 16 to 64 characters.",
    auth.SIGNATURE_HEADER: (
        'Hex HMAC-SHA256 of `"v1\\n" + method + "\\n" + path + "\\n" + timestamp + "\\n" + '
        'nonce + "\\n" + sha256_hex(body)` keyed with the signing secret.'
    ),
}


def _inline_schema(model: type[EventBatch]) -> dict[str, Any]:
    """Return the model's JSON schema with every ``$ref`` expanded in place."""
    schema = model.model_json_schema()
    definitions = schema.pop("$defs", {})

    def expand(node: Any) -> Any:
        if isinstance(node, dict):
            if "$ref" in node:
                return expand(definitions[node["$ref"].rsplit("/", 1)[1]])
            return {key: expand(value) for key, value in node.items()}
        if isinstance(node, list):
            return [expand(item) for item in node]
        return node

    return {key: expand(value) for key, value in schema.items()}


_OPENAPI: dict[str, Any] = {
    "parameters": [
        {
            "name": name,
            "in": "header",
            "required": True,
            "description": description,
            "schema": {"type": "string", "pattern": auth.HEADER_PATTERNS[name]},
        }
        for name, description in _HEADER_HELP.items()
    ],
    "requestBody": {
        "required": True,
        "content": {"application/json": {"schema": _inline_schema(EventBatch)}},
    },
}

_RESPONSES: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication failed (no detail given)."},
    413: {"model": ErrorResponse, "description": "Request body too large."},
    422: {"model": ValidationErrorResponse, "description": "Invalid batch."},
    503: {
        "model": ErrorResponse,
        "description": "A dependency is unavailable or processing is behind. Retry later.",
    },
}


class _TooLarge(Exception):
    pass


async def _read_body(request: Request, limit: int) -> bytes:
    """Read at most ``limit`` bytes, whatever ``Content-Length`` claims."""
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > limit:
            raise _TooLarge
    return bytes(body)


def _error(code: int, detail: str) -> JSONResponse:
    headers = {"WWW-Authenticate": "Bearer"} if code == status.HTTP_401_UNAUTHORIZED else None
    return JSONResponse({"detail": detail}, status_code=code, headers=headers)


def _invalid(issues: list[ValidationIssue]) -> JSONResponse:
    return JSONResponse(
        ValidationErrorResponse(detail=issues).model_dump(mode="json"), status_code=422
    )


def _parse(body: bytes, resources: Resources) -> EventBatch | JSONResponse:
    settings = resources.settings
    try:
        batch = EventBatch.model_validate_json(body)
    except ValidationError as error:
        return _invalid(
            [
                ValidationIssue(loc=list(item["loc"]), msg=item["msg"], type=item["type"])
                for item in error.errors(include_url=False, include_input=False)[:20]
            ]
        )
    if len(batch.events) > settings.intake_max_batch_events:
        message = f"at most {settings.intake_max_batch_events} events per batch"
        return _invalid([ValidationIssue(loc=["events"], msg=message, type="too_long")])
    for index, event in enumerate(batch.events):
        if event.attributes_size() > settings.intake_max_attributes_bytes:
            message = f"at most {settings.intake_max_attributes_bytes} bytes of attributes"
            location: list[str | int] = ["events", index, "attributes"]
            return _invalid([ValidationIssue(loc=location, msg=message, type="too_long")])
    return batch


def _is_missing_partition(error: SQLAlchemyError) -> bool:
    if not isinstance(error, DBAPIError):
        return False
    return getattr(error.orig, "sqlstate", None) == "23514" and "no partition" in str(error.orig)


@router.post(
    "/events",
    status_code=status.HTTP_202_ACCEPTED,
    response_model=IngestResponse,
    responses=_RESPONSES,
    openapi_extra=_OPENAPI,
)
async def ingest_events(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> IngestResponse | JSONResponse:
    """Accept a signed batch of events.

    Resubmitting an `event_id` is safe: it is reported as `duplicate` and not stored
    again. Sign each attempt afresh, since a nonce is accepted only once.
    """
    resources = get_resources(request.app)
    try:
        body = await _read_body(request, resources.settings.intake_max_body_bytes)
        identity = await auth.authenticate(
            request, resources, credentials.credentials if credentials else None, body
        )
        span = trace.get_current_span()
        span.set_attributes(
            {"hawkxdr.org_id": str(identity.org_id), "hawkxdr.app_id": str(identity.app_id)}
        )
        if await resources.backlog_gate.overloaded() or await resources.outbox_gate.overloaded():
            span.set_attribute("hawkxdr.outcome", "backpressure")
            log.warning("intake_backpressure", org_id=str(identity.org_id))
            response = _error(503, "service busy")
            response.headers["Retry-After"] = str(
                resources.settings.backpressure_retry_after_seconds
            )
            return response
        batch = _parse(body, resources)
        if isinstance(batch, JSONResponse):
            return batch
        results = await ingest.store_events(
            resources.sessions, identity.org_id, identity.app_id, batch.events
        )
        span.set_attributes({"hawkxdr.outcome": "accepted", "hawkxdr.count": len(results)})
    except _TooLarge:
        log.warning("request_rejected", reason="body too large")
        return _error(413, "request body too large")
    except auth.Rejected as rejection:
        log.warning(
            "request_rejected",
            reason=rejection.reason,
            client=request.client.host if request.client else None,
        )
        return _error(401, "unauthorized")
    except auth.Unavailable as failure:
        log.error("intake_unavailable", reason=failure.reason, exc_info=failure.__cause__)
        return _error(503, "service unavailable")
    except BusUnavailableError as failure:
        log.error("intake_unavailable", reason="event bus unavailable", error=str(failure))
        return _error(503, "service unavailable")
    except DecryptionError as failure:
        log.error("intake_unavailable", reason="signing secret not decryptable", error=str(failure))
        return _error(503, "service unavailable")
    except (SQLAlchemyError, OSError, TimeoutError) as failure:
        if isinstance(failure, SQLAlchemyError) and _is_missing_partition(failure):
            log.error(
                "events_partition_missing",
                hint="run `hawkxdr-admin ensure-partitions` as the schema owner",
            )
        else:
            log.error("intake_unavailable", reason="database error", exc_info=failure)
        return _error(503, "service unavailable")
    return IngestResponse(results=results)
