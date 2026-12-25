"""The frame of every signed ``POST``: bounded read, authentication, then the work.

Handlers do not declare a body parameter, because FastAPI would parse it before
authentication. Its schema is added to OpenAPI by hand instead. Every failure
is answered here, so each endpoint refuses in the same way.
"""

from collections.abc import Awaitable, Callable
from typing import Any

import structlog
from fastapi import Request, status
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from opentelemetry import trace
from pydantic import BaseModel, ValidationError
from sqlalchemy.exc import DBAPIError, SQLAlchemyError

from hawkxdr.api import auth, ratelimit
from hawkxdr.api.resources import Resources, get_resources
from hawkxdr.api.schemas import ErrorResponse, ValidationErrorResponse, ValidationIssue
from hawkxdr.core import metrics
from hawkxdr.core.crypto import DecryptionError
from hawkxdr.core.metric_catalogue import AUTH_FAILURES, INTAKE_REQUESTS
from hawkxdr.event_bus import BusUnavailableError
from hawkxdr.tenants.service import VerifiedKey

log = structlog.get_logger(__name__)

bearer = HTTPBearer(
    auto_error=False,
    scheme_name="ApiKey",
    description="`Authorization: Bearer <API key>` with the scope the endpoint needs.",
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

_RESPONSES: dict[int | str, dict[str, Any]] = {
    401: {"model": ErrorResponse, "description": "Authentication failed (no detail given)."},
    413: {"model": ErrorResponse, "description": "Request body too large."},
    422: {"model": ValidationErrorResponse, "description": "Invalid request."},
}


_THROTTLED = {
    "model": ErrorResponse,
    "description": "Too many refused requests from this address. Retry later.",
}


def responses(unavailable: str, *, throttled: bool = False) -> dict[int | str, dict[str, Any]]:
    """Return the refusals to document, with ``unavailable`` describing 503."""
    found = {**_RESPONSES, 503: {"model": ErrorResponse, "description": unavailable}}
    return {**found, 429: _THROTTLED} if throttled else found


def _inline_schema(model: type[BaseModel]) -> dict[str, Any]:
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


def openapi_extra(model: type[BaseModel]) -> dict[str, Any]:
    """Describe the signature headers and the body ``model``."""
    return {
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
            "content": {"application/json": {"schema": _inline_schema(model)}},
        },
    }


class _TooLarge(Exception):
    pass


class Busy(JSONResponse):
    """A 503 for backpressure, which metrics count apart from an outage."""


_OUTCOMES = {
    401: "unauthorized",
    413: "too_large",
    422: "invalid",
    429: "throttled",
    500: "error",
    503: "unavailable",
}


def _outcome(response: object) -> str:
    if isinstance(response, Busy):
        return "backpressure"
    if not isinstance(response, JSONResponse):
        return "accepted"
    return _OUTCOMES.get(response.status_code, "refused")


async def _read_body(request: Request, limit: int) -> bytes:
    """Read at most ``limit`` bytes, whatever ``Content-Length`` claims."""
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > limit:
            raise _TooLarge
    return bytes(body)


def error(code: int, detail: str) -> JSONResponse:
    """Return a refusal."""
    headers = {"WWW-Authenticate": "Bearer"} if code == status.HTTP_401_UNAUTHORIZED else None
    return JSONResponse({"detail": detail}, status_code=code, headers=headers)


def busy(retry_after_seconds: int) -> Busy:
    """Return the refusal for a request turned away by backpressure."""
    return Busy(
        {"detail": "service busy"},
        status_code=503,
        headers={"Retry-After": str(retry_after_seconds)},
    )


def invalid(issues: list[ValidationIssue]) -> JSONResponse:
    """Return a 422 listing ``issues``."""
    return JSONResponse(
        ValidationErrorResponse(detail=issues).model_dump(mode="json"), status_code=422
    )


def parse[M: BaseModel](model: type[M], body: bytes) -> M | JSONResponse:
    """Validate ``body``, or return the 422 that describes what is wrong with it."""
    try:
        return model.model_validate_json(body)
    except ValidationError as failure:
        return invalid(
            [
                ValidationIssue(loc=list(item["loc"]), msg=item["msg"], type=item["type"])
                for item in failure.errors(include_url=False, include_input=False)[:20]
            ]
        )


def _is_missing_partition(failure: SQLAlchemyError) -> bool:
    if not isinstance(failure, DBAPIError):
        return False
    sqlstate = getattr(failure.orig, "sqlstate", None)
    return sqlstate == "23514" and "no partition" in str(failure.orig)


async def _refused(
    request: Request, resources: Resources, reason: str, *, throttle: bool
) -> JSONResponse:
    """Answer a request that did not authenticate, and count it against its address.

    Past the limit the answer is 429 where ``throttle`` allows it, and attempts are no longer
    logged one by one.
    """
    # The direct peer address, never X-Forwarded-For: a client could choose that header.
    client = request.client.host if request.client else None
    limit = resources.settings.auth_failed_rate_per_minute
    failed = await ratelimit.failed_authentication(
        ratelimit.RateLimiter(resources.redis, resources.settings.redis_timeout_seconds),
        "api",
        client or "unknown",
        limit,
    )
    if failed.crossed:
        log.warning("auth_failures_throttled", surface="api", client=client, limit=limit)
    metrics.add(
        AUTH_FAILURES,
        surface="api",
        outcome="throttled" if failed.throttled and throttle else "refused",
    )
    if not failed.throttled:
        log.warning("request_rejected", reason=reason, client=client)
    elif throttle:
        refusal = error(429, "rate_limited")
        refusal.headers["Retry-After"] = str(failed.retry_after)
        return refusal
    return error(401, "unauthorized")


async def handle[R](
    request: Request,
    credentials: HTTPAuthorizationCredentials | None,
    *,
    surface: str,
    scope: str,
    max_bytes: Callable[[Resources], int],
    work: Callable[[Resources, VerifiedKey, bytes], Awaitable[R]],
    throttle: bool = True,
) -> R | JSONResponse:
    """Run the request and count it under ``surface`` by how it ended."""
    outcome = "error"
    try:
        response = await _handle(
            request,
            credentials,
            scope=scope,
            max_bytes=max_bytes,
            work=work,
            throttle=throttle,
        )
        outcome = _outcome(response)
        return response
    finally:
        metrics.add(INTAKE_REQUESTS, surface=surface, outcome=outcome)


async def _handle[R](
    request: Request,
    credentials: HTTPAuthorizationCredentials | None,
    *,
    scope: str,
    max_bytes: Callable[[Resources], int],
    work: Callable[[Resources, VerifiedKey, bytes], Awaitable[R]],
    throttle: bool,
) -> R | JSONResponse:
    """Authenticate the raw bytes of a request for ``scope``, then run ``work``.

    Anything that stops a check or a write from running is answered with 503. Refused
    credentials are counted per address; ``throttle`` turns the answer into 429 past the limit.
    """
    resources = get_resources(request.app)
    try:
        body = await _read_body(request, max_bytes(resources))
        api_key = credentials.credentials if credentials else None
        identity = await auth.authenticate(request, resources, api_key, body, scope=scope)
        trace.get_current_span().set_attributes(
            {"hawkxdr.org_id": str(identity.org_id), "hawkxdr.app_id": str(identity.app_id)}
        )
        return await work(resources, identity, body)
    except _TooLarge:
        log.warning("request_rejected", reason="body too large")
        return error(413, "request body too large")
    except auth.Rejected as rejection:
        return await _refused(request, resources, rejection.reason, throttle=throttle)
    except auth.Unavailable as failure:
        log.error("request_unavailable", reason=failure.reason, exc_info=failure.__cause__)
        return error(503, "service unavailable")
    except BusUnavailableError as failure:
        log.error("request_unavailable", reason="event bus unavailable", error=str(failure))
        return error(503, "service unavailable")
    except DecryptionError as failure:
        log.error(
            "request_unavailable", reason="signing secret not decryptable", error=str(failure)
        )
        return error(503, "service unavailable")
    except (SQLAlchemyError, OSError, TimeoutError) as failure:
        if isinstance(failure, SQLAlchemyError) and _is_missing_partition(failure):
            log.error(
                "partition_missing",
                hint="run `hawkxdr-admin ensure-partitions` as the schema owner",
            )
        else:
            log.error("request_unavailable", reason="database error", exc_info=failure)
        return error(503, "service unavailable")
