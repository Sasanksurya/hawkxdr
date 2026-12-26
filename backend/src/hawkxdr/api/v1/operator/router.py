"""``/v1/operator``: decide (approve, deny, execute) and read. Authenticated by operator token.

The organization comes from the verified token and nowhere else. Every failure to authenticate
is the same 401. Responses are never cached; the approve response carries the approval token,
once.
"""

from collections.abc import Awaitable, Callable
from typing import Annotated, Any
from uuid import UUID

import structlog
from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel
from sqlalchemy.exc import SQLAlchemyError

from hawkxdr.api import signed
from hawkxdr.api.ratelimit import RateLimiter, RateLimitUnavailable
from hawkxdr.api.resources import Resources, get_resources
from hawkxdr.api.v1.operator.schemas import ApproveRequest, DenyRequest, ExecuteRequest
from hawkxdr.approvals import operators, service, views
from hawkxdr.approvals.errors import ApprovalRefused
from hawkxdr.approvals.operators import VerifiedOperator
from hawkxdr.audit import tenant_check
from hawkxdr.core import metrics
from hawkxdr.core.metric_catalogue import AUTH_FAILURES, AUTH_RATE_LIMITED
from hawkxdr.core.pagination import DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE, Cursor, CursorInvalid
from hawkxdr.executor import service as executor
from hawkxdr.guard.base import Severity
from hawkxdr.incidents import service as incidents
from hawkxdr.incidents.base import Status

log = structlog.get_logger(__name__)
MAX_BODY_BYTES = 8192
HEADERS = {"Cache-Control": "no-store"}
# Reasons that are the caller's input being wrong, not the state of the investigation.
_INVALID = frozenset(
    {
        "ttl_out_of_range",
        "reason_invalid",
        "target_required",
        "target_not_a_candidate",
        "target_not_allowed",
        "limit_invalid",
        "cursor_invalid",
        "filter_invalid",
    }
)

bearer = HTTPBearer(
    auto_error=False, scheme_name="OperatorToken", description="`Authorization: Bearer hxo_...`"
)
router = APIRouter(prefix="/operator", tags=["operator"])


def _reply(status: int, content: dict[str, Any]) -> JSONResponse:
    return JSONResponse(content, status_code=status, headers=HEADERS)


def _refusal(refused: ApprovalRefused) -> JSONResponse:
    code = refused.code
    status = (
        403
        if code == "forbidden"
        else 404
        if code == "not_found"
        else 422
        if code in _INVALID
        else 409
    )
    body: dict[str, Any] = {"detail": code}
    if refused.candidates:
        body["candidates"] = list(refused.candidates)
    return _reply(status, body)


def _unauthorized() -> JSONResponse:
    # One answer for every reason, so a caller learns nothing about which tokens exist.
    return JSONResponse(
        {"detail": "unauthorized"},
        status_code=401,
        headers={"WWW-Authenticate": "Bearer", **HEADERS},
    )


def _limited(retry_after: int) -> JSONResponse:
    return JSONResponse(
        {"detail": "rate_limited"},
        status_code=429,
        headers={"Retry-After": str(retry_after), **HEADERS},
    )


async def _authenticate(
    request: Request,
    resources: Resources,
    credentials: HTTPAuthorizationCredentials | None,
    *,
    decision: bool,
) -> VerifiedOperator | JSONResponse:
    settings = resources.settings
    limiter = RateLimiter(resources.redis, settings.redis_timeout_seconds)
    # The direct peer address, never X-Forwarded-For: a client could choose that header.
    peer = request.client.host if request.client else "unknown"
    failed_key = f"hawkxdr:rl:operator-authfail:{peer}"
    failed = await limiter.count(failed_key)
    if failed.count >= settings.operator_rate_failed_auth_per_minute:
        metrics.add(AUTH_FAILURES, surface="operator", outcome="throttled")
        return _limited(failed.retry_after)
    operator = (
        None
        if credentials is None
        else await operators.authenticate(
            resources.sessions, resources.token_hasher, credentials.credentials
        )
    )
    if operator is None:
        await limiter.hit(failed_key)
        metrics.add(AUTH_FAILURES, surface="operator", outcome="refused")
        log.warning("operator_auth_failed", client=peer)
        return _unauthorized()
    kind, limit = (
        ("decision", settings.operator_rate_decisions_per_minute)
        if decision
        else ("read", settings.operator_rate_reads_per_minute)
    )
    hit = await limiter.hit(f"hawkxdr:rl:operator:{operator.token_id}:{kind}")
    if hit.count > limit:
        metrics.add(AUTH_RATE_LIMITED, surface="operator", kind=kind)
        return _limited(hit.retry_after)
    return operator


async def _handle(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None,
    *,
    decision: bool,
    work: Callable[[Resources, VerifiedOperator], Awaitable[JSONResponse]],
) -> JSONResponse:
    resources = get_resources(request.app)
    try:
        operator = await _authenticate(request, resources, credentials, decision=decision)
        if isinstance(operator, JSONResponse):
            return operator
        return await work(resources, operator)
    except ApprovalRefused as refused:
        return _refusal(refused)
    except RateLimitUnavailable:
        log.error("request_unavailable", reason="rate limit store unavailable")
        return signed.error(503, "service unavailable")
    except (SQLAlchemyError, OSError, TimeoutError) as failure:
        log.error("request_unavailable", reason="database error", exc_info=failure)
        return signed.error(503, "service unavailable")
    except Exception as failure:
        # Nothing was committed by a failed execution; the caller may try again.
        log.error("request_failed", error=type(failure).__name__, exc_info=failure)
        return signed.error(500, "internal error")


async def _read[M: BaseModel](request: Request, model: type[M]) -> M | JSONResponse:
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY_BYTES:
            return signed.error(413, "request body too large")
    return signed.parse(model, bytes(body))


@router.get("/approvals/pending")
async def pending(
    request: Request, credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]
) -> JSONResponse:
    """List undecided investigations of executable actions, with a reason code each."""

    async def work(resources: Resources, operator: VerifiedOperator) -> JSONResponse:
        rows = await service.list_pending(resources.sessions, operator.org_id)
        return _reply(200, {"notice": service.NOTICE, "pending": rows})

    return await _handle(request, credentials, decision=False, work=work)


@router.get("/investigations/{investigation_id}")
async def show(
    investigation_id: UUID,
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> JSONResponse:
    """Show one investigation, why it can or cannot be approved, and its decision history."""

    async def work(resources: Resources, operator: VerifiedOperator) -> JSONResponse:
        return _reply(
            200, await service.show(resources.sessions, operator.org_id, investigation_id)
        )

    return await _handle(request, credentials, decision=False, work=work)


@router.post("/investigations/{investigation_id}/approve")
async def approve(
    investigation_id: UUID,
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> JSONResponse:
    """Approve. Approvers only. The response holds the approval token, once."""

    async def work(resources: Resources, operator: VerifiedOperator) -> JSONResponse:
        if operator.role is not operators.Role.APPROVER:
            return _refusal(ApprovalRefused("forbidden"))
        body = await _read(request, ApproveRequest)
        if isinstance(body, JSONResponse):
            return body
        settings = resources.settings
        approved = await service.approve(
            resources.sessions,
            resources.token_hasher,
            operator,
            investigation_id,
            reviewed_hash=body.investigation_hash,
            target_id=body.target_id,
            ttl_seconds=body.ttl_seconds,
            reason=body.reason,
            default_ttl_seconds=settings.approval_token_default_ttl_seconds,
            max_ttl_seconds=settings.approval_token_max_ttl_seconds,
        )
        return _reply(
            200,
            {
                "approval_id": str(approved.approval_id),
                "approval_token": approved.token,
                "expires_at": approved.expires_at.isoformat(),
                "investigation_id": str(approved.investigation_id),
                "action": approved.action.value,
                "target": approved.target.as_json(),
                "snapshot_sha256": approved.snapshot_sha256,
            },
        )

    return await _handle(request, credentials, decision=True, work=work)


@router.post("/investigations/{investigation_id}/deny")
async def deny(
    investigation_id: UUID,
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> JSONResponse:
    """Deny for good. Approvers only. Revokes an approval that has not been used."""

    async def work(resources: Resources, operator: VerifiedOperator) -> JSONResponse:
        if operator.role is not operators.Role.APPROVER:
            return _refusal(ApprovalRefused("forbidden"))
        body = await _read(request, DenyRequest)
        if isinstance(body, JSONResponse):
            return body
        record_id = await service.deny(
            resources.sessions, operator, investigation_id, reason=body.reason
        )
        return _reply(200, {"record_id": str(record_id), "investigation_id": str(investigation_id)})

    return await _handle(request, credentials, decision=True, work=work)


@router.post("/approvals/{approval_id}/execute")
async def execute(
    approval_id: UUID,
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> JSONResponse:
    """Execute an approval once. Approvers only. Verifies and, if needed, alerts before it answers.

    A second call returns the first execution and finishes any verification or alert that a
    crash left undone; it never runs the action again.
    """

    async def work(resources: Resources, operator: VerifiedOperator) -> JSONResponse:
        if operator.role is not operators.Role.APPROVER:
            return _refusal(ApprovalRefused("forbidden"))
        body = await _read(request, ExecuteRequest)
        if isinstance(body, JSONResponse):
            return body
        done = await resources.executor.execute(operator, approval_id, body.approval_token)
        return _reply(200, done)

    return await _handle(request, credentials, decision=True, work=work)


@router.get("/approvals/{approval_id}/execution")
async def execution(
    approval_id: UUID,
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> JSONResponse:
    """Show an approval's execution, verification and alert. Strictly read-only.

    It never verifies and never alerts; only ``execute`` resumes an unfinished step.
    """

    async def work(resources: Resources, operator: VerifiedOperator) -> JSONResponse:
        return _reply(200, await executor.status(resources.sessions, operator.org_id, approval_id))

    return await _handle(request, credentials, decision=False, work=work)


# --- reads for the console --------------------------------------------------------------------
# Query parameters are read by hand, after authentication, and refused with a closed code: the
# framework's own error would answer an unauthenticated caller and echo what it sent.


def _query(request: Request, *filters: str) -> dict[str, str]:
    """Return the query parameters, refusing unknown and repeated ones."""
    allowed = {"limit", "cursor", *filters}
    found: dict[str, str] = {}
    for name, value in request.query_params.multi_items():
        if name not in allowed or name in found:
            raise ApprovalRefused("filter_invalid")
        found[name] = value
    return found


def _page(params: dict[str, str]) -> tuple[int, Cursor | None]:
    raw = params.get("limit")
    if raw is None:
        limit = DEFAULT_PAGE_SIZE
    elif raw.isascii() and raw.isdigit() and len(raw) <= 3 and 1 <= int(raw) <= MAX_PAGE_SIZE:
        limit = int(raw)
    else:
        raise ApprovalRefused("limit_invalid")
    try:
        cursor = Cursor.decode(params["cursor"]) if "cursor" in params else None
    except CursorInvalid:
        raise ApprovalRefused("cursor_invalid") from None
    return limit, cursor


def _choice[E: (Severity, Status)](params: dict[str, str], name: str, kind: type[E]) -> E | None:
    if name not in params:
        return None
    try:
        return kind(params[name])
    except ValueError:
        raise ApprovalRefused("filter_invalid") from None


def _listing(name: str, rows: list[dict[str, Any]], following: str | None) -> JSONResponse:
    return _reply(200, {name: rows, "next_cursor": following})


@router.get("/me")
async def me(
    request: Request, credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]
) -> JSONResponse:
    """Say who the token proves: name, role, organization and expiry."""

    async def work(resources: Resources, operator: VerifiedOperator) -> JSONResponse:
        return _reply(
            200,
            await views.me(
                resources.sessions,
                operator,
                require_different_operator=resources.settings.executor_require_different_operator,
            ),
        )

    return await _handle(request, credentials, decision=False, work=work)


@router.get("/incidents")
async def incident_list(
    request: Request, credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]
) -> JSONResponse:
    """List incidents, most recently active first. Filters: ``severity`` and ``status``."""

    async def work(resources: Resources, operator: VerifiedOperator) -> JSONResponse:
        params = _query(request, "severity", "status")
        limit, cursor = _page(params)
        rows, following = await incidents.page_incidents(
            resources.sessions,
            operator.org_id,
            severity=_choice(params, "severity", Severity),
            status=_choice(params, "status", Status),
            limit=limit,
            cursor=cursor,
        )
        return _listing("incidents", rows, following)

    return await _handle(request, credentials, decision=False, work=work)


@router.get("/incidents/{incident_id}")
async def incident(
    incident_id: UUID,
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> JSONResponse:
    """Show one incident with masked evidence and its investigations."""

    async def work(resources: Resources, operator: VerifiedOperator) -> JSONResponse:
        return _reply(
            200,
            await views.incident_detail(resources.sessions, operator.org_id, incident_id),
        )

    return await _handle(request, credentials, decision=False, work=work)


@router.get("/approvals")
async def decisions(
    request: Request, credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]
) -> JSONResponse:
    """List approvals and denials, newest first, with each approval's state."""

    async def work(resources: Resources, operator: VerifiedOperator) -> JSONResponse:
        limit, cursor = _page(_query(request))
        rows, following = await views.page_decisions(
            resources.sessions, operator.org_id, limit=limit, cursor=cursor
        )
        return _listing("approvals", rows, following)

    return await _handle(request, credentials, decision=False, work=work)


@router.get("/executions")
async def execution_list(
    request: Request, credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]
) -> JSONResponse:
    """List executions with their verify and alert state, newest first. Strictly read-only."""

    async def work(resources: Resources, operator: VerifiedOperator) -> JSONResponse:
        limit, cursor = _page(_query(request))
        rows, following = await views.page_executions(
            resources.sessions, operator.org_id, limit=limit, cursor=cursor
        )
        return _listing("executions", rows, following)

    return await _handle(request, credentials, decision=False, work=work)


@router.get("/audit/status")
async def audit_status(
    request: Request, credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]
) -> JSONResponse:
    """Check the caller's own audit chain. A self-check, not an independent audit."""

    async def work(resources: Resources, operator: VerifiedOperator) -> JSONResponse:
        settings = resources.settings
        limiter = RateLimiter(resources.redis, settings.redis_timeout_seconds)
        hit = await limiter.hit(f"hawkxdr:rl:operator-audit:{operator.org_id}")
        if hit.count > settings.operator_rate_audit_per_minute:
            return _limited(hit.retry_after)
        return _reply(
            200,
            await tenant_check.check_own_chain(
                resources.sessions, operator.org_id, settings.audit_status_max_records
            ),
        )

    return await _handle(request, credentials, decision=False, work=work)
