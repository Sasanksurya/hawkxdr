"""``/v1/operator``: list pending, show, approve, deny, execute. Authenticated by operator token.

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
from hawkxdr.approvals import operators, service
from hawkxdr.approvals.errors import ApprovalRefused
from hawkxdr.approvals.operators import VerifiedOperator
from hawkxdr.executor import service as executor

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
        log.warning("operator_auth_failed", client=peer)
        return _unauthorized()
    kind, limit = (
        ("decision", settings.operator_rate_decisions_per_minute)
        if decision
        else ("read", settings.operator_rate_reads_per_minute)
    )
    hit = await limiter.hit(f"hawkxdr:rl:operator:{operator.token_id}:{kind}")
    if hit.count > limit:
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
