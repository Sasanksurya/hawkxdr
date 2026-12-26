"""``POST /v1/guard/check``: authenticate the raw bytes, then validate, then decide."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials
from opentelemetry import trace

from hawkxdr.api import signed
from hawkxdr.api.resources import Resources
from hawkxdr.api.v1.guard.schemas import CheckRequest, CheckResponse
from hawkxdr.guard.service import CheckInput
from hawkxdr.tenants.service import VerifiedKey

REQUIRED_SCOPE = "guard:check"

router = APIRouter(tags=["guard"])


async def _check(
    resources: Resources, identity: VerifiedKey, body: bytes
) -> CheckResponse | JSONResponse:
    request = signed.parse(CheckRequest, body)
    if isinstance(request, JSONResponse):
        return request
    tool = request.tool
    decision_id, verdict = await resources.guard.check(
        identity.org_id,
        identity.app_id,
        CheckInput(
            stage=request.stage,
            content=request.content,
            tool_name=None if tool is None else tool.name,
            tool_arguments=None if tool is None else tool.arguments,
            session_id=request.session_id,
            actor_id=request.actor_id,
            metadata=request.metadata,
        ),
    )
    trace.get_current_span().set_attribute("hawkxdr.outcome", verdict.action)
    return CheckResponse(
        decision_id=decision_id,
        action=verdict.action,
        matches=verdict.matches,
        engine_error=verdict.engine_error,
        bypassed=verdict.bypassed,
        would_have_action=verdict.would_have_action,
    )


@router.post(
    "/guard/check",
    response_model=CheckResponse,
    responses=signed.responses(
        "A dependency is unavailable and the decision was not recorded. Treat it as a block."
    ),
    openapi_extra=signed.openapi_extra(CheckRequest),
)
async def check_content(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(signed.bearer)],
) -> CheckResponse | JSONResponse:
    """Decide whether content may pass. The API key needs the `guard:check` scope.

    Proceed only on a 200 whose `action` is `allow` or `alert`. Sign each attempt
    afresh, since a nonce is accepted only once.
    """
    return await signed.handle(
        request,
        credentials,
        surface="guard",
        scope=REQUIRED_SCOPE,
        max_bytes=lambda resources: resources.settings.guard_max_body_bytes,
        work=_check,
        # Never 429 here: the SDK takes it for an outage, and a fail-open application would then
        # let content through unchecked. A refused key stays 401, and is still counted.
        throttle=False,
    )
