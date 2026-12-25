"""``POST /v1/agent-tokens``: an application issues a short-lived token for approved tools."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials

from hawkxdr.api import signed
from hawkxdr.api.resources import Resources
from hawkxdr.api.schemas import ErrorResponse
from hawkxdr.api.v1.agent_tokens.schemas import IssueRequest, IssueResponse
from hawkxdr.mcp_gateway import tokens
from hawkxdr.tenants.service import VerifiedKey

REQUIRED_SCOPE = "agent_token:issue"
MAX_BODY_BYTES = 16_384

router = APIRouter(tags=["agent-tokens"])


async def _issue(
    resources: Resources, identity: VerifiedKey, body: bytes
) -> IssueResponse | JSONResponse:
    request = signed.parse(IssueRequest, body)
    if isinstance(request, JSONResponse):
        return request
    settings = resources.settings
    try:
        issued = await tokens.issue(
            resources.sessions,
            identity.org_id,
            identity.app_id,
            request.tools,
            ttl_seconds=request.ttl_seconds,
            default_ttl_seconds=settings.agent_token_default_ttl_seconds,
            max_ttl_seconds=settings.agent_token_max_ttl_seconds,
            max_active=settings.agent_token_max_active_per_app,
            created_by=f"api_key:{identity.key_id}",
        )
    except tokens.TooManyTokens:
        return signed.error(429, "too_many_active_tokens")
    except tokens.TokenRefused as refused:
        return JSONResponse(
            status_code=422, content={"detail": str(refused), "reasons": list(refused.codes)}
        )
    return IssueResponse(
        token_id=issued.token_id,
        token=issued.raw,
        expires_at=issued.expires_at,
        tools=list(issued.tools),
    )


@router.post(
    "/agent-tokens",
    response_model=IssueResponse,
    responses={
        **signed.responses("A dependency is unavailable and no token was issued."),
        429: {
            "model": ErrorResponse,
            "description": "Too many active tokens, or too many refused requests here.",
        },
    },
    openapi_extra=signed.openapi_extra(IssueRequest),
)
async def issue_token(
    request: Request,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(signed.bearer)],
) -> IssueResponse | JSONResponse:
    """Issue an agent token. The API key needs the `agent_token:issue` scope.

    Every tool must be approved and unflagged for this application now, and the token can
    never reach more than that. The token is in this response only.
    """
    return await signed.handle(
        request,
        credentials,
        surface="agent_tokens",
        scope=REQUIRED_SCOPE,
        max_bytes=lambda resources: MAX_BODY_BYTES,
        work=_issue,
    )
