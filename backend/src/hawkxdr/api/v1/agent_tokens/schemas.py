"""Request and response models for agent tokens."""

from datetime import datetime
from uuid import UUID

from pydantic import Field

from hawkxdr.api.schemas import StrictModel


class IssueRequest(StrictModel):
    """The tools a token may call, and optionally how long it lives."""

    tools: list[str] = Field(
        min_length=1,
        max_length=100,
        description="`<server>__<tool>` pairs. Each must be approved for this application.",
    )
    ttl_seconds: int | None = Field(
        default=None,
        ge=1,
        description="Lifetime. Default and maximum are configured; a longer one is refused.",
    )


class IssueResponse(StrictModel):
    """A new token. It is shown only here."""

    token_id: UUID
    token: str = Field(description="Send as `Authorization: Bearer <token>` to the gateway.")
    expires_at: datetime
    tools: list[str]
