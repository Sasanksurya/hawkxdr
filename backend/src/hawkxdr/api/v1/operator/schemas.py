"""Bodies of the operator endpoints. Unknown fields are refused."""

from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

Hex64 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class ApproveRequest(BaseModel):
    """What an approver sends. ``investigation_hash`` is the one ``show`` returned."""

    model_config = ConfigDict(extra="forbid")

    investigation_hash: Hex64
    target_id: UUID | None = None
    ttl_seconds: int | None = Field(default=None, ge=1)
    reason: Annotated[str, StringConstraints(max_length=2000)] | None = None


class DenyRequest(BaseModel):
    """What an approver sends to deny."""

    model_config = ConfigDict(extra="forbid")

    reason: Annotated[str, StringConstraints(max_length=2000)] | None = None
