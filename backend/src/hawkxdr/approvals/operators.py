"""Operators and their tokens. The admin CLI creates them; the operator API verifies them.

An operator belongs to one organization and has one role, ``viewer`` (read) or ``approver``
(read and decide), which never changes: to change it, add another operator and disable the old.
A token is shown once. Expiry is judged by the database clock, and the role and the disabled
flag are read on every request, so disabling takes effect at once.
"""

import hmac
import re
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

import structlog
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError

from hawkxdr.approvals import tokens
from hawkxdr.approvals.errors import ApprovalRefused
from hawkxdr.core import actors
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import Operator, OperatorToken, Organization
from hawkxdr.core.db.session import tenant_session
from hawkxdr.tenants.service import TenantError, clean_actor

log = structlog.get_logger(__name__)

NAME = re.compile(r"[A-Za-z0-9 ._@+-]{1,100}")
# A busy token rewrites its row at most this often.
LAST_USED_RESOLUTION_SECONDS = 60


class Role(StrEnum):
    """What an operator may do."""

    VIEWER = "viewer"
    APPROVER = "approver"


@dataclass(frozen=True, slots=True)
class VerifiedOperator:
    """The identity a valid operator token proves. Never built from a name someone typed."""

    operator_id: UUID
    org_id: UUID
    name: str
    role: Role
    token_id: UUID


@dataclass(frozen=True, slots=True)
class IssuedOperatorToken:
    """A new token. ``raw`` exists only here."""

    token_id: UUID
    expires_at: datetime
    raw: str = field(repr=False)


async def create(factory: SessionFactory, org_id: UUID, name: str, role: Role, actor: str) -> UUID:
    """Add an operator. Names are unique among enabled operators of an organization."""
    actor = clean_actor(actor)
    if NAME.fullmatch(name) is None:
        raise TenantError("name must be 1 to 100 of letters, digits, space and ._@+-")
    operator_id = uuid4()
    try:
        async with tenant_session(factory, org_id) as session:
            if await session.get(Organization, org_id) is None:
                raise TenantError("organization not found")
            session.add(
                Operator(
                    id=operator_id, org_id=org_id, name=name, role=role.value, created_by=actor
                )
            )
    except IntegrityError:
        raise TenantError("an enabled operator with this name exists") from None
    log.info(
        "operator_created",
        org_id=str(org_id),
        operator_id=str(operator_id),
        role=role.value,
        actor=actor,
    )
    return operator_id


async def list_operators(factory: SessionFactory, org_id: UUID) -> list[dict[str, Any]]:
    """Return the organization's operators."""
    async with tenant_session(factory, org_id) as session:
        rows = await session.scalars(select(Operator).order_by(Operator.created_at, Operator.id))
        return [
            {
                "operator_id": str(row.id),
                "name": row.name,
                "role": row.role,
                "created_by": row.created_by,
                "created_at": row.created_at.isoformat(),
                "disabled_at": row.disabled_at.isoformat() if row.disabled_at else None,
            }
            for row in rows
        ]


async def disable(factory: SessionFactory, org_id: UUID, operator_id: UUID, actor: str) -> None:
    """Disable an operator. Their tokens stop working on their next use."""
    actor = clean_actor(actor)
    async with tenant_session(factory, org_id) as session:
        done = await session.scalar(
            update(Operator)
            .where(Operator.id == operator_id, Operator.disabled_at.is_(None))
            .values(disabled_at=func.now())
            .returning(Operator.id)
        )
        if done is None:
            raise TenantError("operator not found or already disabled")
    log.info("operator_disabled", org_id=str(org_id), operator_id=str(operator_id), actor=actor)


async def issue_token(
    factory: SessionFactory,
    hasher: tokens.TokenHasher,
    org_id: UUID,
    operator_id: UUID,
    actor: str,
    *,
    ttl_seconds: int | None,
    default_ttl_seconds: int,
    max_ttl_seconds: int,
) -> IssuedOperatorToken:
    """Issue a token for an enabled operator. A life beyond the maximum is refused."""
    actor = clean_actor(actor)
    ttl = default_ttl_seconds if ttl_seconds is None else ttl_seconds
    if ttl < 1 or ttl > max_ttl_seconds:
        raise TenantError("ttl out of range")
    raw, prefix = tokens.generate(tokens.Kind.OPERATOR, org_id)
    token_id = uuid4()
    async with tenant_session(factory, org_id) as session:
        found = await session.scalar(
            select(Operator.id).where(Operator.id == operator_id, Operator.disabled_at.is_(None))
        )
        if found is None:
            raise TenantError("operator not found or disabled")
        expires_at = (
            await session.execute(
                select(func.clock_timestamp() + func.make_interval(0, 0, 0, 0, 0, 0, ttl))
            )
        ).scalar_one()
        session.add(
            OperatorToken(
                id=token_id,
                org_id=org_id,
                operator_id=operator_id,
                token_prefix=prefix,
                token_hash=hasher.hash(tokens.Kind.OPERATOR, org_id, raw),
                expires_at=expires_at,
                created_by=actor,
            )
        )
    log.info(
        "operator_token_issued",
        org_id=str(org_id),
        operator_id=str(operator_id),
        token_id=str(token_id),
        actor=actor,
    )
    return IssuedOperatorToken(token_id=token_id, expires_at=expires_at, raw=raw)


async def list_tokens(
    factory: SessionFactory, org_id: UUID, operator_id: UUID | None = None
) -> list[dict[str, Any]]:
    """Return tokens without their secrets: prefix, operator and state."""
    query = select(OperatorToken).order_by(OperatorToken.created_at, OperatorToken.id)
    if operator_id is not None:
        query = query.where(OperatorToken.operator_id == operator_id)
    async with tenant_session(factory, org_id) as session:
        return [
            {
                "token_id": str(row.id),
                "operator_id": str(row.operator_id),
                "prefix": row.token_prefix,
                "expires_at": row.expires_at.isoformat(),
                "revoked_at": row.revoked_at.isoformat() if row.revoked_at else None,
                "last_used_at": row.last_used_at.isoformat() if row.last_used_at else None,
                "created_by": row.created_by,
            }
            for row in await session.scalars(query)
        ]


async def revoke_token(factory: SessionFactory, org_id: UUID, token_id: UUID, actor: str) -> None:
    """Revoke an operator token. The actor is self-declared (admin CLI), never verified.

    The row records ``cli:<actor> (self-declared)``.
    """
    revoked_by = actors.cli_actor(clean_actor(actor))
    async with tenant_session(factory, org_id) as session:
        done = await session.scalar(
            update(OperatorToken)
            .where(OperatorToken.id == token_id, OperatorToken.revoked_at.is_(None))
            .values(revoked_at=func.now(), revoked_by=revoked_by)
            .returning(OperatorToken.id)
        )
        if done is None:
            raise TenantError("token not found or already revoked")
    log.info("operator_token_revoked", org_id=str(org_id), token_id=str(token_id), actor=revoked_by)


async def authenticate(
    factory: SessionFactory, hasher: tokens.TokenHasher, raw: str
) -> VerifiedOperator | None:
    """Return the operator a token proves, or ``None`` for any reason it does not.

    A token that is malformed, unknown, expired, revoked or whose operator is disabled all
    look the same to the caller. A database failure raises.
    """
    org_id = tokens.parse(tokens.Kind.OPERATOR, raw)
    if org_id is None:
        return None
    digest = hasher.hash(tokens.Kind.OPERATOR, org_id, raw)
    async with tenant_session(factory, org_id) as session:
        row = (
            await session.execute(
                select(
                    OperatorToken.id,
                    OperatorToken.token_hash,
                    OperatorToken.last_used_at,
                    Operator.id,
                    Operator.name,
                    Operator.role,
                )
                .join(
                    Operator,
                    (Operator.id == OperatorToken.operator_id)
                    & (Operator.org_id == OperatorToken.org_id),
                )
                .where(
                    OperatorToken.token_hash == digest,
                    OperatorToken.revoked_at.is_(None),
                    OperatorToken.expires_at > func.clock_timestamp(),
                    Operator.disabled_at.is_(None),
                )
            )
        ).first()
        if row is None or not hmac.compare_digest(row[1], digest):
            return None
        await session.execute(
            update(OperatorToken)
            .where(
                OperatorToken.id == row[0],
                (OperatorToken.last_used_at.is_(None))
                | (
                    OperatorToken.last_used_at
                    < func.clock_timestamp()
                    - func.make_interval(0, 0, 0, 0, 0, 0, LAST_USED_RESOLUTION_SECONDS)
                ),
            )
            .values(last_used_at=func.now())
        )
        return VerifiedOperator(
            operator_id=row[3], org_id=org_id, name=row[4], role=Role(row[5]), token_id=row[0]
        )


def require_approver(operator: VerifiedOperator) -> None:
    """Refuse anyone who is not an approver."""
    if operator.role is not Role.APPROVER:
        raise ApprovalRefused("forbidden")
