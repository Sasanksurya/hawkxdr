"""Denied gateway calls as small events: org, app, token, server, tool, reason code, size.

Never arguments, results, tokens or URLs. Only denials are written: an allowed call is in
metrics and spans (and in a guard decision when the guard ran), so a busy agent cannot fill
the outbox that backs intake's 503.
"""

from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import structlog
from sqlalchemy import func, insert, select
from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.core import tracing
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import McpGatewayEvent, OutboxMessage
from hawkxdr.core.db.session import tenant_session
from hawkxdr.event_bus.topics import GATEWAY_DENIAL_TYPE, GATEWAY_TOPIC
from hawkxdr.mcp_gateway.tokens import Principal

log = structlog.get_logger(__name__)


async def add_denial(
    session: AsyncSession,
    principal: Principal,
    server: str,
    tool: str,
    reason: str,
    argument_bytes: int | None,
) -> None:
    """Write the event and its outbox message in ``session``'s transaction."""
    event_id = uuid4()
    created_at = await session.scalar(
        insert(McpGatewayEvent)
        .values(
            id=event_id,
            org_id=principal.org_id,
            app_id=principal.app_id,
            token_id=principal.token_id,
            server=server[:100],
            tool=tool[:128],
            reason=reason[:40],
            argument_bytes=argument_bytes,
        )
        .returning(McpGatewayEvent.created_at)
    )
    assert created_at is not None  # noqa: S101 - an insert returns its row
    parent = tracing.traceparent()
    await session.execute(
        insert(OutboxMessage).values(
            org_id=principal.org_id,
            topic=GATEWAY_TOPIC,
            payload={
                "event_row_id": str(event_id),
                "received_at": created_at.isoformat(),
                "app_id": str(principal.app_id),
                "type": GATEWAY_DENIAL_TYPE,
                **({} if parent is None else {"traceparent": parent}),
            },
        )
    )


async def record_denial(
    factory: SessionFactory,
    principal: Principal,
    server: str,
    tool: str,
    reason: str,
    argument_bytes: int | None,
) -> bool:
    """Best effort: write one denial, and report whether it was written.

    A failure is logged (IDs and the reason only) and never changes the caller's answer.
    """
    try:
        async with tenant_session(factory, principal.org_id) as session:
            await add_denial(session, principal, server, tool, reason, argument_bytes)
    except Exception:
        log.error(
            "mcp_gateway_event_failed",
            org_id=str(principal.org_id),
            token_id=str(principal.token_id),
            reason=reason,
        )
        return False
    return True


async def denial_counts(
    factory: SessionFactory, org_id: UUID, hours: int, app_id: UUID | None = None
) -> list[dict[str, str | int]]:
    """Return ``{reason, count}`` for the denials of the last ``hours``, most frequent first.

    Codes and counts only: no tool, token or application is named.
    """
    since = datetime.now(UTC) - timedelta(hours=hours)
    query = (
        select(McpGatewayEvent.reason, func.count())
        .where(McpGatewayEvent.org_id == org_id, McpGatewayEvent.created_at >= since)
        .group_by(McpGatewayEvent.reason)
        .order_by(func.count().desc(), McpGatewayEvent.reason)
    )
    if app_id is not None:
        query = query.where(McpGatewayEvent.app_id == app_id)
    async with tenant_session(factory, org_id) as session:
        return [
            {"reason": reason, "count": count} for reason, count in await session.execute(query)
        ]
