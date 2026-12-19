"""Appending to an organization's chain, in the transaction of the record it covers.

``append_link`` is the only writer. It first takes the organization's chain lock, then reads the
last link and writes the next, so concurrent appends are serialized and ``seq`` has no gaps (a
rollback leaves nothing behind, as ``seq`` is not an identity column).

Lock order: callers take the incident and approval row locks **before** this one, and nothing
holds the chain lock while waiting for another lock. The lock lasts until the transaction ends.
"""

from uuid import UUID

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.audit.hashing import genesis_hash, link_hash
from hawkxdr.core.db.models import AuditChain


async def append_link(
    session: AsyncSession, org_id: UUID, record_id: UUID, content_hash: str
) -> tuple[int, str]:
    """Chain ``record_id`` as the next link of ``org_id`` and return ``(seq, link_hash)``.

    The record row must already be flushed in this transaction (the link refers to it).
    """
    await session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:name, 0))"),
        {"name": f"hawkxdr.audit:{org_id}"},
    )
    # A new statement after the lock: under READ COMMITTED it sees every earlier holder's link.
    last = (
        await session.execute(
            select(AuditChain.seq, AuditChain.link_hash)
            .where(AuditChain.org_id == org_id)
            .order_by(AuditChain.seq.desc())
            .limit(1)
        )
    ).first()
    seq, prev = (1, genesis_hash(org_id)) if last is None else (last[0] + 1, last[1])
    link = link_hash(org_id, seq, prev, record_id, content_hash)
    session.add(
        AuditChain(org_id=org_id, seq=seq, record_id=record_id, prev_hash=prev, link_hash=link)
    )
    await session.flush()
    return seq, link
