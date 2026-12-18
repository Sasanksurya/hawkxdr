"""One claim per investigation: only the holder may call the model.

Two workers can get the same message (a takeover from a slow worker, a replay). The claim is a
row with a lease, taken by an upsert whose ``WHERE`` clause only lets it through when no lease
is running, so one of them proceeds and the other waits. The row also counts the model attempts,
so a failing model is retried a bounded number of times across workers and restarts. A lease
that ran out belonged to a crashed worker and is taken over.
"""

from datetime import timedelta
from uuid import UUID

from sqlalchemy import func, update
from sqlalchemy.dialects.postgresql import insert

from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import InvestigationClaim
from hawkxdr.core.db.session import tenant_session

_KEY = [
    InvestigationClaim.org_id,
    InvestigationClaim.incident_id,
    InvestigationClaim.prompt_version,
    InvestigationClaim.incident_severity,
]


async def acquire(
    factory: SessionFactory,
    org_id: UUID,
    incident_id: UUID,
    version: str,
    severity: str,
    lease_seconds: float,
) -> int | None:
    """Take the claim and return the attempt number (1, 2, ...), or ``None`` if it is held."""
    lease = func.now() + timedelta(seconds=lease_seconds)
    async with tenant_session(factory, org_id) as session:
        return await session.scalar(
            insert(InvestigationClaim)
            .values(
                org_id=org_id,
                incident_id=incident_id,
                prompt_version=version,
                incident_severity=severity,
                attempts=1,
                lease_until=lease,
            )
            .on_conflict_do_update(
                index_elements=_KEY,
                set_={"attempts": InvestigationClaim.attempts + 1, "lease_until": lease},
                where=InvestigationClaim.lease_until < func.now(),
            )
            .returning(InvestigationClaim.attempts)
        )


async def release(
    factory: SessionFactory, org_id: UUID, incident_id: UUID, version: str, severity: str
) -> None:
    """End the lease now, so the next delivery can take the claim."""
    async with tenant_session(factory, org_id) as session:
        await session.execute(
            update(InvestigationClaim)
            .where(
                InvestigationClaim.org_id == org_id,
                InvestigationClaim.incident_id == incident_id,
                InvestigationClaim.prompt_version == version,
                InvestigationClaim.incident_severity == severity,
            )
            .values(lease_until=func.now() - timedelta(seconds=1))
        )
