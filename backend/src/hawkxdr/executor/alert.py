"""Tell the organization's alert destinations that an executed action could not be verified.

It uses the existing destinations (the stored, encrypted URLs and signing keys), the same sender
and the same SSRF-checked transport as incident alerts. It does not use ``min_severity``: a
containment that failed to hold is always worth telling. The body holds IDs and closed codes only
(``payload.execution_failed_body``): never a name, a label, a reason, report text, a snapshot or
a secret. The delivery ID is the execution's ID, so a receiver that deduplicates sees one alert
even if a crash makes the send repeat. Nothing here ever runs the action again.
"""

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

import structlog
from sqlalchemy import select

from hawkxdr.alerts import payload
from hawkxdr.alerts.destinations import DestinationSecretError, decrypt
from hawkxdr.alerts.sender import Attempt, Sender
from hawkxdr.core.crypto import SecretBox
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import AlertDestination
from hawkxdr.core.db.session import tenant_session

log = structlog.get_logger(__name__)
ALERT_KIND = "execution.verify_failed"


@dataclass(frozen=True, slots=True)
class Subject:
    """What an alert is about. All IDs and closed codes."""

    execution_id: UUID
    approval_id: UUID
    investigation_id: UUID
    incident_id: UUID
    action: str
    target_kind: str
    target_id: UUID
    failed_checks: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Delivered:
    """How many destinations there were, and how many accepted the alert."""

    destinations: int
    sent: int

    @property
    def outcome(self) -> str:
        """``sent`` if at least one destination accepted it, else why not."""
        if self.destinations == 0:
            return "no_destination"
        return "sent" if self.sent > 0 else "undeliverable"


async def alert_verify_failed(
    factory: SessionFactory,
    box: SecretBox,
    sender: Sender,
    org_id: UUID,
    subject: Subject,
    *,
    attempts: int,
    retry_seconds: float,
) -> Delivered:
    """Send the alert to every enabled destination, retrying what can be retried."""
    async with tenant_session(factory, org_id) as session:
        rows = list(
            await session.scalars(
                select(AlertDestination)
                .where(AlertDestination.enabled.is_(True))
                .order_by(AlertDestination.created_at, AlertDestination.id)
            )
        )
        for row in rows:
            session.expunge(row)
    results = await asyncio.gather(
        *(_send(box, sender, row, subject, attempts, retry_seconds) for row in rows)
    )
    return Delivered(len(rows), sum(results))


async def _send(
    box: SecretBox,
    sender: Sender,
    destination: AlertDestination,
    subject: Subject,
    attempts: int,
    retry_seconds: float,
) -> bool:
    try:
        secrets = decrypt(box, destination)
    except DestinationSecretError:
        log.error("alert_destination_unreadable", destination_id=str(destination.id))
        return False
    delivery_id = subject.execution_id
    for attempt in range(1, attempts + 1):
        if destination.kind == "slack":
            body = payload.execution_failed_slack_body(
                execution_id=subject.execution_id,
                incident_id=subject.incident_id,
                action=subject.action,
                target_kind=subject.target_kind,
                target_id=subject.target_id,
                failed_checks=subject.failed_checks,
            )
        else:
            body = payload.execution_failed_body(
                delivery_id=delivery_id,
                sent_at=datetime.now(UTC),
                execution_id=subject.execution_id,
                approval_id=subject.approval_id,
                investigation_id=subject.investigation_id,
                incident_id=subject.incident_id,
                action=subject.action,
                target_kind=subject.target_kind,
                target_id=subject.target_id,
                failed_checks=subject.failed_checks,
            )
        result: Attempt = await sender.send(
            destination_id=destination.id,
            destination_kind=destination.kind,
            incident_kind=ALERT_KIND,
            url=secrets.url,
            signing_key=secrets.signing_key,
            delivery_id=delivery_id,
            body=payload.encode(body),
            attempt=attempt,
        )
        if result.result == "sent":
            return True
        if result.result == "permanent":
            return False
        if attempt < attempts:
            await asyncio.sleep(retry_seconds * attempt)
    return False
