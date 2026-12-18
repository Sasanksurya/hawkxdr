"""Turns incident messages into alerts, at least once, with no duplicate in normal operation.

For each message about an incident, and each enabled destination of its tenant that wants
the severity, one ``alert_deliveries`` row is claimed. The row is the idempotency key:
``(destination, incident, severity)`` is unique, so a message delivered twice, or an
``incident.opened`` after an ``incident.escalated`` for the same severity, finds the row
and does nothing. An escalation to a higher severity is a new row and so one more alert.

A message is handled in three steps, none of which holds a database transaction while the
network is used or sleeps:

1. claim rows and read the incident and its masked evidence (one transaction);
2. send, to every destination at once;
3. record each result (one transaction).

Waiting (for evidence, for a retry) is never a sleep: the message goes back to the bus with
a delay, and the state needed to resume is in the rows.

The window between steps 2 and 3 is the one place an alert can be sent twice: a crash
after the receiver accepted it and before the row says so. The retry carries the same
delivery ID, so a receiver that deduplicates on it sees one alert. See docs/DECISIONS.md.
"""

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import structlog
from sqlalchemy import func, or_, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.alerts import payload
from hawkxdr.alerts.destinations import DestinationSecretError, Secrets, decrypt
from hawkxdr.alerts.pseudonyms import Pseudonymizer
from hawkxdr.alerts.sender import Attempt, Sender
from hawkxdr.core.backoff import backoff_delay
from hawkxdr.core.crypto import SecretBox
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import (
    AlertDelivery,
    AlertDestination,
    IncidentEvidence,
    IncidentRecord,
)
from hawkxdr.core.db.session import tenant_session
from hawkxdr.core.settings import AlertSettings
from hawkxdr.event_bus import Delivery, Envelope
from hawkxdr.event_bus.topics import INCIDENT_TYPES
from hawkxdr.workers.outcome import GiveUp, Outcome, Processed, RetryLater
from hawkxdr.workers.processing import PermanentError

RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
EVIDENCE_ROWS = 20
MIN_DELAY_SECONDS = 0.1

log = structlog.get_logger(__name__)


@dataclass(frozen=True, slots=True)
class _Due:
    """A claimed row and what is needed to send it, read inside the transaction."""

    delivery_id: UUID
    destination_id: UUID
    destination_kind: str
    alert_kind: str
    attempts: int
    secrets: Secrets | None
    """``None`` if the stored secrets could not be decrypted."""
    incident: payload.IncidentView


@dataclass(slots=True)
class _Plan:
    due: list[_Due]
    waits: list[float]
    """Seconds until something is worth looking at again."""
    dead: list[UUID]
    """Destinations whose alert for this severity gave up."""


@dataclass(frozen=True, slots=True)
class _Result:
    due: _Due
    attempt: Attempt


class AlertProcessor:
    """The alerts worker's message processor."""

    def __init__(
        self,
        settings: AlertSettings,
        sessions: SessionFactory,
        box: SecretBox,
        sender: Sender,
        pseudonyms: Pseudonymizer,
    ) -> None:
        """Build a processor. It holds no per-message state."""
        self._settings = settings
        self._sessions = sessions
        self._box = box
        self._sender = sender
        self._pseudonyms = pseudonyms
        self._lease = timedelta(seconds=settings.worker_handler_timeout_seconds + 5)

    async def __call__(self, envelope: Envelope, delivery: Delivery) -> Outcome:
        """Send what is due for this message, and say what is left to do."""
        if envelope.type not in INCIDENT_TYPES:
            return Processed()
        plan = await self._plan(envelope, delivery)
        waits, dead = list(plan.waits), list(plan.dead)
        if plan.due:
            results = await self._send_all(plan.due)
            recorded = await self._record(envelope.org_id, results)
            waits += recorded.waits
            dead += recorded.dead
        if waits:
            return RetryLater(max(MIN_DELAY_SECONDS, min(waits)))
        if dead:
            ids = ", ".join(sorted({str(item) for item in dead}))
            return GiveUp(f"alert delivery failed for destination {ids}")
        return Processed()

    async def _plan(self, envelope: Envelope, delivery: Delivery) -> _Plan:
        settings = self._settings
        plan = _Plan([], [], [])
        async with tenant_session(self._sessions, envelope.org_id) as session:
            incident = await session.get(IncidentRecord, envelope.event_row_id)
            if incident is None:
                raise PermanentError("incident not found")
            now = await session.scalar(select(func.now()))
            assert now is not None  # noqa: S101 - SELECT now() always returns a row
            destinations = list(
                await session.scalars(
                    select(AlertDestination)
                    .where(AlertDestination.enabled.is_(True))
                    .order_by(AlertDestination.created_at, AlertDestination.id)
                )
            )
            rows = list(
                await session.scalars(
                    select(AlertDelivery).where(AlertDelivery.incident_id == incident.id)
                )
            )
            evidence: tuple[payload.EvidenceRow, ...] | None = None
            for destination in destinations:
                if not self._wants(destination, incident):
                    continue
                mine = [row for row in rows if row.destination_id == destination.id]
                if any(RANK[row.severity] > RANK[incident.severity] for row in mine):
                    # A higher severity was already announced here.
                    continue
                row = next((row for row in mine if row.severity == incident.severity), None)
                if row is None:
                    row = await self._claim(session, destination, incident, bool(mine), now)
                attempts = row.attempts
                if row.status == "sent":
                    continue
                if row.status == "dead":
                    if delivery.attempt > 1:
                        plan.dead.append(destination.id)
                        continue
                    # A dead letter replayed by an operator starts again.
                    attempts = 0
                    await session.execute(
                        update(AlertDelivery)
                        .where(AlertDelivery.id == row.id)
                        .values(status="claimed", attempts=0, lease_until=None)
                        .execution_options(synchronize_session=False)
                    )
                    row.next_attempt_at = now
                if row.next_attempt_at > now:
                    plan.waits.append((row.next_attempt_at - now).total_seconds())
                    continue
                if incident.evidence_status == "pending":
                    deadline = row.created_at + timedelta(
                        seconds=settings.alerts_evidence_wait_seconds
                    )
                    if now < deadline:
                        plan.waits.append(
                            min(
                                settings.alerts_evidence_poll_seconds,
                                (deadline - now).total_seconds(),
                            )
                        )
                        continue
                leased = await session.scalar(
                    update(AlertDelivery)
                    .where(
                        AlertDelivery.id == row.id,
                        AlertDelivery.status == "claimed",
                        or_(
                            AlertDelivery.lease_until.is_(None),
                            AlertDelivery.lease_until < func.now(),
                        ),
                    )
                    .values(lease_until=func.now() + self._lease)
                    .returning(AlertDelivery.id)
                    .execution_options(synchronize_session=False)
                )
                if leased is None:
                    # Another worker is sending it now.
                    plan.waits.append(settings.alerts_evidence_poll_seconds)
                    continue
                if evidence is None:
                    evidence = await self._evidence(session, incident.id)
                plan.due.append(
                    _Due(
                        delivery_id=row.id,
                        destination_id=destination.id,
                        destination_kind=destination.kind,
                        alert_kind=row.kind,
                        attempts=attempts,
                        secrets=self._secrets(destination),
                        incident=self._view(envelope.org_id, incident, evidence),
                    )
                )
        return plan

    @staticmethod
    def _wants(destination: AlertDestination, incident: IncidentRecord) -> bool:
        if destination.min_severity and RANK[incident.severity] < RANK[destination.min_severity]:
            return False
        # A new destination does not announce what happened before it existed.
        return destination.created_at <= incident.created_at

    @staticmethod
    async def _claim(
        session: AsyncSession,
        destination: AlertDestination,
        incident: IncidentRecord,
        escalated: bool,
        now: Any,
    ) -> AlertDelivery:
        values = {
            "id": uuid4(),
            "org_id": incident.org_id,
            "destination_id": destination.id,
            "incident_id": incident.id,
            "severity": incident.severity,
            "kind": "escalated" if escalated else "opened",
            "next_attempt_at": now,
        }
        await session.execute(
            insert(AlertDelivery)
            .values(**values)
            .on_conflict_do_nothing(constraint="uq_alert_deliveries_alert")
        )
        row = await session.scalar(
            select(AlertDelivery).where(
                AlertDelivery.destination_id == destination.id,
                AlertDelivery.incident_id == incident.id,
                AlertDelivery.severity == incident.severity,
            )
        )
        assert row is not None  # noqa: S101 - inserted above, or inserted by a concurrent claim
        return row

    def _secrets(self, destination: AlertDestination) -> Secrets | None:
        try:
            return decrypt(self._box, destination)
        except DestinationSecretError:
            log.error("alert_destination_unreadable", destination_id=str(destination.id))
            return None

    @staticmethod
    async def _evidence(
        session: AsyncSession, incident_id: UUID
    ) -> tuple[payload.EvidenceRow, ...]:
        found = await session.scalars(
            select(IncidentEvidence)
            .where(IncidentEvidence.incident_id == incident_id)
            .order_by(IncidentEvidence.created_at, IncidentEvidence.item_id)
            .limit(EVIDENCE_ROWS)
        )
        return tuple(
            payload.EvidenceRow(row.item_id, row.status, row.mask_counts, row.untrusted_fields)
            for row in found
        )

    def _view(
        self, org_id: UUID, incident: IncidentRecord, evidence: tuple[payload.EvidenceRow, ...]
    ) -> payload.IncidentView:
        return payload.IncidentView(
            id=incident.id,
            rule_id=incident.rule_id,
            title=incident.title,
            severity=incident.severity,
            status=incident.status,
            tags=tuple(incident.tags),
            item_count=incident.item_count,
            first_seen=incident.first_seen,
            last_seen=incident.last_seen,
            subject=self._pseudonyms.subject(org_id, incident.correlation_key),
            evidence_status=incident.evidence_status,
            # Rows of a failed item are empty by constraint; they still count as rows.
            evidence=evidence if incident.evidence_status == "ready" else (),
        )

    async def _send_all(self, due: list[_Due]) -> list[_Result]:
        return list(await asyncio.gather(*(self._send(item) for item in due)))

    async def _send(self, due: _Due) -> _Result:
        if due.secrets is None:
            return _Result(due, Attempt("permanent", error="secret_unreadable"))
        sent_at = datetime.now(UTC)
        if due.destination_kind == "slack":
            body = payload.slack_body(kind=due.alert_kind, incident=due.incident)
        else:
            body = payload.alert_body(
                delivery_id=due.delivery_id,
                kind=due.alert_kind,
                sent_at=sent_at,
                incident=due.incident,
            )
        attempt = await self._sender.send(
            destination_id=due.destination_id,
            destination_kind=due.destination_kind,
            incident_kind=due.alert_kind,
            url=due.secrets.url,
            signing_key=due.secrets.signing_key,
            delivery_id=due.delivery_id,
            body=payload.encode(body),
            attempt=due.attempts + 1,
        )
        return _Result(due, attempt)

    async def _record(self, org_id: UUID, results: list[_Result]) -> _Plan:
        settings = self._settings
        outcome = _Plan([], [], [])
        async with tenant_session(self._sessions, org_id) as session:
            for result in results:
                due, attempt = result.due, result.attempt
                attempts = due.attempts + 1
                values: dict[str, Any] = {
                    "attempts": attempts,
                    "lease_until": None,
                    "last_status_code": attempt.status_code,
                    "last_error": attempt.error,
                }
                if attempt.result == "sent":
                    values |= {"status": "sent", "sent_at": func.now()}
                else:
                    exhausted = attempts >= settings.alerts_max_attempts
                    if attempt.result == "permanent" or exhausted:
                        values["status"] = "dead"
                        outcome.dead.append(due.destination_id)
                        log.error(
                            "alert_delivery_failed",
                            destination_id=str(due.destination_id),
                            delivery_id=str(due.delivery_id),
                            attempts=attempts,
                            error=attempt.error,
                        )
                    else:
                        delay = self._delay(attempts, attempt)
                        values["next_attempt_at"] = func.now() + timedelta(seconds=delay)
                        outcome.waits.append(delay)
                await session.execute(
                    update(AlertDelivery)
                    .where(AlertDelivery.id == due.delivery_id)
                    .values(**values)
                    .execution_options(synchronize_session=False)
                )
        return outcome

    def _delay(self, attempts: int, attempt: Attempt) -> float:
        settings = self._settings
        if attempt.retry_after_seconds is not None:
            return min(settings.alerts_retry_after_cap_seconds, attempt.retry_after_seconds)
        return backoff_delay(
            attempts, settings.alerts_retry_base_seconds, settings.alerts_retry_max_seconds
        )
