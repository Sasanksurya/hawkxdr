"""Apply the correlation rules to one item, inside the caller's transaction.

At-least-once delivery and many workers must still give one incident:

* Before reading anything, a transaction-level advisory lock is taken on every
  (organization, application, rule, key) the item counts for, in one order. Two workers
  crossing a threshold run one after the other, and the second sees the first's rows.
* A partial unique index allows one active incident per key, and an item can be in only
  one incident of a rule. A path that missed the lock fails and is retried.
* Everything, the outbox message included, commits with the worker's processing record.
"""

import json
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.core import tracing
from hawkxdr.core.db.models import (
    CorrelationSignal,
    Event,
    GuardDecisionRecord,
    IncidentItem,
    IncidentRecord,
    McpGatewayEvent,
    OutboxMessage,
)
from hawkxdr.event_bus.topics import (
    GATEWAY_DENIAL_TYPE,
    GUARD_DECISION_TYPE,
    INCIDENT_ESCALATED_TYPE,
    INCIDENT_OPENED_TYPE,
    INCIDENTS_TOPIC,
)
from hawkxdr.incidents import event_secrets
from hawkxdr.incidents.base import Finding, GuardMatch, Item, ItemType, Rule, Severity, highest
from hawkxdr.incidents.rules import load_rules


@dataclass(frozen=True, slots=True)
class Change:
    """What happened to an incident, to be logged once the transaction has committed."""

    kind: str
    """``opened``, ``escalated`` or ``joined``."""
    incident_id: UUID
    rule_id: str


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def item_from_event(event: Event) -> Item:
    """Read the identifiers of a stored event.

    Its attributes are searched for secrets and nothing else: only the matched rule IDs are kept.
    """
    actor = event.payload.get("actor")
    found = event_secrets.secret_rules(event.payload.get("attributes"))
    return Item(
        id=event.id,
        type=ItemType.EVENT,
        org_id=event.org_id,
        app_id=event.app_id,
        seen_at=event.received_at,
        label=event.type,
        actor_id=_text(actor.get("id")) if isinstance(actor, dict) else None,
        session_id=_text(event.payload.get("session_id")),
        source=_text(event.payload.get("source")),
        matches=tuple(GuardMatch(rule_id, event_secrets.TAGS) for rule_id in found),
    )


def item_from_decision(decision: GuardDecisionRecord) -> Item:
    """Read a stored guard decision."""
    return Item(
        id=decision.id,
        type=ItemType.GUARD_DECISION,
        org_id=decision.org_id,
        app_id=decision.app_id,
        seen_at=decision.created_at,
        label=GUARD_DECISION_TYPE,
        actor_id=decision.actor_id,
        session_id=decision.session_id,
        decided_action=decision.decided_action,
        engine_error=decision.engine_error,
        dry_run=decision.dry_run,
        bypassed=decision.bypassed,
        matches=tuple(_guard_match(match) for match in decision.matches),
    )


def item_from_gateway_event(event: McpGatewayEvent) -> Item:
    """Read a denied gateway call: identifiers and a reason code, never content."""
    return Item(
        id=event.id,
        type=ItemType.GATEWAY_DENIAL,
        org_id=event.org_id,
        app_id=event.app_id,
        seen_at=event.created_at,
        label=GATEWAY_DENIAL_TYPE,
        token_id=str(event.token_id),
        server=event.server,
        reason=event.reason,
    )


def _guard_match(match: dict[str, Any]) -> GuardMatch:
    return GuardMatch(rule_id=str(match["rule_id"]), tags=tuple(map(str, match.get("tags", ()))))


def _first_window(
    signals: Sequence[CorrelationSignal], window: timedelta, threshold: int
) -> Sequence[CorrelationSignal]:
    """Return the signals of the first span of ``window`` holding ``threshold``, or none.

    ``signals`` are ordered by ``seen_at``.
    """
    end = 0
    for start, first in enumerate(signals):
        while end < len(signals) and signals[end].seen_at - first.seen_at <= window:
            end += 1
        if end - start >= threshold:
            return signals[start:end]
    return []


class Correlator:
    """Turns items into incidents. Holds no state between calls."""

    def __init__(self, rules: Sequence[Rule] | None = None) -> None:
        """Apply ``rules``, by default every rule plugin."""
        self._rules = load_rules() if rules is None else tuple(rules)

    async def correlate(self, session: AsyncSession, item: Item) -> list[Change]:
        """Apply every rule to ``item``. ``session`` is scoped to the item's tenant."""
        found = [(rule, finding) for rule in self._rules if (finding := rule.match(item))]
        if not found:
            return []
        identifiers = {
            "hawkxdr.org_id": str(item.org_id),
            "hawkxdr.app_id": str(item.app_id),
            "hawkxdr.event_row_id": str(item.id),
        }
        with tracing.tracer().start_as_current_span(
            "incidents.correlate", attributes=identifiers
        ) as span:
            await self._lock(session, item, found)
            changes = [
                change
                for rule, finding in found
                if (change := await self._apply(session, item, rule, finding))
            ]
            outcome = ",".join(sorted({change.kind for change in changes})) or "counted"
            span.set_attributes({"hawkxdr.outcome": outcome, "hawkxdr.count": len(changes)})
        return changes

    async def _lock(
        self, session: AsyncSession, item: Item, found: Sequence[tuple[Rule, Finding]]
    ) -> None:
        names = {
            json.dumps([str(item.org_id), str(item.app_id), rule.rule_id, key])
            for rule, finding in found
            for key in finding.keys
        }
        # One order everywhere, so two workers cannot wait for each other.
        for name in sorted(names):
            await session.execute(
                select(func.pg_advisory_xact_lock(func.hashtextextended(name, 0)))
            )

    async def _apply(
        self, session: AsyncSession, item: Item, rule: Rule, finding: Finding
    ) -> Change | None:
        counted = await session.scalar(
            select(IncidentItem.incident_id).where(
                IncidentItem.org_id == item.org_id,
                IncidentItem.rule_id == rule.rule_id,
                IncidentItem.item_id == item.id,
            )
        )
        if counted is not None:
            return None

        # Keys that may still count the item, with when each was last resolved.
        countable: dict[str, datetime | None] = {}
        busy: set[str] = set()
        for key in finding.keys:
            same_key = (
                IncidentRecord.org_id == item.org_id,
                IncidentRecord.app_id == item.app_id,
                IncidentRecord.rule_id == rule.rule_id,
                IncidentRecord.correlation_key == key,
            )
            incident = await session.scalar(
                select(IncidentRecord)
                .where(*same_key, IncidentRecord.active)
                .with_for_update()
                .execution_options(populate_existing=True)
            )
            if incident is not None:
                if item.seen_at > incident.last_seen + rule.window:
                    # It has been quiet for a whole window: the next one may open.
                    incident.active = False
                    await session.flush()
                elif item.seen_at >= incident.first_seen - rule.window:
                    return await self._join(session, item, rule, finding, incident)
                else:
                    busy.add(key)
            resolved_at = await session.scalar(
                select(func.max(IncidentRecord.resolved_at)).where(*same_key)
            )
            if resolved_at is None or item.seen_at > resolved_at:
                countable[key] = resolved_at

        for key in countable:
            if rule.one_per_actor and not await self._supersede(session, item, rule, key):
                continue
            await self._count(session, item, rule, finding, key)
        for key, resolved_at in countable.items():
            signals = await self._signals(session, item, rule, key, resolved_at)
            if reached := _first_window(signals, rule.window, rule.threshold):
                return await self._open(session, item, rule, finding, key, reached, key not in busy)
        return None

    async def _count(
        self, session: AsyncSession, item: Item, rule: Rule, finding: Finding, key: str
    ) -> None:
        await session.execute(
            delete(CorrelationSignal).where(
                CorrelationSignal.org_id == item.org_id,
                CorrelationSignal.app_id == item.app_id,
                CorrelationSignal.rule_id == rule.rule_id,
                CorrelationSignal.correlation_key == key,
                # Twice the window: a retried item can be processed after newer ones.
                CorrelationSignal.seen_at < item.seen_at - 2 * rule.window,
            )
        )
        await session.execute(
            insert(CorrelationSignal)
            .values(
                org_id=item.org_id,
                app_id=item.app_id,
                rule_id=rule.rule_id,
                correlation_key=key,
                item_id=item.id,
                item_type=item.type.value,
                label=item.label,
                seen_at=item.seen_at,
                severity=finding.severity.value,
                tags=list(finding.tags),
            )
            .on_conflict_do_nothing()
        )

    async def _supersede(self, session: AsyncSession, item: Item, rule: Rule, key: str) -> bool:
        """Keep one signal per actor under ``key``, the newest, and say whether it is ``item``.

        So the signals under a key are one per actor, and stay few however often one actor
        repeats. The actor is read from the stored event a signal points at; an identifier,
        never content. The advisory lock on the key is already held.
        """
        same_actor = (
            select(Event.id)
            .where(
                Event.org_id == item.org_id,
                Event.id == CorrelationSignal.item_id,
                Event.received_at == CorrelationSignal.seen_at,
                Event.payload["actor"]["id"].astext == item.actor_id,
            )
            .exists()
        )
        theirs = (
            CorrelationSignal.org_id == item.org_id,
            CorrelationSignal.app_id == item.app_id,
            CorrelationSignal.rule_id == rule.rule_id,
            CorrelationSignal.correlation_key == key,
            CorrelationSignal.item_id != item.id,
            same_actor,
        )
        newer = await session.scalar(
            select(CorrelationSignal.item_id)
            .where(*theirs, CorrelationSignal.seen_at > item.seen_at)
            .limit(1)
        )
        if newer is not None:
            return False
        await session.execute(delete(CorrelationSignal).where(*theirs))
        return True

    async def _signals(
        self,
        session: AsyncSession,
        item: Item,
        rule: Rule,
        key: str,
        resolved_at: datetime | None,
    ) -> Sequence[CorrelationSignal]:
        query = (
            select(CorrelationSignal)
            .where(
                CorrelationSignal.org_id == item.org_id,
                CorrelationSignal.app_id == item.app_id,
                CorrelationSignal.rule_id == rule.rule_id,
                CorrelationSignal.correlation_key == key,
                CorrelationSignal.seen_at.between(
                    item.seen_at - rule.window, item.seen_at + rule.window
                ),
            )
            .order_by(CorrelationSignal.seen_at, CorrelationSignal.item_id)
        )
        if resolved_at is not None:
            query = query.where(CorrelationSignal.seen_at > resolved_at)
        return (await session.scalars(query)).all()

    async def _open(
        self,
        session: AsyncSession,
        item: Item,
        rule: Rule,
        finding: Finding,
        key: str,
        signals: Sequence[CorrelationSignal],
        active: bool,
    ) -> Change:
        incident_id = uuid4()
        session.add(
            IncidentRecord(
                id=incident_id,
                org_id=item.org_id,
                app_id=item.app_id,
                rule_id=rule.rule_id,
                correlation_key=key,
                title=finding.title,
                severity=highest(
                    [Severity(signal.severity) for signal in signals]
                    + [rule.severity_at(len(signals))]
                ).value,
                active=active,
                first_seen=signals[0].seen_at,
                last_seen=signals[-1].seen_at,
                item_count=len(signals),
                tags=sorted({tag for signal in signals for tag in signal.tags}),
            )
        )
        await session.flush()
        session.add_all(
            IncidentItem(
                incident_id=incident_id,
                item_id=signal.item_id,
                org_id=item.org_id,
                rule_id=rule.rule_id,
                item_type=signal.item_type,
                label=signal.label,
                seen_at=signal.seen_at,
            )
            for signal in signals
        )
        await session.flush()
        # Used up, under every key they were counted by.
        await session.execute(
            delete(CorrelationSignal).where(
                CorrelationSignal.org_id == item.org_id,
                CorrelationSignal.rule_id == rule.rule_id,
                CorrelationSignal.item_id.in_([signal.item_id for signal in signals]),
            )
        )
        await self._publish(session, item, incident_id, INCIDENT_OPENED_TYPE)
        return Change("opened", incident_id, rule.rule_id)

    async def _join(
        self,
        session: AsyncSession,
        item: Item,
        rule: Rule,
        finding: Finding,
        incident: IncidentRecord,
    ) -> Change:
        session.add(
            IncidentItem(
                incident_id=incident.id,
                item_id=item.id,
                org_id=item.org_id,
                rule_id=rule.rule_id,
                item_type=item.type.value,
                label=item.label,
                seen_at=item.seen_at,
            )
        )
        before = Severity(incident.severity)
        incident.item_count += 1
        incident.first_seen = min(incident.first_seen, item.seen_at)
        incident.last_seen = max(incident.last_seen, item.seen_at)
        incident.tags = sorted({*incident.tags, *finding.tags})
        severity = highest([before, finding.severity, rule.severity_at(incident.item_count)])
        incident.severity = severity.value
        await session.flush()
        if severity is before:
            return Change("joined", incident.id, rule.rule_id)
        await self._publish(session, item, incident.id, INCIDENT_ESCALATED_TYPE)
        return Change("escalated", incident.id, rule.rule_id)

    async def _publish(
        self, session: AsyncSession, item: Item, incident_id: UUID, message_type: str
    ) -> None:
        parent = tracing.traceparent()
        trace_context = {} if parent is None else {"traceparent": parent}
        session.add(
            OutboxMessage(
                org_id=item.org_id,
                topic=INCIDENTS_TOPIC,
                payload={
                    "event_row_id": str(incident_id),
                    "received_at": item.seen_at.isoformat(),
                    "app_id": str(item.app_id),
                    "type": message_type,
                    **trace_context,
                },
            )
        )
