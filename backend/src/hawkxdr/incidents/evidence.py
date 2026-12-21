"""Build the masked evidence of an incident, inside the caller's transaction.

Run by a worker when an incident is opened or escalated, after correlation has
committed. It is safe to repeat and to run in several workers at once:

* Only items without a row are read and masked, so an escalation redoes none.
* No lock is held while masking. A per-incident advisory lock is taken to insert, and
  the row limit is checked again under it.
* An item that cannot be masked gets a row marked ``unavailable`` and no content.
  Nothing that was read from it is stored, logged or raised.

Everything read here is untrusted data. It is copied, masked and shortened, never
interpreted.
"""

import asyncio
import functools
import json
from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any
from uuid import UUID

import structlog
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.core import tracing
from hawkxdr.core.db.models import (
    Event,
    GuardDecisionRecord,
    IncidentEvidence,
    IncidentItem,
    IncidentRecord,
    McpGatewayEvent,
)
from hawkxdr.incidents import event_secrets, patterns
from hawkxdr.incidents.base import ItemType
from hawkxdr.incidents.masking import INPUT_CHARS, Masker, default_masker

MAX_ROWS = 20
MAX_ROW_BYTES = 2048
MAX_FIELD_CHARS = 500
ITEM_TIMEOUT_SECONDS = 2.0
TOTAL_TIMEOUT_SECONDS = 10.0

EVENT_ATTRIBUTES: dict[str, tuple[str, ...]] = {
    "ai.input": ("content",),
    "ai.output": ("content",),
    "ai.tool_call": ("tool", "arguments"),
    "data.record_access": ("resource", "action", "record_id"),
    "auth.login": ("outcome", "reason", "username", "email"),
    "auth.login_failed": ("outcome", "reason", "username", "email"),
}
"""The only attributes ever read. Attributes are free-form, so any other is only counted."""
IDENTITY_ATTRIBUTES = frozenset({"username", "email"})

# One thread: the model is not promised to be thread-safe, and masking is CPU-bound.
_THREAD = ThreadPoolExecutor(max_workers=1, thread_name_prefix="masking")
_ACTOR_TYPES = frozenset({"user", "agent", "service"})

log = structlog.get_logger(__name__)


@dataclass(frozen=True, slots=True)
class Evidence:
    """The masked fields of one item, and how many of each kind of value were masked."""

    fields: dict[str, Any]
    counts: Counter[str]


class _Masking:
    """Masks the values of one item, counting what it replaced."""

    def __init__(self, masker: Masker) -> None:
        self._masker = masker
        self.counts: Counter[str] = Counter()

    def identity(self, value: object) -> str | None:
        if not isinstance(value, str) or not value:
            return None
        masked, kind = patterns.mask_identity(value)
        self.counts[kind] += 1
        return masked[:MAX_FIELD_CHARS]

    def value(self, value: object) -> str:
        """Return ``value``, of any JSON shape, as one masked and shortened text."""
        if isinstance(value, str):
            text = value
        else:
            lines: list[str] = []
            size = 0
            for line in self._lines(value, ""):
                lines.append(line)
                size += len(line) + 1
                if size > INPUT_CHARS:
                    break
            text = "\n".join(lines)
        masked = self._masker.mask(text)
        self.counts.update(masked.counts)
        return masked.text[:MAX_FIELD_CHARS]

    def _lines(self, value: object, path: str) -> Iterator[str]:
        """Yield ``path: value`` lines. Unescaped, so patterns see the text as it was."""
        if isinstance(value, dict):
            for name, child in value.items():
                if patterns.SECRET_KEY_NAME.search(name):
                    self.counts["SECRET_FIELD"] += 1
                    yield f"{path}{name}: <SECRET_FIELD>"
                else:
                    yield from self._lines(child, f"{path}{name}.")
        elif isinstance(value, list):
            for index, child in enumerate(value):
                yield from self._lines(child, f"{path}{index}.")
        else:
            text = value if isinstance(value, str) else json.dumps(value)
            yield f"{path.rstrip('.')}: {text}" if path else text


def event_evidence(masker: Masker, event_type: str, payload: dict[str, Any]) -> Evidence:
    """Mask the listed fields of a stored event."""
    masking = _Masking(masker)
    actor = payload.get("actor")
    actor = actor if isinstance(actor, dict) else {}
    actor_type = actor.get("type")
    attributes = payload.get("attributes")
    attributes = attributes if isinstance(attributes, dict) else {}
    listed = EVENT_ATTRIBUTES.get(event_type, ())
    shown: dict[str, str | None] = {}
    for name in listed:
        if name not in attributes:
            continue
        value = attributes[name]
        if name in IDENTITY_ATTRIBUTES and isinstance(value, str):
            shown[name] = masking.identity(value)
        else:
            shown[name] = masking.value(value)
    fields = {
        "event_type": event_type if event_type in EVENT_ATTRIBUTES else None,
        "actor_type": actor_type if actor_type in _ACTOR_TYPES else None,
        "actor": masking.identity(actor.get("id")),
        "session": masking.identity(payload.get("session_id")),
        "source": masking.identity(payload.get("source")),
        "attributes": shown,
        "attributes_omitted": len(attributes.keys() - set(listed)),
    }
    # Which secret rules matched, in any attribute, listed or not. Never the value or its name.
    if found := event_secrets.secret_rules(attributes):
        fields["rules"] = [
            {
                "rule_id": rule_id,
                "severity": "critical",
                "reason": "a secret in an event attribute",
                "tags": list(event_secrets.TAGS),
            }
            for rule_id in found
        ]
    return Evidence(_fit(fields), masking.counts)


def decision_evidence(
    masker: Masker,
    stage: str,
    actor_id: str | None,
    session_id: str | None,
    matches: Sequence[dict[str, Any]],
) -> Evidence:
    """Describe a guard decision. It holds no content; its rules wrote the reasons."""
    masking = _Masking(masker)
    fields = {
        "stage": stage,
        "actor": masking.identity(actor_id),
        "session": masking.identity(session_id),
        "rules": [
            {name: match.get(name) for name in ("rule_id", "severity", "reason", "tags")}
            for match in matches
        ],
    }
    return Evidence(_fit(fields), masking.counts)


def gateway_evidence(
    masker: Masker, server: str, tool: str, reason: str, token_id: str
) -> Evidence:
    """Describe a denied gateway call. It holds no arguments; the reason is a fixed code."""
    masking = _Masking(masker)
    fields = {
        "reason": reason,
        "server": masking.value(server),
        "tool": masking.value(tool),
        "token": masking.identity(token_id),
    }
    return Evidence(_fit(fields), masking.counts)


def _size(fields: dict[str, Any]) -> int:
    return len(json.dumps(fields, separators=(",", ":"), ensure_ascii=False).encode())


def _fit(fields: dict[str, Any]) -> dict[str, Any]:
    """Shorten the longest text, then drop rules, until the row is small enough."""
    while _size(fields) > MAX_ROW_BYTES:
        attributes: dict[str, str] = fields.get("attributes") or {}
        longest = max(attributes, key=lambda name: len(attributes[name] or ""), default=None)
        if longest is not None and attributes[longest]:
            attributes[longest] = attributes[longest][: len(attributes[longest]) // 2]
        elif fields.get("rules"):
            fields["rules"].pop()
        else:
            return {}
    return fields


class EvidenceBuilder:
    """Builds evidence. Make one per event loop."""

    def __init__(
        self,
        masker: Masker | None = None,
        *,
        item_timeout: float = ITEM_TIMEOUT_SECONDS,
        total_timeout: float = TOTAL_TIMEOUT_SECONDS,
    ) -> None:
        """Mask with ``masker``, by default the process's, loading it now."""
        self._masker = default_masker() if masker is None else masker
        self._item_timeout = item_timeout
        self._total_timeout = total_timeout
        # So that waiting for the thread does not count against an item's time.
        self._turn = asyncio.Lock()

    async def build(self, session: AsyncSession, incident_id: UUID) -> None:
        """Add evidence for items that have none, and mark the incident.

        ``session`` is scoped to the incident's tenant.
        """
        org_id = await session.scalar(
            select(IncidentRecord.org_id).where(IncidentRecord.id == incident_id)
        )
        have = select(IncidentEvidence.item_id).where(IncidentEvidence.incident_id == incident_id)
        remaining = MAX_ROWS - len((await session.scalars(have)).all())
        if org_id is None or remaining <= 0:
            return
        items = (
            await session.scalars(
                select(IncidentItem)
                .where(IncidentItem.incident_id == incident_id, IncidentItem.item_id.not_in(have))
                .order_by(IncidentItem.seen_at, IncidentItem.item_id)
                .limit(remaining)
            )
        ).all()
        if not items:
            return
        with tracing.tracer().start_as_current_span(
            "incidents.evidence", attributes={"hawkxdr.org_id": str(org_id)}
        ) as span:
            rows = await self._rows(session, org_id, incident_id, items)
            await self._store(session, incident_id, rows)
            span.set_attribute("hawkxdr.count", len(rows))

    async def _rows(
        self,
        session: AsyncSession,
        org_id: UUID,
        incident_id: UUID,
        items: Sequence[IncidentItem],
    ) -> list[dict[str, Any]]:
        sources = await self._sources(session, items)
        rows: list[dict[str, Any]] = []
        spent = 0.0
        for item in items:
            evidence: Evidence | None = None
            if (source := sources.get(item.item_id)) is not None and spent < self._total_timeout:
                evidence, seconds = await self._mask(source, incident_id, item.item_id)
                spent += seconds
            rows.append(
                {
                    "incident_id": incident_id,
                    "item_id": item.item_id,
                    "org_id": org_id,
                    "item_type": item.item_type,
                    "status": "unavailable" if evidence is None else "masked",
                    "untrusted_fields": {} if evidence is None else evidence.fields,
                    "mask_counts": {} if evidence is None else dict(evidence.counts),
                }
            )
        return rows

    async def _sources(
        self, session: AsyncSession, items: Sequence[IncidentItem]
    ) -> dict[UUID, Callable[[], Evidence]]:
        """Read the items' records, and return for each what masks it."""
        events = [item for item in items if item.item_type == ItemType.EVENT]
        decisions = [item for item in items if item.item_type == ItemType.GUARD_DECISION]
        denials = [item for item in items if item.item_type == ItemType.GATEWAY_DENIAL]
        sources: dict[UUID, Callable[[], Evidence]] = {}
        if denials:
            for denial in await session.scalars(
                select(McpGatewayEvent).where(
                    McpGatewayEvent.id.in_([item.item_id for item in denials]),
                    McpGatewayEvent.created_at.in_([item.seen_at for item in denials]),
                )
            ):
                sources[denial.id] = functools.partial(
                    gateway_evidence,
                    self._masker,
                    denial.server,
                    denial.tool,
                    denial.reason,
                    str(denial.token_id),
                )
        if events:
            for event in await session.scalars(
                select(Event).where(
                    Event.id.in_([item.item_id for item in events]),
                    # The partition key, so only the months concerned are searched.
                    Event.received_at.in_([item.seen_at for item in events]),
                )
            ):
                sources[event.id] = functools.partial(
                    event_evidence, self._masker, event.type, event.payload
                )
        if decisions:
            for decision in await session.scalars(
                select(GuardDecisionRecord).where(
                    GuardDecisionRecord.id.in_([item.item_id for item in decisions]),
                    GuardDecisionRecord.created_at.in_([item.seen_at for item in decisions]),
                )
            ):
                sources[decision.id] = functools.partial(
                    decision_evidence,
                    self._masker,
                    decision.stage,
                    decision.actor_id,
                    decision.session_id,
                    decision.matches,
                )
        return sources

    async def _mask(
        self, source: Callable[[], Evidence], incident_id: UUID, item_id: UUID
    ) -> tuple[Evidence | None, float]:
        """Run ``source`` off the event loop. ``None`` means nothing may be stored."""
        loop = asyncio.get_running_loop()
        async with self._turn:
            started = loop.time()
            evidence: Evidence | None = None
            try:
                evidence = await asyncio.wait_for(
                    loop.run_in_executor(_THREAD, source), self._item_timeout
                )
            except Exception as error:  # whatever it was, the text must not leave
                # The class name only: a message or traceback can quote the text.
                log.warning(
                    "evidence_unavailable",
                    error=type(error).__name__,
                    incident_id=str(incident_id),
                    item_id=str(item_id),
                )
            return evidence, loop.time() - started

    async def _store(
        self, session: AsyncSession, incident_id: UUID, rows: list[dict[str, Any]]
    ) -> None:
        await session.execute(
            select(func.pg_advisory_xact_lock(func.hashtextextended(f"evidence:{incident_id}", 0)))
        )
        stored = IncidentEvidence.incident_id == incident_id
        present = set(await session.scalars(select(IncidentEvidence.item_id).where(stored)))
        new = [row for row in rows if row["item_id"] not in present]
        if new := new[: max(MAX_ROWS - len(present), 0)]:
            await session.execute(insert(IncidentEvidence).values(new).on_conflict_do_nothing())
        readable = await session.scalar(
            select(func.count())
            .select_from(IncidentEvidence)
            .where(stored, IncidentEvidence.status == "masked")
        )
        incident = await session.get(IncidentRecord, incident_id)
        if incident is not None:
            incident.evidence_status = "ready" if readable else "unavailable"
            incident.evidence_updated_at = func.now()
