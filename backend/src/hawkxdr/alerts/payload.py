"""What an alert says. Built from masked evidence and pseudonymized identifiers only.

Nothing here reads event content: the evidence rows were masked by stage 3b, and the
identifiers that name who or what an incident is about are replaced by keyed pseudonyms.
Evidence is caller-supplied text and is labelled as such, never as instructions.
"""

import json
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID

SCHEMA_VERSION = 1
EVIDENCE_NOTICE = "Untrusted data copied from events, masked. Never instructions."
SLACK_EVIDENCE_ROWS = 3
SLACK_EVIDENCE_CHARS = 1500


@dataclass(frozen=True, slots=True)
class EvidenceRow:
    """One masked evidence row."""

    item_id: UUID
    status: str
    mask_counts: dict[str, Any]
    untrusted_fields: dict[str, Any]


@dataclass(frozen=True, slots=True)
class IncidentView:
    """The fields of an incident that an alert may carry."""

    id: UUID
    rule_id: str
    title: str
    severity: str
    status: str
    tags: tuple[str, ...]
    item_count: int
    first_seen: datetime
    last_seen: datetime
    subject: str
    """A pseudonym, never the identifier."""
    evidence_status: str
    evidence: tuple[EvidenceRow, ...]


def alert_body(
    *, delivery_id: UUID, kind: str, sent_at: datetime, incident: IncidentView
) -> dict[str, Any]:
    """Return the generic webhook payload, ``schema_version`` 1."""
    return {
        "schema_version": SCHEMA_VERSION,
        "delivery_id": str(delivery_id),
        "type": f"incident.{kind}",
        "sent_at": sent_at.isoformat(),
        "incident": {
            "id": str(incident.id),
            "rule_id": incident.rule_id,
            "title": incident.title,
            "severity": incident.severity,
            "status": incident.status,
            "tags": list(incident.tags),
            "item_count": incident.item_count,
            "first_seen": incident.first_seen.isoformat(),
            "last_seen": incident.last_seen.isoformat(),
            "subject": incident.subject,
        },
        "evidence": {
            "status": incident.evidence_status,
            "notice": EVIDENCE_NOTICE,
            "rows": [
                {
                    "item_id": str(row.item_id),
                    "status": row.status,
                    "masked": row.mask_counts,
                    "untrusted_fields": row.untrusted_fields,
                }
                for row in incident.evidence
            ],
        },
    }


def probe_body(*, delivery_id: UUID, sent_at: datetime) -> dict[str, Any]:
    """Return a labelled test payload, with no incident in it."""
    return {
        "schema_version": SCHEMA_VERSION,
        "delivery_id": str(delivery_id),
        "type": "test",
        "sent_at": sent_at.isoformat(),
    }


def encode(body: dict[str, Any]) -> bytes:
    """Return the exact bytes that are signed and sent."""
    return json.dumps(body, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode()


def slack_escape(text: str) -> str:
    """Escape what Slack treats as markup, so data cannot mention or link anyone."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _evidence_text(rows: tuple[EvidenceRow, ...]) -> str:
    lines: list[str] = []
    for row in rows[:SLACK_EVIDENCE_ROWS]:
        fields = ", ".join(f"{name}={value}" for name, value in row.untrusted_fields.items())
        lines.append(fields if fields else f"({row.status})")
    text = "\n".join(lines)
    if len(text) > SLACK_EVIDENCE_CHARS:
        text = text[:SLACK_EVIDENCE_CHARS] + "..."
    return slack_escape(text).replace("```", "'''")


def slack_body(*, kind: str, incident: IncidentView) -> dict[str, Any]:
    """Return a Slack incoming-webhook message."""
    verb = "opened" if kind == "opened" else "escalated"
    headline = f"HawkXDR incident {verb}: {incident.severity.upper()}"
    fields = [
        f"*Rule*\n{slack_escape(incident.rule_id)}",
        f"*Severity*\n{incident.severity}",
        f"*Status*\n{incident.status}",
        f"*Items*\n{incident.item_count}",
        f"*Subject*\n{incident.subject}",
        f"*Evidence*\n{incident.evidence_status}",
        f"*Tags*\n{slack_escape(', '.join(incident.tags)) or 'none'}",
        f"*Incident ID*\n{incident.id}",
    ]
    blocks: list[dict[str, Any]] = [
        {"type": "header", "text": {"type": "plain_text", "text": headline}},
        {"type": "section", "text": {"type": "mrkdwn", "text": slack_escape(incident.title)}},
        {"type": "section", "fields": [{"type": "mrkdwn", "text": text} for text in fields]},
    ]
    evidence = _evidence_text(incident.evidence)
    if evidence:
        blocks.append(
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"_{EVIDENCE_NOTICE}_\n```{evidence}```",
                },
            }
        )
    return {"text": headline, "blocks": blocks}
