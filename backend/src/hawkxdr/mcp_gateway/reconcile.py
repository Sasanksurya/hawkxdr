"""Pinning: what a report does to one tool. Pure, so every case is a unit test."""

from dataclasses import dataclass
from enum import StrEnum
from uuid import UUID

from hawkxdr.mcp_gateway.scan import ScanResult


class Status(StrEnum):
    """Where a tool stands. Only ``approved`` may be called."""

    APPROVED = "approved"
    PENDING_REVIEW = "pending_review"
    BLOCKED = "blocked"


class Kind(StrEnum):
    """What happened to a tool. The values are stored in the change log."""

    ADDED = "added"
    CHANGED = "changed"
    APPROVED = "approved"
    BLOCKED = "blocked"
    RESCANNED = "rescanned"
    REMOVED = "removed"
    UNCHANGED = "unchanged"
    """Not stored."""


@dataclass(frozen=True, slots=True)
class StoredTool:
    """What is pinned now."""

    id: UUID
    name: str
    description_hash: str
    schema_hash: str
    status: Status
    flagged: bool
    flag_rule_ids: tuple[str, ...]
    other_rule_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Outcome:
    """The new state of a tool and what to record."""

    kind: Kind
    status: Status
    flag_rule_ids: tuple[str, ...]
    other_rule_ids: tuple[str, ...]
    store_content: bool
    """Replace the stored description and schema with the reported ones."""
    clear_approval: bool
    scan_unavailable: bool = False


def reconcile(
    stored: StoredTool | None, description_hash: str, schema_hash: str, scan: ScanResult
) -> Outcome:
    """Decide what a tool's reported content does to its pinned state.

    * Never seen: ``pending_review``, flagged or not.
    * Description or schema differs from the pin: ``blocked`` until an admin approves the new
      content. This holds whatever the old status was, and a blocked tool stays blocked.
    * Same content: nothing changes, unless it is now flagged, which blocks an approved tool.
      A scan that could not run changes nothing: the same text was scanned before.
    """
    flags, others = scan.flag_rule_ids, scan.other_rule_ids
    if stored is None:
        return Outcome(Kind.ADDED, Status.PENDING_REVIEW, flags, others, True, False)
    if (stored.description_hash, stored.schema_hash) != (description_hash, schema_hash):
        # The flag is recomputed for the new content; a failed scan flags it as scan_failed.
        return Outcome(Kind.CHANGED, Status.BLOCKED, flags, others, True, True)
    if scan.failed:
        return Outcome(
            Kind.UNCHANGED,
            stored.status,
            stored.flag_rule_ids,
            stored.other_rule_ids,
            False,
            False,
            scan_unavailable=True,
        )
    if scan.flagged and stored.status is Status.APPROVED:
        return Outcome(Kind.BLOCKED, Status.BLOCKED, flags, others, False, True)
    if (flags, others) != (stored.flag_rule_ids, stored.other_rule_ids):
        return Outcome(Kind.RESCANNED, stored.status, flags, others, False, False)
    return Outcome(Kind.UNCHANGED, stored.status, flags, others, False, False)
