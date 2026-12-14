"""One actor or session that keeps being blocked."""

from datetime import timedelta

from hawkxdr.incidents.base import Finding, Item, ItemType, Rule, Severity, keys


class RepeatedGuardBlocks(Rule):
    """5 blocked checks within 10 minutes.

    A block counts if the policy decided it, so ``alert_only`` organizations are
    covered. Dry runs, the kill switch and engine failures say nothing about the caller.
    """

    rule_id = "repeated_guard_blocks"
    window = timedelta(minutes=10)
    threshold = 5

    def match(self, item: Item) -> Finding | None:
        """Count a block by its actor, then by its session."""
        if (
            item.type is not ItemType.GUARD_DECISION
            or item.decided_action != "block"
            or item.engine_error
            or item.dry_run
            or item.bypassed
        ):
            return None
        found = keys(actor=item.actor_id, session=item.session_id)
        if not found:
            return None
        return Finding(
            keys=found,
            severity=Severity.MEDIUM,
            title="Repeated guard blocks",
            tags=tuple(sorted({tag for match in item.matches for tag in match.tags})),
        )


rule = RepeatedGuardBlocks()
