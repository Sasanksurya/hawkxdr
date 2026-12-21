"""A guard match serious enough to open an incident on its own."""

from datetime import timedelta

from hawkxdr.incidents.base import Finding, Item, ItemType, Rule, Severity, keys

CRITICAL_RULES = frozenset(
    {
        "leaked_secret.provider_key",
        "leaked_secret.private_key",
        "leaked_secret.connection_string",
    }
)


class CriticalSingleMatch(Rule):
    """A secret in checked content or in an event, whatever the organization's guard modes.

    Later matches by the same actor or session within an hour join the incident.
    """

    rule_id = "critical_single_match"
    window = timedelta(hours=1)

    def match(self, item: Item) -> Finding | None:
        """Open for the first critical guard rule among the matches."""
        if item.type not in (ItemType.GUARD_DECISION, ItemType.EVENT):
            return None
        critical = sorted(
            (match for match in item.matches if match.rule_id in CRITICAL_RULES),
            key=lambda match: match.rule_id,
        )
        if not critical:
            return None
        # One group only: the actor, else the session, else the application.
        group = keys(actor=item.actor_id, session=item.session_id)[:1] or ("app",)
        found_in = "Secret in an event" if item.type is ItemType.EVENT else "Critical guard match"
        return Finding(
            keys=group,
            severity=Severity.CRITICAL,
            # A known rule ID, not input.
            title=f"{found_in}: {critical[0].rule_id}",
            tags=tuple(sorted({tag for match in critical for tag in match.tags})),
        )


rule = CriticalSingleMatch()
