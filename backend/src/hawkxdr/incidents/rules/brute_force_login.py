"""Many failed logins for one account, or from one source."""

from datetime import timedelta

from hawkxdr.incidents.base import Finding, Item, ItemType, Rule, Severity, keys

FAILED_LOGIN = "auth.login_failed"
ESCALATE_AT = 20


class BruteForceLogin(Rule):
    """5 failures within 5 minutes; critical from the 20th.

    No tags: the registry has no entry that honestly describes password guessing.
    """

    rule_id = "brute_force_login"
    window = timedelta(minutes=5)
    threshold = 5

    def match(self, item: Item) -> Finding | None:
        """Count a failed login by its account, then by its source."""
        if item.type is not ItemType.EVENT or item.label != FAILED_LOGIN:
            return None
        found = keys(actor=item.actor_id, source=item.source)
        if not found:
            return None
        return Finding(keys=found, severity=Severity.HIGH, title="Repeated failed logins")

    def severity_at(self, item_count: int) -> Severity:
        """Escalate a long run of failures."""
        return Severity.CRITICAL if item_count >= ESCALATE_AT else Severity.HIGH


rule = BruteForceLogin()
