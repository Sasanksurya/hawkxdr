"""Failed logins for many different accounts of one application."""

from datetime import timedelta

from hawkxdr.core.settings import PasswordSprayingSettings
from hawkxdr.incidents.base import Finding, Item, ItemType, Rule, Severity, keys

# brute_force_login names the same event type; a test compares the two.
FAILED_LOGIN = "auth.login_failed"


class PasswordSpraying(Rule):
    """Failed logins for N different accounts (default 15) within a window (default 5 minutes).

    Counted per application, whatever the source: spraying spreads both, so neither the
    per-account nor the per-source count of ``brute_force_login`` sees it. N and the window come
    from ``PASSWORD_SPRAYING_THRESHOLD`` and ``PASSWORD_SPRAYING_WINDOW_SECONDS``.

    No tags: the registry has no entry that honestly describes password guessing.
    """

    rule_id = "password_spraying"
    one_per_actor = True

    def __init__(self, threshold: int, window: timedelta) -> None:
        """Open an incident at ``threshold`` accounts within ``window``."""
        self.threshold = threshold
        self.window = window

    def match(self, item: Item) -> Finding | None:
        """Count a failed login that names an account, against its application."""
        if item.type is not ItemType.EVENT or item.label != FAILED_LOGIN or not item.actor_id:
            return None
        return Finding(
            keys=keys(app=str(item.app_id)),
            severity=Severity.HIGH,
            title="Failed logins across many accounts",
        )

    def severity_at(self, item_count: int) -> Severity:
        """High from the first: many accounts at once is not one person mistyping."""
        return Severity.HIGH


_settings = PasswordSprayingSettings()
rule = PasswordSpraying(
    _settings.password_spraying_threshold,
    timedelta(seconds=_settings.password_spraying_window_seconds),
)
