"""Refusals of the operator and approval code. ``code`` is a short, closed reason."""

from hawkxdr.tenants.service import TenantError


class ApprovalRefused(TenantError):
    """A request that cannot be granted. ``code`` is safe to show; nothing else is."""

    def __init__(self, code: str, candidates: tuple[dict[str, str], ...] = ()) -> None:
        """Keep the reason code, and the allowed choices when a target must be picked."""
        super().__init__(code)
        self.code = code
        self.candidates = candidates
