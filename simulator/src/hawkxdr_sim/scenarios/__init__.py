"""The checks, one per catalog entry."""

import importlib

MODULES = (
    "abuse",
    "approvals",
    "audit",
    "credentials",
    "data",
    "injection",
    "mcp",
    "retention",
    "ssrf",
    "tenancy",
)


def load() -> None:
    """Import every module, which registers its checks."""
    for name in MODULES:
        importlib.import_module(f"{__name__}.{name}")
