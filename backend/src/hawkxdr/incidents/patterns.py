"""What a secret or a structured identifier looks like, and how to shorten an identity.

Plain ``re``, so the CLI can mask identifiers without loading a language model. The
secret patterns named ``GUARD_*`` are the guard's (``policies/guard/leaked_secret.rego``);
a test fails if the two drift apart. The others exist only for masking, where hiding
too much is better than too little.
"""

import ipaddress
import re

GUARD_PROVIDER_KEY = (
    r"\b(AKIA|ASIA)[0-9A-Z]{16}\b",
    r"\bgh[pousr]_[A-Za-z0-9]{36,}|\bgithub_pat_[A-Za-z0-9_]{60,}|\bglpat-[A-Za-z0-9_-]{20,}",
    r"\bsk-ant-[A-Za-z0-9_-]{20,}|\bsk-(proj-|svcacct-)?[A-Za-z0-9_-]{32,}",
    r"\bAIza[0-9A-Za-z_-]{35}|\bxox[abprs]-[0-9A-Za-z-]{10,}|\b[rs]k_live_[0-9A-Za-z]{24,}",
    r"\bnpm_[A-Za-z0-9]{36}\b|\bSG\.[\w-]{22}\.[\w-]{43}|\bhxk_[A-Za-z0-9_-]{40,}",
)
GUARD_PRIVATE_KEY_HEADER = r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY( BLOCK)?-----"
GUARD_CONNECTION_STRING = (
    r"""(?i:\b(postgres(ql)?(\+[a-z0-9]+)?|mysql(\+[a-z0-9]+)?|mongodb(\+srv)?|rediss?|amqps?|mssql|ftp|https?)://[^\s/:@'"]*:[^\s/@'"<{$*][^\s/@'"]{2,}@[^\s/'"]+)""",
    r"(?i:\b(server|host|data source)=[^;\n]+;[^\n]{0,100}\b(password|pwd)=[^;\s<{$*][^;\s]{2,})",
)
GUARD_JWT = r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{10,}"
GUARD_BEARER = r"(?i)\bbearer\s+[a-z0-9._~+/-]{20,}"

# The whole block, not only the header, and to the end of the text if it was cut off.
_PRIVATE_KEY_BLOCK = (
    GUARD_PRIVATE_KEY_HEADER + r"[\s\S]*?(-----END [A-Z ]{0,30}PRIVATE KEY( BLOCK)?-----|\Z)"
)

SECRETS: dict[str, tuple[str, ...]] = {
    "PRIVATE_KEY": (_PRIVATE_KEY_BLOCK,),
    "CONNECTION_STRING": (
        *GUARD_CONNECTION_STRING,
        # Any address carrying a login, whatever characters the password holds.
        r"""(?i)\b[a-z][a-z0-9+.-]{1,30}://[^\s/'"]*:[^\s'"]*@[^\s/'"]+""",
    ),
    "PROVIDER_KEY": GUARD_PROVIDER_KEY,
    "JWT": (GUARD_JWT, r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_.-]*"),
    "BEARER_TOKEN": (GUARD_BEARER, r"\bBasic\s+[A-Za-z0-9+/]{16,}={0,2}"),
    "SECRET_FIELD": (
        r"(?i)(?<![a-z])(password|passwd|pwd|secret|client_secret|api[_-]?key|token)"
        r"""["']?\s*[:=]\s*["']?(?!<SECRET_FIELD>)[^\s"';,&]{4,}""",
    ),
}

EMAIL = r"""[^\s@<>()\[\],;:"'=]+@[^\s@<>()\[\],;:"'=/]+\.[^\W\d_]{2,}"""
_SECRET_SEARCH = {
    label: tuple(re.compile(pattern) for pattern in patterns) for label, patterns in SECRETS.items()
}

SECRET_KEY_NAME = re.compile(
    r"(?i)passw|passwd|pwd|secret|token|api[_-]?key|authorization|cookie|private[_-]?key|credential"
)
"""A field with such a name holds a secret, whatever its value looks like."""


def secret_type(value: str) -> str | None:
    """Return the kind of secret found in ``value``, or ``None``."""
    for label, patterns in _SECRET_SEARCH.items():
        if any(pattern.search(value) for pattern in patterns):
            return label
    return None


def mask_identity(value: str) -> tuple[str, str]:
    """Return ``value`` shortened so it can be told apart but not read, and its kind.

    Actors, sessions and sources are caller-supplied and may be names, emails,
    addresses or tokens.
    """
    if (label := secret_type(value)) is not None:
        return f"<{label}>", label
    if re.fullmatch(EMAIL, value):
        local, _, domain = value.rpartition("@")
        return f"{local[0]}***@{domain}", "EMAIL_ADDRESS"
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        pass
    else:
        if address.version == 4:
            return ".".join(value.split(".")[:2]) + ".x.x", "IP_ADDRESS"
        return ":".join(address.exploded.split(":")[:2]) + "::x", "IP_ADDRESS"
    return (f"{value[:2]}***" if len(value) > 3 else "***"), "IDENTIFIER"


def mask_correlation_key(key: str) -> str:
    """Mask the identifier in a ``name:value`` correlation key."""
    name, separator, value = key.partition(":")
    if not separator:
        return mask_identity(key)[0]
    return f"{name}:{mask_identity(value)[0]}"
