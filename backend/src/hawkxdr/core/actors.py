"""Who revoked something, as text with a stated level of trust (stage 6c).

``operator:<name> (<operator id>)`` is **verified**: it is built only from an authenticated
operator. ``cli:<actor> (self-declared)`` is what someone typed on the admin command line and
is never verified. ``UNKNOWN_REVOKER`` marks revocations made before the column existed.

No path revokes automatically, so there is no ``system:`` form. A new automatic path must add
one, in the database ``CHECK`` as well as here.
"""

import re
from uuid import UUID

UNKNOWN_REVOKER = "unknown (before stage 6c)"
MAX_REVOKED_BY_LENGTH = 300

# The same text is in the database CHECK constraints (migration 0017); a test compares them.
OPERATOR_PATTERN = (
    r"^operator:[^\n\r]{1,100} \([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\)$"
)
CLI_PATTERN = r"^cli:[^\n\r]{1,200} \(self-declared\)$"
_FORMS = (re.compile(OPERATOR_PATTERN), re.compile(CLI_PATTERN))


def operator_actor(name: str, operator_id: UUID) -> str:
    """Return the verified form. Call only with an operator an authenticated token proved."""
    return f"operator:{name} ({operator_id})"


def cli_actor(actor: str) -> str:
    """Return the self-declared form for a name typed on the admin command line."""
    return f"cli:{actor} (self-declared)"


def is_valid_revoker(text: str) -> bool:
    """Whether ``text`` is one of the two forms a new revocation may carry."""
    return any(form.fullmatch(text) for form in _FORMS)


def require_revoker(text: str) -> str:
    """Return ``text`` if it is a valid new revoker, else refuse: no free text is stored."""
    if not is_valid_revoker(text):
        raise ValueError("revoked_by must be an operator or a self-declared cli actor")
    return text
