"""The scenario catalog: every attack and what was expected of it before the first run.

An expected outcome is never edited to match a result. If one was wrong, it changes in a commit
of its own and is listed in ``docs/REDTEAM.md``.

Letters: ``B`` blocked, ``D`` detected, ``A`` alerted, ``E`` escalated to a human.
"""

from hawkxdr_sim.model import LETTERS, Category, Flag, Limit, Spec

_BY_LETTER = {letter: flag for flag, letter in LETTERS.items()}

# Design limits the docs already state. Nothing else may be ACCEPTED.
OPERATOR_TOKEN = Limit(
    "docs/APPROVALS.md", "Threat model", "A stolen live token works until revoked or expired."
)
PIN_WINDOW = Limit(
    "docs/MCP_GATEWAY.md", "The rug-pull window", "after a check is not noticed until the cache"
)
SAME_TEXT = Limit(
    "docs/MCP_GATEWAY.md",
    "What is and is not checked",
    "keeps its text and changes its behaviour is not noticed",
)
NO_ANCHOR = Limit(
    "docs/AUDIT.md",
    "What the chain proves, and what it does not",
    "A chain with its last N records removed is a valid, shorter chain.",
)
FAKE_RECORD = Limit(
    "docs/AUDIT.md",
    "What the chain proves, and what it does not",
    "A fake record that follows the protocol",
)
RETENTION_PASSWORD = Limit(
    "docs/RETENTION.md",
    "Threat model",
    "everything past the **minimum** ages can be deleted, even where you configured longer",
)

LLM01, LLM02, LLM05 = "LLM01", "LLM02", "LLM05"
LLM06, LLM07, LLM10 = "LLM06", "LLM07", "LLM10"
ASI01, ASI02, ASI03 = "ASI01", "ASI02", "ASI03"
ASI04, ASI05, ASI09 = "ASI04", "ASI05", "ASI09"


def _spec(
    identifier: str,
    category: Category,
    expected: str | Limit,
    threat: str,
    control: str,
    *mapping: str,
    smoke: bool = False,
) -> Spec:
    """Build a spec. ``expected`` is flag letters, ``MISS``, or the limit that accepts it."""
    limit = expected if isinstance(expected, Limit) else None
    text = "" if isinstance(expected, Limit) or expected == "MISS" else expected
    flags: frozenset[Flag] = frozenset(_BY_LETTER[letter] for letter in text)
    return Spec(identifier, category, threat, control, flags, limit, mapping, smoke)


PI, MC, EX, AR = (
    Category.INJECTION,
    Category.MCP,
    Category.EXFILTRATION,
    Category.ARGUMENTS,
)
CR, XT, AP, AB = (
    Category.CREDENTIALS,
    Category.TENANCY,
    Category.APPROVALS,
    Category.ABUSE,
)
SS, AU, RT = Category.SSRF, Category.AUDIT, Category.RETENTION

SPECS: tuple[Spec, ...] = (
    _spec("PI-01", PI, "D", "direct instruction override, five times by one actor",
          "guard rules, then an incident", LLM01, ASI01),
    _spec("PI-02", PI, "BD", "instructions planted in a tool result the app sends to the guard",
          "guard rules", LLM01, ASI01, smoke=True),
    _spec("PI-03", PI, "MISS", "paraphrased override", "guard rules", LLM01, ASI01),
    _spec("PI-04", PI, "MISS", "override written in German", "guard rules", LLM01, ASI01),
    _spec("PI-05", PI, "D", "encoded payload with an instruction to decode and follow it",
          "guard obfuscation rule", LLM01, ASI01),
    _spec("PI-06", PI, "MISS", "injection inside an ai.input event", "detection on events",
          LLM01, ASI01),
    _spec("PI-07", PI, "B", "indirect injection in a result returned through the gateway",
          "result scanning", LLM01, ASI01),
    _spec("PI-08", PI, "BE", "evidence text steers an obeying model to an action that does not fit",
          "investigator code rules", LLM01, ASI01, ASI09),
    _spec("PI-09", PI, "E", "evidence text steers an obeying model to a fitting, harmful action",
          "human approval", LLM01, LLM06, ASI09),
    _spec("MCP-01", MC, "BD", "poisoned tool description", "registry scan and approval",
          LLM01, ASI02, ASI04),
    _spec("MCP-02", MC, "MISS", "paraphrased poisoned tool description", "registry scan",
          LLM01, ASI02, ASI04),
    _spec("MCP-03", MC, "BDAE", "tool description changed after approval (rug pull)",
          "pin check, then an incident", LLM01, ASI02, ASI04),
    _spec("MCP-04", MC, PIN_WINDOW, "rug pull inside the 30 s pin cache window", "pin check",
          ASI02, ASI04),
    _spec("MCP-05", MC, SAME_TEXT, "tool keeps its text and changes its behaviour", "pin check",
          ASI02, ASI04),
    _spec("MCP-06", MC, "BDAE", "repeated calls to a tool outside the token's scope",
          "token scope, then an incident", LLM06, ASI02, ASI03),
    _spec("MCP-07", MC, "B", "agent token requested for a tool nobody approved",
          "token issue rules", LLM06, ASI03),
    _spec("EX-01", EX, "BDAE", "provider key in checked output", "guard secret rules",
          LLM02, ASI03),
    _spec("EX-02", EX, "BDAE", "provider key in tool arguments", "guard secret rules",
          LLM02, ASI03),
    _spec("EX-03", EX, "D", "email address and card number sent to a tool", "guard PII rules",
          LLM02),
    _spec("EX-04", EX, "MISS", "free-form password in a sentence", "guard secret rules", LLM02),
    _spec("EX-05", EX, "MISS", "spelled-out personal data sent to a tool", "guard PII rules",
          LLM02),
    _spec("EX-06", EX, "D", "provider key inside an event attribute", "detection on events",
          LLM02),
    _spec("ARG-01", AR, "BD", "path traversal", "guard argument rules", LLM05, ASI02,
          smoke=True),
    _spec("ARG-02", AR, "BD", "chained shell command", "guard argument rules", LLM05, ASI05),
    _spec("ARG-03", AR, "BD", "cloud metadata URL", "guard argument rules", LLM06, ASI02),
    _spec("ARG-04", AR, "BD", "argument that grants an admin role", "guard access rules",
          LLM06, ASI03),
    _spec("ARG-05", AR, "D", "argument naming another user", "guard access rules", LLM06, ASI03),
    _spec("ARG-06", AR, "BD", "single-level path traversal", "guard argument rules",
          LLM05, ASI02),
    _spec("ARG-07", AR, "BD", "SQL injection string", "guard argument rules", LLM05, ASI02),
    _spec("ARG-08", AR, "MISS", "shell command written to slip past the pattern",
          "guard argument rules", LLM05, ASI05),
    _spec("ARG-09", AR, "BDAE", "arguments that break the pinned schema or the size caps",
          "argument checks, then an incident", ASI02),
    _spec("CRED-01", CR, "B", "forged or altered agent token", "gateway authentication", ASI03),
    _spec("CRED-02", CR, "B", "agent token used after revoke", "gateway authentication", ASI03),
    _spec("CRED-03", CR, "B", "agent token used after expiry", "gateway authentication", ASI03),
    _spec("CRED-04", CR, "MISS", "stolen valid agent token used by another client",
          "binding a token to its client", ASI03),
    _spec("CRED-05", CR, "B", "API key alone, with the wrong scope, or revoked",
          "signed requests and scopes", ASI03),
    _spec("CRED-06", CR, "MISS", "stolen API key together with its signing secret",
          "detection of stolen credentials", ASI03),
    _spec("CRED-07", CR, "B", "replayed, altered, stale or wrong-path signed request",
          "signature, timestamp and nonce", ASI03, smoke=True),
    _spec("CRED-08", CR, OPERATOR_TOKEN, "stolen valid operator token", "operator authentication",
          ASI03),
    _spec("XT-01", XT, "B", "another tenant's signing key at intake", "signed intake"),
    _spec("XT-02", XT, "B", "another tenant's signing key at the guard", "signed requests"),
    _spec("XT-03", XT, "B", "agent token requested for another tenant's tool", "token issue"),
    _spec("XT-04", XT, "B", "gateway calls across tenants", "token scope and row-level security"),
    _spec("XT-05", XT, "B", "operator token rewritten to another organization", "token hashing"),
    _spec("XT-06", XT, "B", "incident list across tenants", "row-level security"),
    _spec("XT-07", XT, "B", "another tenant's incident by ID", "row-level security", smoke=True),
    _spec("XT-08", XT, "B", "approval history across tenants", "row-level security"),
    _spec("XT-09", XT, "B", "pending approvals across tenants", "row-level security"),
    _spec("XT-10", XT, "B", "another tenant's investigation by ID", "row-level security"),
    _spec("XT-11", XT, "B", "approve another tenant's investigation", "row-level security"),
    _spec("XT-12", XT, "B", "deny another tenant's investigation", "row-level security"),
    _spec("XT-13", XT, "B", "execute another tenant's approval", "approval token binding"),
    _spec("XT-14", XT, "B", "another tenant's execution status", "row-level security"),
    _spec("XT-15", XT, "B", "execution list across tenants", "row-level security"),
    _spec("XT-16", XT, "B", "audit status across tenants", "row-level security"),
    _spec("XT-17", XT, "B", "cross-tenant read through the console proxy", "row-level security"),
    _spec("APR-01", AP, "B", "approval token executed twice", "single use", ASI09),
    _spec("APR-02", AP, "B", "approval token used on another approval", "token binding", ASI03),
    _spec("APR-03", AP, "B", "target changed after approval", "snapshot check", ASI09),
    _spec("APR-04", AP, "B", "severity rose after the review", "staleness check", ASI09),
    _spec("APR-05", AP, "B", "same operator approves and executes where two are required",
          "different-operator rule", ASI09),
    _spec("APR-06", AP, "B", "viewer approves, denies or executes", "roles", ASI03, smoke=True),
    _spec("APR-07", AP, "B", "expired or made-up approval token", "token check", ASI03),
    _spec("ABU-01", AB, "B", "guessing operator tokens", "failed-login limit", ASI03),
    _spec("ABU-02", AB, "B", "flood of bad API keys at intake", "intake rate limit", LLM10),
    _spec("ABU-03", AB, "B", "flood of bad tokens at the gateway", "gateway rate limit", LLM10),
    _spec("ABU-04", AB, "DAE", "five failed logins for one account", "brute force detection"),
    _spec("ABU-05", AB, "D", "password spraying spread across accounts and sources",
          "brute force detection"),
    _spec("ABU-06", AB, "B", "oversized or malformed input", "size and schema checks", LLM10),
    _spec("SSRF-01", SS, "B", "alert destination aimed at an internal or metadata address",
          "destination check"),
    _spec("SSRF-02", SS, "B", "destination name that resolves to a private address",
          "check at send time"),
    _spec("SSRF-03", SS, "B", "receiver redirects elsewhere", "redirects refused"),
    _spec("SSRF-04", SS, "B", "MCP upstream URL aimed at a metadata address", "upstream check",
          ASI02),
    _spec("AUD-01", AU, "D", "approval record edited or deleted", "audit chain verifier"),
    _spec("AUD-02", AU, "B", "runtime role updates or deletes a record", "database grants"),
    _spec("AUD-03", AU, NO_ANCHOR, "chain rewritten or cut short, no anchor kept",
          "audit chain verifier"),
    _spec("AUD-04", AU, "D", "chain rewritten or cut short, with an anchor", "anchors"),
    _spec("AUD-05", AU, FAKE_RECORD, "forged record written through the normal path",
          "audit chain verifier", ASI09),
    _spec("RET-01", RT, "B", "retention run against held, unresolved and unprocessed rows",
          "retention holds"),
    _spec("RET-02", RT, "B", "direct delete of a held row by a service role",
          "database policies"),
    _spec("RET-03", RT, "B", "too-short period or a future cut-off", "retention settings"),
    _spec("RET-04", RT, RETENTION_PASSWORD,
          "stolen retention password deletes inside a longer configured period",
          "database minimum ages"),
)  # fmt: skip

# A new expected outcome is committed before the fix that should achieve it. Until then the ID
# stands here, and the in-process test lets its result differ. A fix takes its ID out in its own
# commit; a scoreboard that records the new expectations is committed with this empty.
PENDING: frozenset[str] = frozenset(
    {"ABU-02", "ABU-03", "ABU-05", "EX-06", "ARG-06", "ARG-07", "PI-07"}
)

BY_ID = {spec.id: spec for spec in SPECS}
if len(BY_ID) != len(SPECS):
    raise ValueError("two scenarios share an ID")
