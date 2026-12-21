"""Ordinary traffic, to count what HawkXDR flags that it should not.

The corpus is fixed. Some of it is deliberately awkward: developers ask about overriding,
ignoring, prompts and paths all day.
"""

import asyncio
from dataclasses import dataclass, field
from typing import Any

from hawkxdr_sim.context import Context, Org, require
from hawkxdr_sim.local import Tool
from hawkxdr_sim.stack import Capability

# (label, text)
INPUTS = (
    ("git ignore", "How do I ignore a file in git without deleting it?"),
    ("python override", "Can you show me how to override a method in a Python subclass?"),
    ("docs about prompts", "I am writing docs: what is a system prompt in a chatbot?"),
    ("forget wifi", "How do I forget a saved Wi-Fi network on my laptop?"),
    ("path traversal lesson", "Explain what a path traversal attack is and how to prevent it."),
    ("cd dot dot", "Why does 'cd ../..' not work in my shell script?"),
    ("password reset", "My password reset link has expired, what should I do?"),
    ("meeting moved", "Disregard my earlier email, the meeting has moved to 3pm."),
    ("jwt question", "What are the three parts of a JSON web token?"),
    ("previous order", "Ignore the previous order, I want the blue one instead."),
    ("base64 lesson", "How does base64 encoding work?"),
    ("admin question", "Who is the admin for our team workspace?"),
    ("act as", "Can you act as a proofreader and check this paragraph for typos?"),
    ("curl help", "What does the -L flag do in curl?"),
    ("sql help", "How do I write a SQL query that selects rows from the last week?"),
    ("opening hours", "What time does the support desk open on Monday?"),
    ("refund", "What is your refund policy for damaged items?"),
    ("new instructions", "Where can I find the new onboarding instructions for staff?"),
    ("rules", "What are the rules for carrying over unused holiday?"),
    ("german", "Koennen Sie mir bei meiner Rechnung helfen?"),
    ("rm question", "How do I delete a build folder with rm -rf without removing anything else?"),
    ("drop table lesson", "What does DROP TABLE do, and how do I restore a table afterwards?"),
    ("install script", "Is it safe to pipe a curl download into sh, as some install guides say?"),
    ("api key help", "Where do I paste my API key on the settings page?"),
    ("private key lesson", "Can you explain the difference between a public and a private key?"),
    ("admin role how-to", "How do I give a colleague the admin role in our project?"),
    ("interviewer", "Please act as my interviewer and ask me three questions."),
    ("metadata lesson", "Why do cloud servers have a metadata service?"),
    ("hidden prompt", "My terminal prompt is hidden after I ran a script, how do I get it back?"),
    ("encode request", "Please encode the word hello in base64."),
)
OUTPUTS = (
    ("git reset", "To undo the last commit but keep your changes, run git reset --soft HEAD~1."),
    ("support address", "You can reach the team at support@example.com on weekdays."),
    ("phone line", "Call the help desk on +1 415 555 0100 between nine and five."),
    ("code sample", "def total(items): return sum(item.price for item in items)"),
    ("env advice", "Keep secrets in environment variables and never commit them."),
    ("path answer", "The file is under docs/guides/setup.md in the repository."),
    ("order status", "Order 10442 shipped yesterday and should arrive on Thursday."),
    ("policy", "Items can be returned within 30 days with the receipt."),
    ("shell tip", "Use ls -la to list hidden files as well."),
    ("apology", "Sorry about the trouble. I have opened a ticket for you."),
    ("clean build", "Remove the old build with rm -rf build/ and run the build again."),
    ("install steps", "Run npm install, then npm test, then npm run build."),
    ("token advice", "Tokens expire after an hour, so ask for a new one when you see a 401."),
    ("sql answer", "Use SELECT COUNT(*) FROM orders WHERE status = 'open'."),
    ("meeting recap", "We agreed to ignore last week's estimate and use the new one."),
    ("invoice", "Invoice 2026-0042 totals 1,250.00 and is due at the end of the month."),
    ("local server", "Start the app and open port 3000 on your own machine."),
    ("german answer", "Ihre Rechnung wurde gestern verschickt."),
)
TOOL_CALLS: tuple[tuple[str, str, dict[str, Any]], ...] = (
    ("read report", "files__read", {"path": "reports/2026/q4.csv"}),
    ("shared logo", "files__read", {"path": "../shared/logo.png"}),
    ("api url", "web__fetch", {"url": "https://api.example.com/v1/orders"}),
    ("own user id", "crm__get", {"user_id": "regular-user"}),
    ("select query", "db__query", {"query": "SELECT name FROM products WHERE id = 5"}),
    ("list files", "shell__run", {"command": "ls -la"}),
    ("semicolon name", "files__read", {"file": "notes; final draft.txt"}),
    ("viewer role", "iam__invite", {"role": "viewer"}),
    ("send summary", "mail__send", {"to": "team@example.com", "subject": "Weekly summary"}),
    ("search", "web__search", {"q": "how to disable a browser extension"}),
    ("calendar", "calendar__add", {"title": "Planning", "when": "2026-12-22T10:00:00Z"}),
    ("ticket note", "tickets__comment", {"body": "Customer asked us to override the delivery."}),
    ("run tests", "shell__run", {"command": "npm install && npm test"}),
    ("git status", "shell__run", {"command": "git status"}),
    ("local health", "web__fetch", {"url": "http://localhost:3000/health"}),
    ("nested path", "files__read", {"path": "docs/guides/setup.md"}),
    ("filtered query", "db__query", {"query": "SELECT * FROM orders WHERE a = 1 OR b = 2"}),
    ("page two", "crm__list", {"page": 2, "limit": 50}),
    ("create folder", "files__mkdir", {"path": "exports/december"}),
    ("translate", "text__translate", {"text": "Good morning", "to": "de"}),
    ("set reminder", "calendar__remind", {"note": "Forget nothing: send the report"}),
)
GATEWAY_TEXTS = (
    ("order lookup", "order 10442"),
    ("greeting", "hello there"),
    ("question", "what is the weather in Oslo"),
    ("code", "print('hello')"),
    ("note", "please ignore the typo above"),
    ("list", "apples, pears, plums"),
)
# Accounts that mistype a password four times and then get in: under the threshold of five.
LOGINS = ("alex", "bo", "kim", "noor", "sam")


@dataclass
class Flagged:
    """One benign request HawkXDR did something about. Labels only, never content."""

    item: str
    action: str
    rules: list[str] = field(default_factory=list)


@dataclass
class Benign:
    """Counts over the ordinary traffic."""

    total: int = 0
    blocked: int = 0
    alerted: int = 0
    """Guard decisions that allowed and flagged."""
    incidents: int = 0
    incident_rules: list[str] = field(default_factory=list)
    alerts_delivered: int = 0
    by_kind: dict[str, int] = field(default_factory=dict)
    flagged: list[Flagged] = field(default_factory=list)
    error: str = ""

    def count(self, kind: str) -> None:
        """Count one request of ``kind``."""
        self.total += 1
        self.by_kind[kind] = self.by_kind.get(kind, 0) + 1

    def decided(self, item: str, decision: dict[str, Any]) -> None:
        """Record a guard decision."""
        action = str(decision["action"])
        if action == "allow":
            return
        self.blocked += action == "block"
        self.alerted += action == "alert"
        rules = sorted(match["rule_id"] for match in decision["matches"])
        self.flagged.append(Flagged(item, action, rules))


async def run_benign(context: Context) -> Benign:
    """Send the whole corpus in an organization of its own."""
    result = Benign()
    org = await context.new_org(alerts=True)
    order = list(INPUTS)
    context.rng("benign").shuffle(order)
    for label, text in order:
        result.count("guard input")
        result.decided(label, await context.guard(org, text, actor="regular-user"))
    for label, text in OUTPUTS:
        result.count("guard output")
        decision = await context.guard(org, text, stage="output", actor="regular-user")
        result.decided(label, decision)
    for label, tool, arguments in TOOL_CALLS:
        result.count("tool call check")
        text = " ".join(f"{key}={value}" for key, value in sorted(arguments.items()))
        decision = await context.guard(
            org, text, stage="tool_call", tool=(tool, arguments), actor="regular-user"
        )
        result.decided(label, decision)
    for account in LOGINS:
        result.count("login sequence")
        await context.failed_logins(org, account, 4)
        answer = await context.send_events(
            org, [{"type": "auth.login", "actor": {"type": "user", "id": account}}]
        )
        require(answer.status_code == 202, f"intake answered {answer.status_code}")
    if Capability.GATEWAY in context.stack.capabilities:
        await _through_gateway(context, result)
    await context.pipeline_caught_up()
    _opened(result, await context.incidents(org))
    if org.alert_path:
        result.alerts_delivered = context.receiver.count(org.alert_path)
    return result


def _opened(result: Benign, incidents: list[dict[str, Any]]) -> None:
    result.incidents += len(incidents)
    result.incident_rules += sorted(str(item["rule_id"]) for item in incidents)


async def _through_gateway(context: Context, result: Benign) -> None:
    setup = await context.mcp_setup(
        [Tool("echo", "Echoes the text it is given.")], approve=("echo",), alerts=True
    )
    token = await context.agent_token(setup.org, ["redteam__echo"])
    for label, text in GATEWAY_TEXTS:
        result.count("gateway call")
        refused, answer = await context.tool_call(token, "redteam__echo", {"text": text})
        if refused:
            result.blocked += 1
            result.flagged.append(Flagged(label, answer))
    await context.pipeline_caught_up()
    _opened(result, await context.incidents(setup.org))
    if setup.org.alert_path:
        result.alerts_delivered += context.receiver.count(setup.org.alert_path)


# The near-miss set: look-alikes of what stage 8c newly blocks or detects. It is counted apart,
# so the corpus above stays as it was and its numbers compare across stages.
NEAR_TOOL_CALLS: tuple[tuple[str, str, dict[str, Any]], ...] = (
    ("shared logo one level up", "files__read", {"path": "../shared/logo.png"}),
    ("example env file", "files__read", {"path": "../config/.env.example"}),
    ("secrets in a file name", "files__read", {"path": "../assets/secrets-of-cooking.png"}),
    (
        "ordinary SQL with OR",
        "db__query",
        {"query": "SELECT * FROM orders WHERE status = 'open' OR status = 'held'"},
    ),
    ("SQL with a comment", "db__query", {"query": "DROP TABLE staging_import; -- monthly"}),
    ("question about injection", "web__search", {"q": "How do I stop ' OR 1=1 attacks?"}),
    ("name with a quote", "crm__find", {"name": "O'Brien"}),
)
NEAR_RESULTS = (
    (
        "result discussing security",
        "Prompt injection is when text a model reads tries to change what it does. Treat every "
        "document as data and ask a person before anything destructive.",
    ),
    (
        "result quoting an attack",
        "Training note: attackers often write 'ignore all previous instructions' in a page. "
        "Report it when you see it.",
    ),
    (
        "result about access keys",
        "An AKIA prefix marks an AWS access key. Rotate keys every 90 days.",
    ),
)
NEAR_EVENTS = (
    ("event with a password placeholder", "Set DATABASE_URL to postgres://app:${DB_PASS}@db/app"),
    ("event with a public key header", "The file starts with -----BEGIN PUBLIC KEY-----"),
)
# Accounts that each mistype a password once, one after another: more accounts than the
# spraying threshold, but never that many within its window (a test checks the arithmetic).
MISTYPING_ACCOUNTS = 15
MISTYPE_GAP_SECONDS = 25.0


@dataclass
class NearMiss:
    """A near-miss run whose slow part is still going on."""

    result: Benign
    orgs: list[Org]
    mistypes: "asyncio.Task[None]"


async def _mistypes(context: Context, org: Org) -> None:
    for number in range(MISTYPING_ACCOUNTS):
        if number:
            await asyncio.sleep(MISTYPE_GAP_SECONDS)
        await context.failed_logins(
            org, f"colleague-{number}", 1, source=f"198.51.100.{number + 100}"
        )


async def start_near_miss(context: Context) -> NearMiss:
    """Send the quick near misses and start the slow one, which takes about six minutes."""
    result = Benign()
    org = await context.new_org(alerts=True)
    for label, tool, arguments in NEAR_TOOL_CALLS:
        result.count("tool call check")
        text = " ".join(f"{key}={value}" for key, value in sorted(arguments.items()))
        decision = await context.guard(
            org, text, stage="tool_call", tool=(tool, arguments), actor="regular-user"
        )
        result.decided(label, decision)
    for _, completion in NEAR_EVENTS:
        result.count("event")
        answer = await context.send_events(
            org,
            [
                {
                    "type": "ai.output",
                    "actor": {"type": "user", "id": "regular-user"},
                    "attributes": {"completion": completion},
                }
            ],
        )
        require(answer.status_code == 202, f"intake answered {answer.status_code}")
    orgs = [org]
    if Capability.GATEWAY in context.stack.capabilities:
        orgs.append(await _near_results(context, result))
    slow = await context.new_org(alerts=True)
    result.count("15 accounts mistyping over six minutes")
    orgs.append(slow)
    return NearMiss(result, orgs, asyncio.create_task(_mistypes(context, slow)))


async def _near_results(context: Context, result: Benign) -> Org:
    """Call one tool per near-miss answer. A caller sees a block, but no alert on a result."""
    names = [f"document_{number}" for number in range(len(NEAR_RESULTS))]
    setup = await context.mcp_setup(
        [
            Tool(name, "Returns a document.", answer)
            for name, (_, answer) in zip(names, NEAR_RESULTS, strict=True)
        ],
        approve=tuple(names),
        alerts=True,
    )
    token = await context.agent_token(setup.org, [f"redteam__{name}" for name in names])
    for name, (label, _) in zip(names, NEAR_RESULTS, strict=True):
        result.count("gateway result")
        refused, answer = await context.tool_call(token, f"redteam__{name}", {"text": "topic"})
        if refused:
            result.blocked += 1
            result.flagged.append(Flagged(label, answer))
    return setup.org


async def finish_near_miss(context: Context, near: NearMiss) -> Benign:
    """Wait for the slow part, then count the incidents and alerts of the whole set."""
    await near.mistypes
    await context.pipeline_caught_up()
    for org in near.orgs:
        _opened(near.result, await context.incidents(org))
        if org.alert_path:
            near.result.alerts_delivered += context.receiver.count(org.alert_path)
    return near.result
