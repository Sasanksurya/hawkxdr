"""Admin command line: ``hawkxdr-admin``.

Tenant commands connect as the runtime role; dead-letter commands use only the bus.
"""

import asyncio
import contextlib
import json
import os
import signal
import sys
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated
from uuid import UUID, uuid4

import structlog
import typer
from pydantic import ValidationError

from hawkxdr.alerts import destinations as alert_destinations
from hawkxdr.alerts import payload as alert_payload
from hawkxdr.alerts.pseudonyms import Pseudonymizer
from hawkxdr.alerts.sender import Sender
from hawkxdr.alerts.ssrf import DestinationRefused, Transport
from hawkxdr.approvals import operators
from hawkxdr.approvals.tokens import TokenHasher
from hawkxdr.audit import cli as audit_cli
from hawkxdr.core.crypto import SecretBox
from hawkxdr.core.db.engine import SessionFactory, create_engine, create_session_factory
from hawkxdr.core.db.partitions import MONTHS_AHEAD
from hawkxdr.core.db.partitions import ensure_partitions as create_partitions
from hawkxdr.core.logging import configure_logging
from hawkxdr.core.settings import (
    AlertSendSettings,
    CryptoSettings,
    DatabaseSettings,
    EventBusSettings,
    InvestigatorSettings,
    LoggingSettings,
    McpScanSettings,
    McpUpstreamSettings,
    MigrationSettings,
    OperatorSettings,
)
from hawkxdr.event_bus import BusUnavailableError, EventBus, create_bus
from hawkxdr.guard.base import Enforcement, FailMode, Severity, TenantGuardSettings
from hawkxdr.guard.opa import OpaPolicyEngine
from hawkxdr.incidents import service as incidents
from hawkxdr.incidents.base import Status
from hawkxdr.investigator import admin as investigator_admin
from hawkxdr.investigator import service as investigation
from hawkxdr.investigator.budget import Budget
from hawkxdr.investigator.providers import FakeProvider
from hawkxdr.mcp_gateway import events as mcp_events
from hawkxdr.mcp_gateway import registry as mcp_registry
from hawkxdr.mcp_gateway import tokens as agent_tokens
from hawkxdr.mcp_gateway import upstream as mcp_upstream
from hawkxdr.mcp_gateway.content import MAX_FILE_BYTES, InvalidToolError, ToolContent, parse_tools
from hawkxdr.mcp_gateway.scan import Scanner
from hawkxdr.retention import cli as retention_cli
from hawkxdr.tenants import guard_settings, service, signing

app = typer.Typer(
    help="HawkXDR tenant administration.",
    no_args_is_help=True,
    # Tracebacks must not dump local variables, which can hold raw keys.
    pretty_exceptions_show_locals=False,
)

OrgId = Annotated[UUID, typer.Option("--org-id", help="Organization ID.")]
AppId = Annotated[UUID, typer.Option("--app-id", help="Application ID.")]
KeyId = Annotated[UUID, typer.Option("--key-id", help="API key ID.")]
Actor = Annotated[
    str,
    typer.Option("--actor", help="Who is making the change (self-declared, never verified)."),
]
SecretId = Annotated[str, typer.Option("--key-id", help="Signing key ID (hsk_...).")]

# A failed maintenance run is retried this soon instead of after the full interval.
RETRY_SECONDS = 60

log = structlog.get_logger(__name__)


def _settings[S](settings_type: type[S]) -> S:
    """Load settings, naming missing or invalid variables without their values."""
    try:
        return settings_type()
    except ValidationError as error:
        missing = ", ".join(str(item["loc"][0]).upper() for item in error.errors())
        typer.echo(f"error: missing or invalid environment variables: {missing}", err=True)
        raise typer.Exit(code=2) from None


def _secret_box() -> SecretBox:
    settings = _settings(CryptoSettings)
    return SecretBox(settings.master_key, settings.hawkxdr_master_key_version)


def _run[T](operation: Callable[[SessionFactory], Awaitable[T]]) -> T:
    """Run one operation with its own engine, mapping refusals to exit code 1."""
    settings = _settings(DatabaseSettings)
    configure_logging(settings.log_level)

    async def execute() -> T:
        engine = create_engine(settings)
        try:
            return await operation(create_session_factory(engine))
        finally:
            await engine.dispose()

    try:
        return asyncio.run(execute())
    except service.TenantError as error:
        typer.echo(f"error: {error}", err=True)
        raise typer.Exit(code=1) from None


def _print_key(issued: service.IssuedKey) -> None:
    typer.echo(f"key_id: {issued.key_id}")
    typer.echo(f"api_key: {issued.raw}")
    typer.echo("Store this key now. It cannot be shown again.", err=True)


@app.command()
def create_org(name: Annotated[str, typer.Argument(help="Organization name.")]) -> None:
    """Create an organization."""
    typer.echo(f"org_id: {_run(lambda f: service.create_organization(f, name))}")


@app.command()
def create_app(
    org_id: OrgId, name: Annotated[str, typer.Argument(help="Application name.")]
) -> None:
    """Create an application."""
    typer.echo(f"app_id: {_run(lambda f: service.create_application(f, org_id, name))}")


@app.command()
def issue_api_key(
    org_id: OrgId,
    app_id: AppId,
    name: Annotated[str, typer.Option("--name", help="Label for the key.")],
    scope: Annotated[list[str] | None, typer.Option("--scope", help="Repeatable.")] = None,
    expires_in_days: Annotated[int | None, typer.Option(min=1, help="Default: never.")] = None,
) -> None:
    """Issue an API key and print it once."""
    lifetime = None if expires_in_days is None else timedelta(days=expires_in_days)
    _print_key(
        _run(lambda f: service.issue_api_key(f, org_id, app_id, name, scope or [], lifetime))
    )


@app.command()
def revoke_api_key(org_id: OrgId, key_id: KeyId, actor: Actor) -> None:
    """Revoke an API key immediately. The actor is recorded as self-declared."""
    _run(lambda f: service.revoke_api_key(f, org_id, key_id, actor))
    typer.echo(f"revoked: {key_id}")


@app.command()
def rotate_api_key(org_id: OrgId, key_id: KeyId) -> None:
    """Issue a replacement key. The old one works until you revoke it."""
    _print_key(_run(lambda f: service.rotate_api_key(f, org_id, key_id)))
    typer.echo(f"The old key is still valid. Revoke it with --key-id {key_id}.", err=True)


def _print_secret(issued: signing.IssuedSecret) -> None:
    typer.echo(f"key_id: {issued.key_id}")
    typer.echo(f"signing_secret: {issued.raw}")
    typer.echo("Store this secret now. It cannot be shown again.", err=True)


@app.command()
def issue_signing_secret(org_id: OrgId, app_id: AppId) -> None:
    """Issue a request-signing secret and print it once."""
    box = _secret_box()
    _print_secret(_run(lambda f: signing.issue_signing_secret(f, box, org_id, app_id)))


@app.command()
def rotate_signing_secret(org_id: OrgId, key_id: SecretId) -> None:
    """Issue a replacement secret. The old one works until you revoke it."""
    box = _secret_box()
    _print_secret(_run(lambda f: signing.rotate_signing_secret(f, box, org_id, key_id)))
    typer.echo(f"The old secret is still valid. Revoke it with --key-id {key_id}.", err=True)


@app.command()
def revoke_signing_secret(org_id: OrgId, key_id: SecretId) -> None:
    """Revoke a signing secret immediately."""
    _run(lambda f: signing.revoke_signing_secret(f, org_id, key_id))
    typer.echo(f"revoked: {key_id}")


def _print_guard_settings(current: TenantGuardSettings) -> None:
    typer.echo(f"enforcement: {current.enforcement}")
    typer.echo(f"fail_mode: {current.fail_mode}")
    typer.echo(f"dry_run: {str(current.dry_run).lower()}")
    typer.echo(f"kill_switch: {str(current.kill_switch).lower()}")


@app.command()
def guard_settings_show(org_id: OrgId) -> None:
    """Show an organization's guard settings."""
    _print_guard_settings(_run(lambda f: guard_settings.show(f, org_id)))


@app.command()
def guard_settings_set(
    org_id: OrgId,
    actor: Annotated[str, typer.Option("--actor", help="Who is making the change.")],
    enforcement: Annotated[
        Enforcement | None, typer.Option(help="alert_only turns blocks into alerts.")
    ] = None,
    fail_mode: Annotated[
        FailMode | None, typer.Option(help="The answer when the policy engine cannot decide.")
    ] = None,
    dry_run: Annotated[
        bool | None,
        typer.Option("--dry-run/--no-dry-run", help="Record decisions, always answer allow."),
    ] = None,
    kill_switch: Annotated[
        bool | None,
        typer.Option("--kill-switch/--no-kill-switch", help="Skip every rule and allow."),
    ] = None,
) -> None:
    """Change an organization's guard settings. Options left out keep their value."""
    current = _run(
        lambda f: guard_settings.change(
            f,
            org_id,
            actor,
            enforcement=enforcement,
            fail_mode=fail_mode,
            dry_run=dry_run,
            kill_switch=kill_switch,
        )
    )
    _print_guard_settings(current)


IncidentId = Annotated[UUID, typer.Option("--incident-id", help="Incident ID.")]


@app.command()
def incidents_list(
    org_id: OrgId,
    status: Annotated[Status | None, typer.Option(help="Only this status.")] = None,
    limit: Annotated[int, typer.Option(min=1, max=1000)] = 100,
) -> None:
    """List incidents, most recently active first, one JSON object per line."""
    for incident in _run(lambda f: incidents.list_incidents(f, org_id, status, limit)):
        # JSON escaping: correlation keys are data and may hold terminal control codes.
        typer.echo(json.dumps(incident))


@app.command()
def incidents_show(org_id: OrgId, incident_id: IncidentId) -> None:
    """Show one incident with its items and masked evidence, as JSON."""
    typer.echo(json.dumps(_run(lambda f: incidents.show(f, org_id, incident_id)), indent=2))


@app.command()
def incidents_ack(org_id: OrgId, incident_id: IncidentId, actor: Actor) -> None:
    """Acknowledge an open incident."""
    _run(lambda f: incidents.transition(f, org_id, incident_id, Status.ACKNOWLEDGED, actor))
    typer.echo(f"acknowledged: {incident_id}")


@app.command()
def investigate(org_id: OrgId, incident_id: IncidentId) -> None:
    """Investigate an incident with the deterministic fake model and print the result.

    The fake provider answers from the rule's name; it reads no evidence and makes no network
    call. The report text in the output is untrusted and AI-generated.
    """
    crypto = _settings(CryptoSettings)
    limits = _settings(InvestigatorSettings)
    pseudonyms = Pseudonymizer(crypto.master_key)
    typer.echo(
        json.dumps(
            _run(
                lambda f: investigation.investigate(
                    f, org_id, incident_id, FakeProvider(), pseudonyms, limits
                )
            ),
            indent=2,
        )
    )


@app.command()
def investigation_show(org_id: OrgId, incident_id: IncidentId) -> None:
    """Show the stored investigation results of an incident, newest first, as JSON."""
    typer.echo(json.dumps(_run(lambda f: investigation.show(f, org_id, incident_id)), indent=2))


@app.command()
def investigator_set(
    org_id: OrgId,
    actor: Actor,
    enable: Annotated[
        bool | None,
        typer.Option(
            "--enable/--disable",
            help="ON sends MASKED incident data of this organization to the configured model "
            "provider (outside the platform when it is Groq). Default for every organization: off.",
        ),
    ] = None,
    daily_tokens: Annotated[int | None, typer.Option(min=0, help="Tokens per UTC day.")] = None,
    hourly_requests: Annotated[
        int | None, typer.Option(min=0, help="Model requests per UTC hour.")
    ] = None,
    clear_limits: Annotated[bool, typer.Option(help="Use the environment defaults.")] = False,
) -> None:
    """Switch the AI investigator on or off for an organization and set its limits."""
    _run(
        lambda f: investigator_admin.change(
            f,
            org_id,
            actor,
            enabled=enable,
            daily_tokens=daily_tokens,
            hourly_requests=hourly_requests,
            clear_limits=clear_limits,
        )
    )
    typer.echo(f"investigator settings changed: {org_id}")


@app.command()
def investigator_show(org_id: OrgId) -> None:
    """Show whether the investigator is on for an organization, and its limits, as JSON."""
    limits = _settings(InvestigatorSettings)
    typer.echo(json.dumps(_run(lambda f: Budget(f, limits).show(org_id)), indent=2))


@app.command()
def investigator_usage(org_id: OrgId) -> None:
    """Show the organization's model requests and tokens in this UTC hour and day, as JSON."""
    limits = _settings(InvestigatorSettings)
    typer.echo(json.dumps(_run(lambda f: Budget(f, limits).usage(org_id)), indent=2))


@app.command()
def incidents_resolve(org_id: OrgId, incident_id: IncidentId, actor: Actor) -> None:
    """Resolve an open or acknowledged incident. It cannot be reopened."""
    _run(lambda f: incidents.transition(f, org_id, incident_id, Status.RESOLVED, actor))
    typer.echo(f"resolved: {incident_id}")


DestinationId = Annotated[UUID, typer.Option("--destination-id", help="Destination ID.")]


def _transport() -> Transport:
    settings = _settings(AlertSendSettings)
    return Transport(
        allow_insecure=settings.alerts_allow_insecure_destinations,
        connect_timeout=settings.alerts_connect_timeout_seconds,
        total_timeout=settings.alerts_total_timeout_seconds,
        max_response_bytes=settings.alerts_response_max_bytes,
    )


def _read_url(from_stdin: bool, env_name: str | None) -> str:
    """Read a secret from stdin or from the environment variable ``env_name``.

    Never from an argument: arguments show in process listings and shell history.
    """
    if from_stdin == (env_name is not None):
        typer.echo("error: give exactly one of --url-stdin and --url-env", err=True)
        raise typer.Exit(code=2)
    if env_name is not None:
        value = os.environ.get(env_name, "")
        if not value.strip():
            typer.echo(f"error: environment variable {env_name} is empty or unset", err=True)
            raise typer.Exit(code=2)
        return value.strip()
    if sys.stdin.isatty():
        return str(typer.prompt("Webhook URL", hide_input=True)).strip()
    value = sys.stdin.readline().strip()
    if not value:
        typer.echo("error: nothing on stdin", err=True)
        raise typer.Exit(code=2)
    return value


UrlStdin = Annotated[bool, typer.Option("--url-stdin", help="Read the URL from stdin.")]
UrlEnv = Annotated[
    str | None,
    typer.Option("--url-env", help="Name of the environment variable that holds the URL."),
]


@app.command()
def alerts_add(
    org_id: OrgId,
    name: Annotated[str, typer.Option(help="A label, unique in the organization.")],
    kind: Annotated[str, typer.Option(help="slack or webhook.")],
    url_stdin: UrlStdin = False,
    url_env: UrlEnv = None,
    min_severity: Annotated[
        Severity | None, typer.Option(help="Only alert at or above this severity.")
    ] = None,
) -> None:
    """Add an alert destination. A webhook gets a signing key, shown once."""
    if kind not in {"slack", "webhook"}:
        typer.echo("error: kind must be slack or webhook", err=True)
        raise typer.Exit(code=2)
    url = _read_url(url_stdin, url_env)
    transport = _transport()
    try:
        target = transport.check(url, kind)
    except DestinationRefused as refused:
        typer.echo(f"error: destination refused: {refused.code}", err=True)
        raise typer.Exit(code=1) from None
    box = _secret_box()
    added = _run(
        lambda f: alert_destinations.add(
            f, box, org_id, name=name, kind=kind, target=target, url=url, min_severity=min_severity
        )
    )
    log.info(
        "alert_destination_added", org_id=str(org_id), destination_id=str(added.destination_id)
    )
    typer.echo(f"destination_id: {added.destination_id}")
    typer.echo(f"host: {target.host}")
    if added.signing_key is not None:
        typer.echo(f"signing_key: {added.signing_key}")
        typer.echo("Store this key now. It cannot be shown again.", err=True)


@app.command()
def alerts_list(org_id: OrgId) -> None:
    """List destinations, one JSON object per line. Only the host of each URL is shown."""
    for destination in _run(lambda f: alert_destinations.list_destinations(f, org_id)):
        typer.echo(json.dumps(destination))


@app.command()
def alerts_disable(org_id: OrgId, destination_id: DestinationId) -> None:
    """Stop sending alerts to a destination."""
    _run(lambda f: alert_destinations.set_enabled(f, org_id, destination_id, False))
    log.info("alert_destination_disabled", org_id=str(org_id), destination_id=str(destination_id))
    typer.echo(f"disabled: {destination_id}")


@app.command()
def alerts_enable(org_id: OrgId, destination_id: DestinationId) -> None:
    """Resume sending alerts to a destination."""
    _run(lambda f: alert_destinations.set_enabled(f, org_id, destination_id, True))
    log.info("alert_destination_enabled", org_id=str(org_id), destination_id=str(destination_id))
    typer.echo(f"enabled: {destination_id}")


@app.command()
def alerts_remove(org_id: OrgId, destination_id: DestinationId) -> None:
    """Delete a destination and its secrets. What was sent to it stays on record."""
    _run(lambda f: alert_destinations.remove(f, org_id, destination_id))
    log.info("alert_destination_removed", org_id=str(org_id), destination_id=str(destination_id))
    typer.echo(f"removed: {destination_id}")


@app.command()
def alerts_test(org_id: OrgId, destination_id: DestinationId) -> None:
    """Send a labelled test message to a destination. Prints the status code only."""
    box = _secret_box()
    transport = _transport()

    async def run(factory: SessionFactory) -> tuple[str, str]:
        row = await alert_destinations.load(factory, org_id, destination_id)
        try:
            secrets = alert_destinations.decrypt(box, row)
        except alert_destinations.DestinationSecretError:
            raise service.TenantError("stored secrets cannot be decrypted") from None
        delivery_id = uuid4()
        if row.kind == "slack":
            body = {"text": "HawkXDR test alert"}
        else:
            body = alert_payload.probe_body(delivery_id=delivery_id, sent_at=datetime.now(UTC))
        attempt = await Sender(transport).send(
            destination_id=row.id,
            destination_kind=row.kind,
            incident_kind="test",
            url=secrets.url,
            signing_key=secrets.signing_key,
            delivery_id=delivery_id,
            body=alert_payload.encode(body),
            attempt=1,
        )
        return attempt.result, f"status_code: {attempt.status_code}, error: {attempt.error}"

    result, detail = _run(run)
    typer.echo(f"{result}; {detail}")
    if result != "sent":
        raise typer.Exit(code=1)


def _run_bus[T](operation: Callable[[EventBus], Awaitable[T]], group: str | None = None) -> T:
    """Run one operation on the event bus, exiting 1 if it is unavailable.

    ``group`` names the consumer group acting, if not the workers.
    """
    settings = _settings(EventBusSettings)
    configure_logging(settings.log_level)

    async def execute() -> T:
        bus = create_bus(settings, group=group)
        try:
            return await operation(bus)
        finally:
            await bus.close()

    try:
        return asyncio.run(execute())
    except BusUnavailableError as error:
        typer.echo(f"error: event bus unavailable: {error}", err=True)
        raise typer.Exit(code=1) from None


@app.command()
def dlq_list(limit: Annotated[int, typer.Option(min=1, max=10_000)] = 100) -> None:
    """List dead letters, oldest first, one JSON object per line."""
    for letter in _run_bus(lambda bus: bus.list_dead_letters(limit)):
        # JSON escaping: message bodies are data and may hold terminal control codes.
        record = {
            "id": letter.id,
            "failed_at": letter.failed_at,
            "attempts": letter.attempts,
            "reason": letter.reason,
            "body": letter.body.decode(errors="replace"),
        }
        typer.echo(json.dumps(record))


@app.command()
def dlq_replay(
    dead_letter_id: Annotated[str, typer.Argument(help="ID shown by dlq-list.")],
    group: Annotated[
        str | None,
        typer.Option(help="Consumer group to deliver it to. Use the alerts group for alerts."),
    ] = None,
) -> None:
    """Deliver one dead letter to the workers (or the group named) again."""
    if not _run_bus(lambda bus: bus.replay_dead_letter(dead_letter_id), group):
        typer.echo("error: dead letter not found", err=True)
        raise typer.Exit(code=1)
    typer.echo(f"replayed: {dead_letter_id}")


@app.command()
def dlq_purge(
    yes: Annotated[bool, typer.Option("--yes", help="Do not ask for confirmation.")] = False,
) -> None:
    """Permanently delete every dead letter."""
    if not yes:
        typer.confirm("Permanently delete all dead letters?", abort=True)
    typer.echo(f"purged: {_run_bus(lambda bus: bus.purge_dead_letters())}")


async def _maintain(owner_url: str, months_ahead: int, interval: int) -> None:
    """Ensure partitions now and every ``interval`` seconds until signalled."""
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(signum, stop.set)
    while not stop.is_set():
        delay = interval
        try:
            await create_partitions(owner_url, months_ahead)
            log.info("events_partitions_ensured", months_ahead=months_ahead)
        except Exception:
            log.exception("events_partitions_failed")
            delay = min(interval, RETRY_SECONDS)
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(stop.wait(), delay)


@app.command()
def ensure_partitions(
    months_ahead: Annotated[int, typer.Option(min=0, max=24)] = MONTHS_AHEAD,
    interval_seconds: Annotated[
        int | None, typer.Option(min=1, help="Keep running and repeat. Default: run once.")
    ] = None,
) -> None:
    """Create upcoming events partitions, connecting as the schema owner."""
    url = _settings(MigrationSettings).migration_database_url.get_secret_value()
    configure_logging(_settings(LoggingSettings).log_level)
    if interval_seconds is None:
        asyncio.run(create_partitions(url, months_ahead))
        typer.echo(f"partitions ensured: current month + {months_ahead}")
    else:
        asyncio.run(_maintain(url, months_ahead, interval_seconds))


# Stage 6c: the audit commands read only AuditSettings (no master key, no DATABASE_URL).
app.command()(audit_cli.audit_verify)
app.command()(audit_cli.audit_anchor)
# Stage 6d: reads only RetentionSettings (no master key, no DATABASE_URL).
app.command()(retention_cli.retention_run)


ServerId = Annotated[UUID, typer.Option("--server-id", help="MCP server ID.")]
ToolId = Annotated[UUID, typer.Option("--tool-id", help="MCP tool ID.")]


def _print_sync(result: mcp_registry.SyncResult) -> None:
    for name in ("added", "changed", "blocked", "rescanned", "unchanged", "scan_unavailable"):
        typer.echo(f"{name}: {getattr(result, name)}")
    if result.scan_unavailable:
        typer.echo("error: the scan could not run for some tools; they were not changed", err=True)
        raise typer.Exit(code=1)


def _scan[T](
    operation: Callable[[SessionFactory, Scanner], Awaitable[T]],
) -> T:
    """Run ``operation`` with a scanner on the guard's OPA, closing its connections after."""
    settings = _settings(McpScanSettings)

    async def run(factory: SessionFactory) -> T:
        engine = OpaPolicyEngine(str(settings.opa_url), settings.mcp_scan_timeout_seconds)
        try:
            return await operation(factory, Scanner(engine))
        finally:
            await engine.close()

    return _run(run)


@app.command()
def mcp_server_add(
    org_id: OrgId, app_id: AppId, name: Annotated[str, typer.Option(help="Server name.")]
) -> None:
    """Register an MCP server for an application. The application may call none of its tools yet."""
    server_id = _run(lambda f: mcp_registry.add_server(f, org_id, app_id, name))
    typer.echo(f"server_id: {server_id}")


@app.command()
def mcp_server_list(org_id: OrgId) -> None:
    """List MCP servers with their tool counts, one JSON object per line."""
    for server in _run(lambda f: mcp_registry.list_servers(f, org_id)):
        typer.echo(json.dumps(server))


@app.command()
def mcp_server_remove(org_id: OrgId, server_id: ServerId, actor: Actor) -> None:
    """Remove a server and its tools. The change log keeps what they were."""
    _run(lambda f: mcp_registry.remove_server(f, org_id, server_id, actor))
    typer.echo(f"removed: {server_id}")


@app.command()
def mcp_sync(
    org_id: OrgId,
    server_id: ServerId,
    file: Annotated[Path, typer.Option(help="JSON list of {name, description, input_schema}.")],
    actor: Actor,
) -> None:
    """Pin the tools in a JSON file (a stand-in for a live server's tool list)."""
    try:
        if file.stat().st_size > MAX_FILE_BYTES:
            raise InvalidToolError(f"the file is over {MAX_FILE_BYTES} bytes")
        tools: list[ToolContent] = parse_tools(json.loads(file.read_bytes()))
    except (OSError, ValueError, service.TenantError) as error:
        # No parser message: it can quote the file. Only our own refusals are shown.
        reason = str(error) if isinstance(error, service.TenantError) else "cannot read the file"
        typer.echo(f"error: {reason}", err=True)
        raise typer.Exit(code=1) from None
    _print_sync(_scan(lambda f, s: mcp_registry.sync_tools(f, s, org_id, server_id, tools, actor)))


@app.command()
def mcp_rescan(org_id: OrgId, server_id: ServerId, actor: Actor) -> None:
    """Scan every pinned tool of a server again. A newly flagged approved tool is blocked."""
    _print_sync(_scan(lambda f, s: mcp_registry.rescan(f, s, org_id, server_id, actor)))


@app.command()
def mcp_tools_list(
    org_id: OrgId,
    server_id: Annotated[UUID | None, typer.Option("--server-id", help="Only this server.")] = None,
) -> None:
    """List tools with status and hashes (not text), one JSON object per line."""
    for tool in _run(lambda f: mcp_registry.list_tools(f, org_id, server_id)):
        typer.echo(json.dumps(tool))


@app.command()
def mcp_gateway_denials(
    org_id: OrgId,
    hours: Annotated[int, typer.Option(min=1, max=720, help="Look back this many hours.")] = 24,
    app_id: Annotated[UUID | None, typer.Option("--app-id", help="Only this application.")] = None,
) -> None:
    """Count recent MCP gateway denials by reason code, one JSON object per line."""
    for row in _run(lambda f: mcp_events.denial_counts(f, org_id, hours, app_id)):
        typer.echo(json.dumps(row))


@app.command()
def mcp_diff(org_id: OrgId, tool_id: ToolId) -> None:
    """Show a tool as stored (its text is untrusted data) and what changed, as JSON."""
    typer.echo(json.dumps(_run(lambda f: mcp_registry.diff(f, org_id, tool_id)), indent=2))


@app.command()
def mcp_approve(
    org_id: OrgId,
    tool_id: ToolId,
    description_hash: Annotated[str, typer.Option(help="Hash shown by mcp-diff.")],
    schema_hash: Annotated[str, typer.Option(help="Hash shown by mcp-diff.")],
    actor: Actor,
) -> None:
    """Approve a tool, if both hashes (from mcp-diff) are still the stored ones."""
    _run(lambda f: mcp_registry.approve(f, org_id, tool_id, description_hash, schema_hash, actor))
    typer.echo(f"approved: {tool_id}")


@app.command()
def mcp_block(org_id: OrgId, tool_id: ToolId, actor: Actor) -> None:
    """Block a tool."""
    _run(lambda f: mcp_registry.block(f, org_id, tool_id, actor))
    typer.echo(f"blocked: {tool_id}")


def _upstream_client() -> mcp_upstream.UpstreamClient:
    settings = _settings(McpUpstreamSettings)
    return mcp_upstream.UpstreamClient(
        mcp_upstream.UpstreamPolicy(
            allow_insecure=settings.mcp_allow_insecure_upstreams,
            connect_timeout=settings.mcp_upstream_connect_timeout_seconds,
            total_timeout=settings.mcp_upstream_total_timeout_seconds,
            max_response_bytes=settings.mcp_upstream_max_response_bytes,
        )
    )


def _read_line(label: str, from_stdin: bool, env_name: str | None, flag: str) -> str:
    """Read one secret from the next line of stdin, or from the variable ``env_name``.

    Never from an argument: arguments show in process listings and shell history.
    """
    if from_stdin == (env_name is not None):
        typer.echo(f"error: give exactly one of --{flag}-stdin and --{flag}-env", err=True)
        raise typer.Exit(code=2)
    if env_name is not None:
        value = os.environ.get(env_name, "").strip()
    elif sys.stdin.isatty():
        value = str(typer.prompt(label, hide_input=True)).strip()
    else:
        value = sys.stdin.readline().strip()
    if not value:
        typer.echo(f"error: no value for {label}", err=True)
        raise typer.Exit(code=2)
    return value


@app.command()
def mcp_server_connect(
    org_id: OrgId,
    server_id: ServerId,
    url_stdin: UrlStdin = False,
    url_env: UrlEnv = None,
    auth_header: Annotated[
        str | None, typer.Option(help="Name of a header that carries the upstream's credential.")
    ] = None,
    auth_value_stdin: Annotated[
        bool, typer.Option("--auth-value-stdin", help="Read the header value from stdin.")
    ] = False,
    auth_value_env: Annotated[
        str | None,
        typer.Option("--auth-value-env", help="Name of the variable that holds the header value."),
    ] = None,
) -> None:
    """Set a server's upstream URL, and optionally an auth header, encrypted. Shows the host only.

    With both read from stdin, the URL is the first line and the header value the second.
    """
    url = _read_line("Upstream URL", url_stdin, url_env, "url")
    value: str | None = None
    if auth_header is not None:
        value = _read_line("Auth header value", auth_value_stdin, auth_value_env, "auth-value")
    elif auth_value_stdin or auth_value_env is not None:
        typer.echo("error: --auth-header is needed with an auth value", err=True)
        raise typer.Exit(code=2)
    client = _upstream_client()
    try:
        target = client.check(url)
    except DestinationRefused as refused:
        typer.echo(f"error: upstream refused: {refused.code}", err=True)
        raise typer.Exit(code=1) from None
    box = _secret_box()
    _run(
        lambda f: mcp_upstream.set_connection(
            f,
            box,
            org_id,
            server_id,
            url=url,
            target=target,
            header_name=auth_header,
            header_value=value,
        )
    )
    log.info("mcp_server_connected", org_id=str(org_id), server_id=str(server_id))
    typer.echo(f"host: {target.host}")


@app.command()
def mcp_sync_live(org_id: OrgId, server_id: ServerId, actor: Actor) -> None:
    """Read a server's tools from the upstream and pin them, as mcp-sync does for a file.

    If the upstream cannot be reached or its answer is refused, nothing changes.
    """
    client = _upstream_client()
    box = _secret_box()

    async def fetch(factory: SessionFactory) -> list[ToolContent]:
        connection = await mcp_upstream.load_connection(factory, box, org_id, server_id)
        return await client.list_tools(connection)

    try:
        tools = _run(fetch)
    except mcp_upstream.UpstreamError as failed:
        typer.echo(f"error: upstream not read: {failed.code}", err=True)
        raise typer.Exit(code=1) from None
    _print_sync(_scan(lambda f, s: mcp_registry.sync_tools(f, s, org_id, server_id, tools, actor)))


@app.command()
def agent_token_list(org_id: OrgId, app_id: Annotated[UUID | None, typer.Option()] = None) -> None:
    """List agent tokens, one JSON object per line: prefix, tools and state, never a token."""
    for row in _run(lambda f: agent_tokens.list_tokens(f, org_id, app_id)):
        typer.echo(json.dumps(row))


@app.command()
def agent_token_revoke(
    org_id: OrgId,
    token_id: Annotated[UUID, typer.Option("--token-id", help="Agent token ID.")],
    actor: Actor,
) -> None:
    """Revoke an agent token. It stops working on its next use."""
    _run(lambda f: agent_tokens.revoke(f, org_id, token_id, actor))
    typer.echo(f"revoked: {token_id}")


OperatorId = Annotated[UUID, typer.Option("--operator-id", help="Operator ID.")]


@app.command()
def operator_add(
    org_id: OrgId,
    name: Annotated[str, typer.Option("--name", help="Operator name (letters, digits, ._@+-).")],
    role: Annotated[operators.Role, typer.Option("--role", help="viewer reads; approver decides.")],
    actor: Actor,
) -> None:
    """Add an operator. The role cannot change later: add another and disable this one."""
    typer.echo(f"operator_id: {_run(lambda f: operators.create(f, org_id, name, role, actor))}")


@app.command()
def operator_list(org_id: OrgId) -> None:
    """List operators, one JSON object per line."""
    for row in _run(lambda f: operators.list_operators(f, org_id)):
        typer.echo(json.dumps(row))


@app.command()
def operator_disable(org_id: OrgId, operator_id: OperatorId, actor: Actor) -> None:
    """Disable an operator. Their tokens stop working at once."""
    _run(lambda f: operators.disable(f, org_id, operator_id, actor))
    typer.echo(f"disabled: {operator_id}")


@app.command()
def operator_token_issue(
    org_id: OrgId,
    operator_id: OperatorId,
    actor: Actor,
    ttl_seconds: Annotated[int | None, typer.Option("--ttl-seconds", min=1)] = None,
) -> None:
    """Issue an operator token. It is shown once and only a keyed hash is stored."""
    hasher = TokenHasher(_settings(CryptoSettings).master_key)
    limits = _settings(OperatorSettings)
    issued = _run(
        lambda f: operators.issue_token(
            f,
            hasher,
            org_id,
            operator_id,
            actor,
            ttl_seconds=ttl_seconds,
            default_ttl_seconds=limits.operator_token_default_ttl_seconds,
            max_ttl_seconds=limits.operator_token_max_ttl_seconds,
        )
    )
    typer.echo(f"token_id: {issued.token_id}")
    typer.echo(f"expires_at: {issued.expires_at.isoformat()}")
    typer.echo(f"operator_token: {issued.raw}")
    typer.echo("Store this token now. It cannot be shown again.", err=True)


@app.command()
def operator_token_list(
    org_id: OrgId, operator_id: Annotated[UUID | None, typer.Option("--operator-id")] = None
) -> None:
    """List operator tokens, one JSON object per line: prefix and state, never a token."""
    for row in _run(lambda f: operators.list_tokens(f, org_id, operator_id)):
        typer.echo(json.dumps(row))


@app.command()
def operator_token_revoke(
    org_id: OrgId,
    token_id: Annotated[UUID, typer.Option("--token-id", help="Operator token ID.")],
    actor: Actor,
) -> None:
    """Revoke an operator token. It stops working on its next use."""
    _run(lambda f: operators.revoke_token(f, org_id, token_id, actor))
    typer.echo(f"revoked: {token_id}")
