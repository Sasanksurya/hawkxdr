"""Shared fixtures: real Postgres and Redis containers, migrated once per session.

Postgres is initialised with the same role script used by Docker Compose, so the
tests exercise the real owner and runtime roles.
"""

import asyncio
import logging
import os
import re
import secrets
import subprocess
import sys
import time
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import pytest
import redis
import structlog
import typer.core
from sqlalchemy import NullPool, make_url, text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine
from testcontainers.core.container import DockerContainer
from testcontainers.core.wait_strategies import HttpWaitStrategy, LogMessageWaitStrategy

from hawkxdr.api.app import create_app
from hawkxdr.approvals import records
from hawkxdr.approvals.operators import Role, VerifiedOperator
from hawkxdr.core.crypto import SecretBox
from hawkxdr.core.db.engine import SessionFactory, create_engine, create_session_factory
from hawkxdr.core.db.models import (
    AgentToken,
    AlertDelivery,
    AlertDestination,
    ApiKey,
    Approval,
    CorrelationSignal,
    Event,
    EventKey,
    EventProcessing,
    Execution,
    GuardDecisionRecord,
    GuardSettingsChange,
    IncidentEvidence,
    IncidentItem,
    IncidentRecord,
    Investigation,
    InvestigationClaim,
    InvestigatorTenantSettings,
    InvestigatorUsage,
    McpGatewayEvent,
    McpServer,
    McpTool,
    McpToolChange,
    Operator,
    OperatorToken,
    OutboxMessage,
    TenantGuardSettingsRecord,
)
from hawkxdr.core.db.session import tenant_session
from hawkxdr.core.settings import ApiSettings, DatabaseSettings
from hawkxdr.tenants import service, signing

BACKEND = Path(__file__).resolve().parents[1]
INIT_SCRIPT = BACKEND.parent / "deploy" / "postgres" / "init-roles.sh"
DATABASE = "hawkxdr"
MASTER_KEY = secrets.token_hex(32)
POLICIES = BACKEND.parent / "policies"
# Also named in deploy/docker-compose.yml, the Makefile and CI; a test compares them.
OPA_IMAGE = "openpolicyagent/opa:1.23.2"
# As Compose runs it.
OPA_ARGS = (
    "run",
    "--server",
    "--addr=0.0.0.0:8181",
    "--authorization=basic",
    "--log-level=error",
    "--skip-version-check",
    "--ignore=*_test.rego",
    "/policies",
)
READY_TIMEOUT_SECONDS = 30.0
READY_INTERVAL_SECONDS = 0.2
ALEMBIC_OUTPUT_LIMIT = 4000
# Exception names that mean the server was not reached, or the connection to it was lost.
CONNECTION_ERRORS = re.compile(
    r"\b(Connection(Refused|Reset|Aborted)?Error|TimeoutError|ConnectionDoesNotExistError"
    r"|ConnectionFailureError|CannotConnectNowError)\b"
)


@dataclass(frozen=True)
class Postgres:
    """Connection URLs for the three roles of one test server."""

    host: str
    port: int
    # Left out of the repr, which pytest prints in tracebacks.
    superuser_password: str = field(repr=False)
    owner_password: str = field(repr=False)
    app_password: str = field(repr=False)
    relay_password: str = field(repr=False)
    audit_password: str = field(repr=False)
    retention_password: str = field(repr=False)

    def url(self, role: str, password: str, database: str = DATABASE) -> str:
        return f"postgresql+asyncpg://{role}:{password}@{self.host}:{self.port}/{database}"

    @property
    def app_url(self) -> str:
        return self.url("hawkxdr_app", self.app_password)

    @property
    def relay_url(self) -> str:
        return self.url("hawkxdr_relay", self.relay_password)

    @property
    def audit_url(self) -> str:
        return self.url("hawkxdr_audit", self.audit_password)

    @property
    def retention_url(self) -> str:
        return self.url("hawkxdr_retention", self.retention_password)

    @property
    def owner_url(self) -> str:
        return self.url("hawkxdr_owner", self.owner_password)

    @property
    def superuser_url(self) -> str:
        return self.url("postgres", self.superuser_password)


def wait_until_ready(
    probe: Callable[[], object],
    timeout: float = READY_TIMEOUT_SECONDS,
    interval: float = READY_INTERVAL_SECONDS,
) -> None:
    """Call ``probe`` until it stops raising, or raise ``TimeoutError`` from its last error."""
    __tracebackhide__ = True
    deadline = time.monotonic() + timeout
    while True:
        try:
            probe()
            return
        except Exception as error:  # a starting server fails in many ways
            if time.monotonic() >= deadline:
                raise TimeoutError(f"not ready after {timeout:g} seconds") from error
        time.sleep(interval)


async def _log_in(url: str) -> None:
    engine = create_async_engine(url, poolclass=NullPool, connect_args={"timeout": 5})
    try:
        async with engine.connect() as connection:
            await connection.execute(text("SELECT 1"))
    finally:
        await engine.dispose()


class AlembicError(subprocess.CalledProcessError):
    """A failed Alembic run, with what it printed."""

    def __str__(self) -> str:
        """Return the exit status followed by the output."""
        return f"{super().__str__()}\nstderr:\n{self.stderr}\nstdout:\n{self.stdout}"


def _printable(output: str, url: str) -> str:
    """Mask passwords and keep the end of ``output``, where the error is."""
    password = make_url(url).password
    if password:
        output = output.replace(str(password), "***")
    output = re.sub(r"(://)[^\s/'\"]*@", r"\1***@", output)
    return output[-ALEMBIC_OUTPUT_LIMIT:]


def _lost_connection(stderr: str) -> bool:
    """Tell whether the exception that ended Alembic was a connection error."""
    raised = re.findall(r"^[\w.]*(?:Error|Exception)\b.*$", stderr, re.MULTILINE)
    return bool(raised) and CONNECTION_ERRORS.search(raised[-1]) is not None


def alembic(url: str, *args: str) -> subprocess.CompletedProcess[str]:
    """Run Alembic in a subprocess, exactly as deployment does.

    ``upgrade head`` is run a second time if the first lost its connection; the upgrade
    is one transaction, so nothing is left half done. Other errors are raised at once.
    """
    __tracebackhide__ = True  # pytest would print the URL, password included
    attempts = 2 if args == ("upgrade", "head") else 1
    for attempt in range(1, attempts + 1):
        result = subprocess.run(
            [sys.executable, "-m", "alembic", *args],
            cwd=BACKEND,
            env={**os.environ, "MIGRATION_DATABASE_URL": url},
            check=False,
            capture_output=True,
            text=True,
        )
        if result.returncode == 0 or attempt == attempts or not _lost_connection(result.stderr):
            break
        time.sleep(READY_INTERVAL_SECONDS)
    if result.returncode != 0:
        raise AlembicError(
            result.returncode,
            result.args,
            _printable(result.stdout, url),
            _printable(result.stderr, url),
        )
    return result


@pytest.fixture(autouse=True)
def plain_cli(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make CLI output plain text of a fixed width, so it reads the same everywhere.

    CI forces colour, and colour codes split words such as ``--actor``. Typer decides
    that when it is imported, so Rich is switched off in Typer as well.
    """
    monkeypatch.setattr(typer.core, "HAS_RICH", False)
    for name, value in (("NO_COLOR", "1"), ("TERM", "dumb"), ("COLUMNS", "200"), ("LINES", "50")):
        monkeypatch.setenv(name, value)


def _added_by_pytest(handler: logging.Handler) -> bool:
    return type(handler).__module__.startswith("_pytest")


def _named_loggers() -> list[logging.Logger]:
    found = logging.Logger.manager.loggerDict.values()
    return [logger for logger in found if isinstance(logger, logging.Logger)]


@contextmanager
def restored_logging() -> Iterator[None]:
    """Put logging back as it was once the block ends.

    Code under test reconfigures the process-wide loggers, and the next test would inherit it:

    - a CLI command or service entry point calls ``configure_logging``, which points the root
      logger at the stderr of the moment, a captured stream that is closed afterwards. A later
      log line then fails with a "Logging error" report that prints the whole record;
    - a uvicorn server started with a ``log_level`` leaves its loggers at that level, so their
      later warnings are dropped.
    """
    root = logging.getLogger()
    root_handlers = [h for h in root.handlers if not _added_by_pytest(h)]
    root_level = root.level
    loggers = [
        (logger, logger.level, logger.disabled, logger.propagate, logger.handlers[:])
        for logger in _named_loggers()
    ]
    configured, config = structlog.is_configured(), structlog.get_config()
    try:
        yield
    finally:
        # pytest swaps its own handlers for each phase of a test, so those are left alone.
        root.handlers = [h for h in root.handlers if _added_by_pytest(h)] + root_handlers
        root.setLevel(root_level)
        for logger, level, disabled, propagate, handlers in loggers:
            logger.setLevel(level)
            logger.disabled, logger.propagate, logger.handlers = disabled, propagate, handlers
        if configured:
            structlog.configure(**config)
        else:
            structlog.reset_defaults()


@pytest.fixture(autouse=True)
def logging_restored() -> Iterator[None]:
    """Restore logging after every test, so tests pass in any order."""
    with restored_logging():
        yield


@pytest.fixture(scope="session")
def postgres() -> Iterator[Postgres]:
    with postgres_server() as (server, _):
        yield server


@contextmanager
def postgres_server(cpus: float | None = None) -> Iterator[tuple[Postgres, DockerContainer]]:
    """Run a migrated Postgres of its own, held to ``cpus`` CPUs if given."""
    superuser, owner, app, relay, audit, retention = (secrets.token_hex(16) for _ in range(6))
    container = (
        DockerContainer("postgres:16")
        .with_env("POSTGRES_PASSWORD", superuser)
        .with_env("POSTGRES_DB", DATABASE)
        .with_env("HAWKXDR_OWNER_PASSWORD", owner)
        .with_env("HAWKXDR_APP_PASSWORD", app)
        .with_env("HAWKXDR_RELAY_PASSWORD", relay)
        .with_env("HAWKXDR_AUDIT_PASSWORD", audit)
        .with_env("HAWKXDR_RETENTION_PASSWORD", retention)
        .with_volume_mapping(str(INIT_SCRIPT), "/docker-entrypoint-initdb.d/init-roles.sh", "ro")
        .with_exposed_ports(5432)
        # The temporary server used during init logs this too, and testcontainers 4.15
        # ignores ``times``, so this wait can end before the real server is up.
        .waiting_for(LogMessageWaitStrategy("database system is ready to accept connections"))
    )
    if cpus is not None:
        container.with_kwargs(nano_cpus=int(cpus * 1e9))
    with container:
        server = Postgres(
            host=container.get_container_host_ip(),
            port=int(container.get_exposed_port(5432)),
            superuser_password=superuser,
            owner_password=owner,
            app_password=app,
            relay_password=relay,
            audit_password=audit,
            retention_password=retention,
        )
        # The temporary server has no TCP listener, so a login means the real one is up.
        wait_until_ready(lambda: asyncio.run(_log_in(server.owner_url)))
        alembic(server.owner_url, "upgrade", "head")
        yield server, container


@contextmanager
def redis_server() -> Iterator[tuple[str, DockerContainer]]:
    """Run Redis and yield its URL once it answers from outside the container."""
    container = (
        DockerContainer("redis:7")
        .with_exposed_ports(6379)
        .waiting_for(LogMessageWaitStrategy("Ready to accept connections"))
    )
    with container:
        url = f"redis://{container.get_container_host_ip()}:{container.get_exposed_port(6379)}/0"
        with redis.Redis.from_url(url, socket_timeout=5) as client:
            wait_until_ready(client.ping)
        yield url, container


@pytest.fixture(scope="session")
def redis_url() -> Iterator[str]:
    with redis_server() as (url, _):
        yield url


@pytest.fixture(autouse=True)
def fresh_failed_auth_counts(request: pytest.FixtureRequest) -> None:
    """Forget refused credentials, so one test's bad keys cannot throttle the next one's.

    Every test shares one Redis and one client address. Tests without Redis are left alone.
    """
    if "redis_url" not in request.fixturenames:
        return
    url = request.getfixturevalue("redis_url")
    with redis.Redis.from_url(url, socket_timeout=5) as client:
        for key in client.scan_iter("hawkxdr:rl:authfail:*"):
            client.delete(key)


@contextmanager
def opa_server(policies: Path = POLICIES) -> Iterator[tuple[str, DockerContainer]]:
    """Run OPA over ``policies`` and yield its URL."""
    container = (
        DockerContainer(OPA_IMAGE)
        .with_command(list(OPA_ARGS))
        .with_volume_mapping(str(policies), "/policies", "ro")
        .with_exposed_ports(8181)
        .waiting_for(HttpWaitStrategy(8181, "/health").for_status_code(200))
    )
    with container:
        host = container.get_container_host_ip()
        yield f"http://{host}:{container.get_exposed_port(8181)}", container


@pytest.fixture(scope="session")
def opa() -> Iterator[tuple[str, DockerContainer]]:
    with opa_server() as server:
        yield server


@pytest.fixture(scope="session")
def opa_url(opa: tuple[str, DockerContainer]) -> str:
    return opa[0]


@pytest.fixture
def database_settings(postgres: Postgres) -> DatabaseSettings:
    return DatabaseSettings(database_url=postgres.app_url)


@pytest.fixture
def api_settings(postgres: Postgres, redis_url: str, opa_url: str) -> ApiSettings:
    return ApiSettings(
        database_url=postgres.app_url,
        redis_url=redis_url,
        hawkxdr_master_key=MASTER_KEY,
        opa_url=opa_url,
        # Generous, so a busy test machine does not turn a decision into an engine error.
        opa_timeout_seconds=5.0,
    )


@pytest.fixture
def box() -> SecretBox:
    return SecretBox(bytes.fromhex(MASTER_KEY), 1)


@asynccontextmanager
async def client_for(settings: ApiSettings) -> AsyncIterator[httpx.AsyncClient]:
    """Yield an HTTP client wired to a started application."""
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield client


@asynccontextmanager
async def scratch_database(postgres: Postgres) -> AsyncIterator[str]:
    """Create an empty database owned like the real one and yield its name."""
    database = f"scratch_{uuid4().hex}"
    admin = create_async_engine(postgres.superuser_url, isolation_level="AUTOCOMMIT")
    try:
        async with admin.connect() as connection:
            await connection.execute(text(f"CREATE DATABASE {database} OWNER hawkxdr_owner"))
        superuser = create_async_engine(
            postgres.url("postgres", postgres.superuser_password, database)
        )
        async with superuser.begin() as connection:
            await connection.execute(text("ALTER SCHEMA public OWNER TO hawkxdr_owner"))
            await connection.execute(
                text(
                    "GRANT USAGE ON SCHEMA public TO hawkxdr_app, hawkxdr_audit, hawkxdr_retention"
                )
            )
        await superuser.dispose()
        yield database
    finally:
        await admin.dispose()


@pytest.fixture
async def engine(database_settings: DatabaseSettings) -> AsyncIterator[AsyncEngine]:
    """Runtime-role engine."""
    engine = create_engine(database_settings)
    yield engine
    await engine.dispose()


@pytest.fixture
def factory(engine: AsyncEngine) -> SessionFactory:
    return create_session_factory(engine)


@dataclass(frozen=True)
class Tenant:
    """An organization with at least one row in every tenant table."""

    org_id: UUID
    app_id: UUID
    key: service.IssuedKey
    secret: signing.IssuedSecret


async def make_tenant(factory: SessionFactory) -> Tenant:
    org_id = await service.create_organization(factory, f"org-{uuid4().hex}")
    app_id = await service.create_application(factory, org_id, "app")
    key = await service.issue_api_key(
        factory, org_id, app_id, "seed", ["events:write"], timedelta(days=30)
    )
    box = SecretBox(bytes.fromhex(MASTER_KEY), 1)
    secret = await signing.issue_signing_secret(factory, box, org_id, app_id)
    async with tenant_session(factory, org_id) as session:
        event_id = uuid4().hex
        session.add(Event(org_id=org_id, app_id=app_id, event_id=event_id, type="t", payload={}))
        session.add(EventKey(org_id=org_id, app_id=app_id, event_id=event_id))
        session.add(OutboxMessage(org_id=org_id, topic="t", payload={}))
        session.add(EventProcessing(org_id=org_id, event_row_id=uuid4()))
        session.add(
            GuardDecisionRecord(
                org_id=org_id,
                app_id=app_id,
                stage="input",
                action="allow",
                decided_action="allow",
                engine_error=False,
                matches=[],
                content_sha256="0" * 64,
                content_length=0,
            )
        )
        session.add(TenantGuardSettingsRecord(org_id=org_id))
        session.add(GuardSettingsChange(org_id=org_id, actor="seed", changes={}))
        incident_id, seen_at = uuid4(), datetime.now(UTC)
        session.add(
            IncidentRecord(
                id=incident_id,
                org_id=org_id,
                app_id=app_id,
                rule_id="seed",
                correlation_key="actor:seed",
                title="seed",
                severity="low",
                active=False,
                first_seen=seen_at,
                last_seen=seen_at,
                item_count=1,
            )
        )
        await session.flush()
        reference = {"org_id": org_id, "rule_id": "seed", "item_type": "event", "label": "t"}
        session.add(
            IncidentItem(incident_id=incident_id, item_id=uuid4(), seen_at=seen_at, **reference)
        )
        server_id = uuid4()
        session.add(McpServer(id=server_id, org_id=org_id, app_id=app_id, name="seed"))
        await session.flush()
        tool_id = uuid4()
        session.add(
            McpTool(
                id=tool_id,
                org_id=org_id,
                server_id=server_id,
                name="seed",
                description="seed",
                description_hash="0" * 64,
                input_schema={},
                schema_hash="0" * 64,
            )
        )
        session.add(
            McpToolChange(
                org_id=org_id,
                server_id=server_id,
                tool_id=tool_id,
                tool_name="seed",
                kind="added",
                actor="seed",
            )
        )
        session.add(
            McpGatewayEvent(
                org_id=org_id,
                app_id=app_id,
                token_id=uuid4(),
                server="seed",
                tool="seed",
                reason="seed",
            )
        )
        session.add(
            AgentToken(
                org_id=org_id,
                app_id=app_id,
                token_prefix="seed",
                token_hash=uuid4().hex + uuid4().hex,
                tools=["seed__seed"],
                expires_at=datetime.now(UTC) + timedelta(hours=1),
                created_by="seed",
            )
        )
        # Disabled, so no test of alerts sends to it.
        session.add(
            AlertDestination(
                org_id=org_id,
                name="seed",
                kind="slack",
                enabled=False,
                url_host="hooks.slack.com",
                url_ciphertext=b"seed",
                master_key_version=1,
            )
        )
        session.add(
            AlertDelivery(
                org_id=org_id,
                destination_id=uuid4(),
                incident_id=incident_id,
                severity="low",
                kind="opened",
                next_attempt_at=seen_at,
            )
        )
        session.add(
            IncidentEvidence(
                incident_id=incident_id,
                item_id=uuid4(),
                org_id=org_id,
                item_type="event",
                status="masked",
                untrusted_fields={},
                mask_counts={},
            )
        )
        investigation_id, operator_id = uuid4(), uuid4()
        session.add(
            Investigation(
                id=investigation_id,
                org_id=org_id,
                incident_id=incident_id,
                prompt_version="seed",
                prompt_sha256="0" * 64,
                model_name="seed",
                model_version="seed",
                incident_severity="low",
                incident_item_count=1,
                recommended_action="escalate_to_human",
                status="rejected",
                result_code="seed",
                input_tokens=0,
                output_tokens=0,
            )
        )
        session.add(
            Operator(id=operator_id, org_id=org_id, name="seed", role="viewer", created_by="seed")
        )
        await session.flush()
        session.add(
            OperatorToken(
                org_id=org_id,
                operator_id=operator_id,
                token_prefix="seed",
                token_hash=uuid4().hex + uuid4().hex,
                expires_at=datetime.now(UTC) + timedelta(hours=1),
                created_by="seed",
            )
        )
        approval_id = uuid4()
        session.add(
            Approval(
                id=approval_id,
                org_id=org_id,
                investigation_id=investigation_id,
                incident_id=incident_id,
                action="enable_guard_block_mode",
                target_kind="org",
                target_id=org_id,
                snapshot={},
                snapshot_sha256="0" * 64,
                token_prefix="seed",
                token_hash=uuid4().hex + uuid4().hex,
                operator_id=operator_id,
                expires_at=datetime.now(UTC) + timedelta(hours=1),
                state="revoked",
            )
        )
        await session.flush()
        execution_id = uuid4()
        session.add(
            Execution(
                id=execution_id,
                org_id=org_id,
                approval_id=approval_id,
                investigation_id=investigation_id,
                incident_id=incident_id,
                action="enable_guard_block_mode",
                target_kind="org",
                target_id=org_id,
                outcome="applied",
                approved_snapshot_sha256="0" * 64,
                executed_snapshot_sha256="0" * 64,
                result={},
                operator_id=operator_id,
            )
        )
        # Records go through the one writer, so every tenant has a chained record of each kind
        # that reconciles with its approval and execution.
        seed_operator = VerifiedOperator(
            operator_id=operator_id,
            org_id=org_id,
            name="seed",
            role=Role.VIEWER,
            token_id=uuid4(),
        )
        await session.flush()

        async def seed_record(
            kind: str, approval: UUID | None = None, execution: UUID | None = None
        ) -> None:
            await records.append(
                session,
                kind=kind,
                operator=seed_operator,
                investigation_id=investigation_id,
                incident_id=incident_id,
                action="enable_guard_block_mode",
                investigation_hash="0" * 64,
                approval_id=approval,
                execution_id=execution,
                outcome=None if execution is None else "applied",
                target_kind=None if approval is None else "org",
                target_id=None if approval is None else org_id,
                snapshot_sha256=None if approval is None else "0" * 64,
            )

        await seed_record("denied")
        await seed_record("approved", approval=approval_id)
        await seed_record("executed", approval=approval_id, execution=execution_id)
        session.add(InvestigatorTenantSettings(org_id=org_id))
        session.add(
            InvestigatorUsage(
                org_id=org_id, bucket_kind="day", bucket_start=seen_at.replace(hour=0, minute=0)
            )
        )
        session.add(
            InvestigationClaim(
                org_id=org_id,
                incident_id=incident_id,
                prompt_version="seed",
                incident_severity="low",
                attempts=1,
                lease_until=seen_at,
            )
        )
        session.add(
            CorrelationSignal(
                app_id=app_id,
                correlation_key="actor:seed",
                item_id=uuid4(),
                seen_at=seen_at,
                severity="low",
                **reference,
            )
        )
    async with tenant_session(factory, org_id) as session:
        assert await session.get(ApiKey, key.key_id) is not None
    return Tenant(org_id=org_id, app_id=app_id, key=key, secret=secret)


@pytest.fixture
async def tenant(factory: SessionFactory) -> Tenant:
    return await make_tenant(factory)


@pytest.fixture
async def other_tenant(factory: SessionFactory) -> Tenant:
    return await make_tenant(factory)
