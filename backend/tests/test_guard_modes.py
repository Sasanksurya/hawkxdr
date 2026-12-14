"""Per-tenant guard modes, their cache and the CLI that changes them."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
from sqlalchemy import event, select, text
from sqlalchemy.ext.asyncio import create_async_engine
from typer.testing import CliRunner

from hawkxdr.api.app import create_app
from hawkxdr.api.resources import Resources, get_resources
from hawkxdr.core.db.engine import SessionFactory, create_engine, create_session_factory
from hawkxdr.core.db.models import GuardSettingsChange, OutboxMessage
from hawkxdr.core.db.session import tenant_session
from hawkxdr.core.settings import ApiSettings, DatabaseSettings
from hawkxdr.guard.base import (
    Action,
    Decision,
    Enforcement,
    FailMode,
    TenantGuardSettings,
)
from hawkxdr.guard.service import apply_modes
from hawkxdr.guard.settings import CachedTenantSettings
from hawkxdr.tenants import guard_settings
from hawkxdr.tenants.cli import app as cli
from tests.conftest import Postgres, Tenant, make_tenant, opa_server
from tests.test_guard import (
    MARKER,
    body_of,
    check,
    decision_ids,
    record,
    send,
    with_guard_key,
    with_settings,
)

# Larger than the one byte the tests allow, so the size rule blocks it.
BLOCKED = body_of("two bytes")


@pytest.fixture
async def tenant(factory: SessionFactory) -> Tenant:
    return await with_guard_key(factory, await make_tenant(factory))


@pytest.fixture
async def other_tenant(factory: SessionFactory) -> Tenant:
    return await with_guard_key(factory, await make_tenant(factory))


@pytest.fixture
def blocking(api_settings: ApiSettings) -> ApiSettings:
    return with_settings(api_settings, guard_max_content_bytes=1)


@asynccontextmanager
async def running(settings: ApiSettings) -> AsyncIterator[tuple[httpx.AsyncClient, Resources]]:
    """One API process, with its cache and pools."""
    api = create_app(settings)
    async with api.router.lifespan_context(api):
        transport = httpx.ASGITransport(app=api)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield client, get_resources(api)


async def answer(client: httpx.AsyncClient, tenant: Tenant, body: bytes = BLOCKED) -> Any:
    status, result = await send(client, tenant, body)
    assert status == 200, result
    return result


def told(result: dict[str, Any]) -> tuple[Any, ...]:
    return (result["action"], result["would_have_action"], result["engine_error"])


@pytest.mark.parametrize(
    ("enforcement", "dry_run", "decided", "engine_error", "action", "would_have"),
    [
        ("block", False, "block", False, "block", None),
        ("alert_only", False, "block", False, "alert", None),
        ("alert_only", False, "allow", False, "allow", None),
        ("alert_only", False, "alert", False, "alert", None),
        # A check that could not run is the fail mode's to decide.
        ("alert_only", False, "block", True, "block", None),
        ("block", True, "block", False, "allow", "block"),
        ("block", True, "alert", False, "allow", "alert"),
        ("block", True, "allow", False, "allow", "allow"),
        ("alert_only", True, "block", False, "allow", "alert"),
        ("block", True, "block", True, "allow", "block"),
    ],
)
def test_modes_combine(
    enforcement: str,
    dry_run: bool,
    decided: str,
    engine_error: bool,
    action: str,
    would_have: str | None,
) -> None:
    decision = Decision(action=Action(decided), matches=[], engine_error=engine_error)
    modes = TenantGuardSettings(enforcement=Enforcement(enforcement), dry_run=dry_run)
    verdict = apply_modes(decision, modes)
    assert (verdict.action, verdict.would_have_action) == (action, would_have)
    assert verdict.decided_action == decided


async def test_alert_only_keeps_the_original_decision(
    blocking: ApiSettings, factory: SessionFactory, tenant: Tenant
) -> None:
    await guard_settings.change(factory, tenant.org_id, "test", enforcement=Enforcement.ALERT_ONLY)
    result = await check(blocking, tenant, BLOCKED)

    assert told(result) == ("alert", None, False)
    assert result["matches"]
    row = await record(factory, tenant, result["decision_id"])
    assert (row.action, row.decided_action, row.enforcement) == ("alert", "block", "alert_only")
    assert [match["rule_id"] for match in row.matches] == [
        match["rule_id"] for match in result["matches"]
    ]


async def test_dry_run_allows_and_says_what_would_have_happened(
    blocking: ApiSettings, factory: SessionFactory, tenant: Tenant
) -> None:
    await guard_settings.change(factory, tenant.org_id, "test", dry_run=True)
    result = await check(blocking, tenant, BLOCKED)

    assert told(result) == ("allow", "block", False)
    row = await record(factory, tenant, result["decision_id"])
    assert (row.action, row.decided_action, row.dry_run) == ("allow", "block", True)


async def test_kill_switch_runs_no_rule_and_is_recorded(
    blocking: ApiSettings, factory: SessionFactory, tenant: Tenant
) -> None:
    await guard_settings.change(factory, tenant.org_id, "test", kill_switch=True, dry_run=True)
    # Nothing listens here: any call to the engine would show as an engine error.
    settings = with_settings(blocking, opa_url="http://127.0.0.1:1")
    result = await check(settings, tenant, body_of(MARKER))

    assert told(result) == ("allow", None, False)
    assert (result["bypassed"], result["matches"]) == (True, [])
    row = await record(factory, tenant, result["decision_id"])
    assert (row.action, row.bypassed, row.engine_error) == ("allow", True, False)
    async with tenant_session(factory, tenant.org_id) as session:
        published = list(
            await session.scalars(
                select(OutboxMessage.payload).where(OutboxMessage.topic == "guard.decisions")
            )
        )
        stored = list(
            await session.scalars(text("SELECT row_to_json(t)::text FROM guard_decisions t"))
        )
    assert [message["event_row_id"] for message in published] == [result["decision_id"]]
    assert all(MARKER not in value for value in stored)


async def test_fail_modes_with_opa_stopped(
    api_settings: ApiSettings, factory: SessionFactory
) -> None:
    tenants = [await with_guard_key(factory, await make_tenant(factory)) for _ in range(4)]
    closed, opened, alert_only, dry_run = tenants
    await guard_settings.change(factory, opened.org_id, "test", fail_mode=FailMode.OPEN)
    await guard_settings.change(
        factory, alert_only.org_id, "test", enforcement=Enforcement.ALERT_ONLY
    )
    await guard_settings.change(factory, dry_run.org_id, "test", dry_run=True)

    with opa_server() as (url, container):
        async with running(with_settings(api_settings, opa_url=url)) as (client, _):
            assert not (await answer(client, closed, body_of()))["engine_error"]
            container.get_wrapped_container().stop(timeout=1)
            results = [await answer(client, tenant, body_of()) for tenant in tenants]

    assert [told(result) for result in results] == [
        ("block", None, True),
        ("allow", None, True),
        ("block", None, True),
        ("allow", "block", True),
    ]


async def test_one_tenants_settings_do_not_touch_anothers(
    blocking: ApiSettings, factory: SessionFactory, tenant: Tenant, other_tenant: Tenant
) -> None:
    await guard_settings.change(
        factory,
        tenant.org_id,
        "test",
        enforcement=Enforcement.ALERT_ONLY,
        fail_mode=FailMode.OPEN,
        dry_run=True,
        kill_switch=True,
    )
    # One process, so both go through the same cache.
    async with running(blocking) as (client, _):
        changed = await answer(client, tenant)
        unchanged = await answer(client, other_tenant)
        again = await answer(client, tenant)

    assert (changed["action"], again["action"]) == ("allow", "allow")
    assert (unchanged["action"], unchanged["bypassed"]) == ("block", False)
    assert unchanged["would_have_action"] is None
    assert await guard_settings.load(factory, other_tenant.org_id) == TenantGuardSettings()


async def test_cached_settings_cost_no_query(blocking: ApiSettings, tenant: Tenant) -> None:
    statements: list[str] = []

    def note(connection: Any, cursor: Any, statement: str, *_: Any) -> None:
        statements.append(statement)

    async with running(blocking) as (client, resources):
        event.listen(resources.engine.sync_engine, "before_cursor_execute", note)
        for _ in range(5):
            await answer(client, tenant)

    assert sum("tenant_guard_settings" in statement for statement in statements) == 1
    assert sum("INSERT INTO guard_decisions" in statement for statement in statements) == 5
    # One transaction to authenticate and one to record, plus the single settings read.
    assert sum("set_config" in statement for statement in statements) == 11


async def test_change_applies_within_the_ttl(
    blocking: ApiSettings, factory: SessionFactory, tenant: Tenant
) -> None:
    settings = with_settings(blocking, guard_settings_cache_seconds=2.0)
    async with running(settings) as (client, _):
        assert (await answer(client, tenant))["action"] == "block"
        await guard_settings.change(factory, tenant.org_id, "test", dry_run=True)
        assert (await answer(client, tenant))["action"] == "block"
        await asyncio.sleep(2.1)
        assert (await answer(client, tenant))["action"] == "allow"


async def test_unreadable_settings_are_503_and_record_nothing(
    api_settings: ApiSettings, factory: SessionFactory, postgres: Postgres, tenant: Tenant
) -> None:
    before = await decision_ids(factory, tenant)
    owner = create_async_engine(postgres.owner_url)
    try:
        async with owner.begin() as connection:
            await connection.execute(
                text("REVOKE SELECT ON public.tenant_guard_settings FROM hawkxdr_app")
            )
        async with running(api_settings) as (client, _):
            assert await send(client, tenant) == (503, {"detail": "service unavailable"})
    finally:
        async with owner.begin() as connection:
            await connection.execute(
                text("GRANT SELECT ON public.tenant_guard_settings TO hawkxdr_app")
            )
        await owner.dispose()
    assert await decision_ids(factory, tenant) == before


class Clock:
    """A monotonic clock the test moves by hand."""

    now = 100.0

    def __call__(self) -> float:
        return self.now


async def test_cache_reloads_only_after_the_ttl_and_never_serves_stale() -> None:
    org_id, clock = uuid4(), Clock()
    stored: list[TenantGuardSettings | Exception] = [TenantGuardSettings()]
    reads: list[UUID] = []

    async def load(org: UUID) -> TenantGuardSettings:
        reads.append(org)
        await asyncio.sleep(0.01)
        value = stored[0]
        if isinstance(value, Exception):
            raise value
        return value

    cache = CachedTenantSettings(load, 5.0, clock)
    await asyncio.gather(*(cache.settings(org_id) for _ in range(20)))
    assert len(reads) == 1

    stored[0] = TenantGuardSettings(fail_mode=FailMode.OPEN)
    clock.now += 4.9
    assert await cache.fail_mode(org_id, uuid4()) is FailMode.CLOSED
    clock.now += 0.1
    assert await cache.fail_mode(org_id, uuid4()) is FailMode.OPEN
    assert len(reads) == 2

    stored[0] = OSError("database down")
    clock.now += 5.0
    with pytest.raises(OSError, match="database down"):
        await cache.settings(org_id)


def _history(url: str, org_id: UUID) -> list[tuple[str, dict[str, Any]]]:
    async def read() -> list[tuple[str, dict[str, Any]]]:
        engine = create_engine(DatabaseSettings(database_url=url))
        try:
            async with tenant_session(create_session_factory(engine), org_id) as session:
                rows = await session.scalars(
                    select(GuardSettingsChange).order_by(GuardSettingsChange.created_at)
                )
                return [(row.actor, row.changes) for row in rows]
        finally:
            await engine.dispose()

    return asyncio.run(read())


def test_cli_changes_are_logged_and_recorded(
    monkeypatch: pytest.MonkeyPatch, postgres: Postgres
) -> None:
    monkeypatch.setenv("DATABASE_URL", postgres.app_url)
    runner = CliRunner()

    def invoke(*args: str) -> str:
        result = runner.invoke(cli, list(args))
        assert result.exit_code == 0, result.output
        return result.output

    org = invoke("create-org", "Acme").split("org_id: ")[1].split()[0]
    assert "enforcement: block" in invoke("guard-settings-show", "--org-id", org)

    changed = invoke(
        "guard-settings-set", "--org-id", org, "--actor", "sam",
        "--enforcement", "alert_only", "--kill-switch",
    )  # fmt: skip
    assert "guard_settings_changed" in changed
    assert '"actor": "sam"' in changed
    assert "kill_switch: true" in changed
    # Setting what is already set is not a change.
    repeated = invoke("guard-settings-set", "--org-id", org, "--actor", "sam", "--kill-switch")
    assert "guard_settings_changed" not in repeated
    invoke("guard-settings-set", "--org-id", org, "--actor", "kim", "--no-kill-switch")

    shown = invoke("guard-settings-show", "--org-id", org)
    assert "enforcement: alert_only" in shown
    assert "kill_switch: false" in shown
    # The organization seeds no history of its own, so these two rows are all of it.
    assert _history(postgres.app_url, UUID(org))[1:] == [
        ("kim", {"kill_switch": {"from": True, "to": False}})
    ]
    assert _history(postgres.app_url, UUID(org))[0] == (
        "sam",
        {
            "enforcement": {"from": "block", "to": "alert_only"},
            "kill_switch": {"from": False, "to": True},
        },
    )


@pytest.mark.parametrize(
    ("arguments", "message"),
    [
        (["--actor", "sam"], "nothing to change"),
        (["--actor", " ", "--dry-run"], "actor must be"),
        (["--dry-run"], "--actor"),
        (["--actor", "sam", "--fail-mode", "maybe"], "maybe"),
    ],
)
def test_cli_refuses_an_incomplete_change(
    monkeypatch: pytest.MonkeyPatch, postgres: Postgres, arguments: list[str], message: str
) -> None:
    monkeypatch.setenv("DATABASE_URL", postgres.app_url)
    org = "00000000-0000-0000-0000-000000000000"
    result = CliRunner().invoke(cli, ["guard-settings-set", "--org-id", org, *arguments])
    assert result.exit_code != 0
    assert message in result.output


@pytest.mark.parametrize("command", ["show", "set"])
def test_cli_refuses_an_unknown_organization(
    monkeypatch: pytest.MonkeyPatch, postgres: Postgres, command: str
) -> None:
    monkeypatch.setenv("DATABASE_URL", postgres.app_url)
    org = "00000000-0000-0000-0000-000000000000"
    extra = ["--actor", "sam", "--dry-run"] if command == "set" else []
    result = CliRunner().invoke(cli, [f"guard-settings-{command}", "--org-id", org, *extra])
    assert result.exit_code == 1
    assert "organization not found" in result.output
