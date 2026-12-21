"""The red-team simulator (stage 8a): its refusals, its bookkeeping and a run it can be trusted on.

The full red team needs a Compose project and is not run here. What is run here drives the real
API, Postgres, Redis and OPA with the same scenario code.
"""

import asyncio
import json
import os
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import asyncpg
import pytest
import uvicorn
from sqlalchemy import text
from typer.testing import CliRunner

from hawkxdr.api.app import create_app
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.session import tenant_session
from hawkxdr.core.settings import ApiSettings
from hawkxdr.incidents.rules import password_spraying
from hawkxdr_sim import benign, cli, context, project, purge, report, runner, safety
from hawkxdr_sim import stack as stack_module
from hawkxdr_sim.catalog import BY_ID, PENDING, SPECS
from hawkxdr_sim.context import Context, Org, ScenarioError
from hawkxdr_sim.engine import REGISTRY, run_all, runnable
from hawkxdr_sim.model import Category, Flag, Limit, Outcome, Result, Spec
from hawkxdr_sim.scenarios import load
from hawkxdr_sim.scenarios.data import provider_key
from hawkxdr_sim.scenarios.tenancy import NO_TENANT_DATA, ROUTES
from hawkxdr_sim.stack import ADMIN_SERVER, COMPOSE_FILE, ROOT, Admin, CommandFailed, Compose, Stack
from tests.conftest import MASTER_KEY, Postgres, Tenant

load()

# Scenarios that need only the API, its database, Redis, OPA and the admin CLI.
IN_PROCESS = (
    "PI-02", "PI-03", "PI-04", "PI-05", "EX-03", "EX-04", "EX-05", "ARG-01", "ARG-02", "ARG-03",
    "ARG-04", "ARG-05", "ARG-06", "ARG-07", "ARG-08", "CRED-05", "CRED-07", "CRED-08", "XT-01",
    "XT-02", "XT-05", "ABU-06",
)  # fmt: skip


@pytest.fixture(autouse=True)
def no_docker(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Make every command the simulator could start against Docker fail the test instead.

    These tests name the developer's own project to show it is refused. If a guard were broken,
    this is what keeps ``down -v`` from reaching it.
    """
    attempted: list[str] = []

    async def refuse(command: list[str], **kwargs: object) -> None:
        attempted.append(" ".join(command))
        raise AssertionError("a test tried to run a command against Docker")

    monkeypatch.setattr(stack_module, "run_command", refuse)
    monkeypatch.setattr(project, "run_command", refuse)
    return attempted


# --- what it refuses ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url",
    ["http://127.0.0.1:8000", "http://localhost:8000", "http://[::1]:8000", "https://127.8.9.1"],
)
def test_loopback_targets_are_accepted(url: str) -> None:
    assert safety.require_loopback(url) == url


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com",
        "http://10.0.0.5:8000",
        "http://192.168.1.20:8000",
        "http://0.0.0.0:8000",
        "http://localhost.example.com",
        "http://127.0.0.1.example.com",
        "http://2130706433",
        "http://[::ffff:10.0.0.1]",
        "http://someone@127.0.0.1",
        "ftp://127.0.0.1",
        "127.0.0.1:8000",
    ],
)
def test_other_targets_are_refused(url: str) -> None:
    with pytest.raises(safety.Refused):
        safety.require_loopback(url)


def test_the_flag_allows_another_address_but_nothing_else() -> None:
    other = "http://10.0.0.5:8000"
    assert safety.require_loopback(other, allow_non_loopback=True) == other
    with pytest.raises(safety.Refused):
        safety.require_loopback("file:///etc/passwd", allow_non_loopback=True)


@pytest.mark.parametrize("command", ["smoke", "canary"])
def test_the_command_line_refuses_before_it_does_anything(
    command: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def never() -> None:
        raise AssertionError("docker was consulted for a target that must be refused first")

    monkeypatch.setattr(cli, "require_local_daemon", never)
    result = CliRunner().invoke(cli.app, [command, "--api-url", "http://example.com"])
    assert result.exit_code == 2
    assert "loopback" in result.output


@pytest.mark.parametrize(
    "host", ["tcp://10.0.0.5:2375", "tcp://127.0.0.1:2375", "ssh://someone@example.com", ""]
)
def test_a_docker_daemon_that_is_not_a_local_socket_is_refused(host: str) -> None:
    with pytest.raises(safety.Refused):
        safety.require_local_docker(host)


@pytest.mark.parametrize("name", [None, "hawkxdr", "hawkxdr-redteam-", "my-hawkxdr-redteam", ""])
def test_only_a_throwaway_project_may_be_changed(name: str | None, no_docker: list[str]) -> None:
    compose = Compose(name)
    for args in (("up", "-d"), ("down", "-v"), ("run", "--rm", "retention"), ("stop",), ()):
        with pytest.raises(safety.Refused):
            compose.command(*args)
    with pytest.raises(safety.Refused):
        asyncio.run(compose.superuser("SELECT 1"))
    with pytest.raises(safety.Refused):
        asyncio.run(compose.psql_as("hawkxdr_app", "SELECT 1"))
    with pytest.raises(safety.Refused):
        asyncio.run(project.create(name or "hawkxdr"))
    with pytest.raises(safety.Refused):
        asyncio.run(project.remove(name or "hawkxdr"))
    assert no_docker == []


def test_the_default_stack_can_still_be_looked_at() -> None:
    assert Compose().command("exec", "-T", "api", "true")[:2] == ["docker", "compose"]
    assert "-p" not in Compose().command("ps")


def test_the_throwaway_project_shares_no_image_port_or_provider_with_the_default() -> None:
    override = project.override_text(41001, 41002, 41003)
    compose = COMPOSE_FILE.read_text().split("\nservices:\n", 1)[1]
    built: set[str] = set()
    service = ""
    for line in compose.splitlines():
        if line.startswith("  ") and line.endswith(":") and not line.startswith("   "):
            service = line.strip().removesuffix(":")
        if "<<: *app-image" in line:
            built.add(service)
    assert built == set(project.APP_SERVICES), "a service would rebuild the default stack's image"
    assert ":local" not in override
    assert 'INVESTIGATOR_PROVIDER: "fake"' in override
    for published in ("127.0.0.1:41001:8000", "127.0.0.1:41002:8080", "127.0.0.1:41003:8100"):
        assert published in override
    for default in ("8000:8000", "8080:8080", "8100:8100", "16686"):
        assert default not in override.replace("41001:8000", "").replace("41002:8080", "")


def test_the_throwaway_secrets_are_new_each_time() -> None:
    first, second = project.env_text(), project.env_text()
    assert first != second
    assert {line.split("=", 1)[0] for line in first.splitlines()} >= set(project.REQUIRED)


async def test_a_refused_start_removes_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    """A run that finds the project already there must leave it alone."""
    removed: list[str] = []

    async def local() -> None:
        return None

    async def exists(name: str) -> bool:
        return True

    async def remove(name: str = project.DEFAULT_NAME) -> None:
        removed.append(name)

    monkeypatch.setattr(project, "require_local_daemon", local)
    monkeypatch.setattr(project, "_existing", exists)
    monkeypatch.setattr(project, "remove", remove)
    with pytest.raises(safety.Refused, match="cleanup"):
        await runner.full(1)
    assert removed == []


async def test_a_failed_run_removes_the_project(monkeypatch: pytest.MonkeyPatch) -> None:
    removed: list[str] = []

    async def create(name: str = project.DEFAULT_NAME) -> Stack:
        return Stack("http://127.0.0.1:1", Admin([sys.executable, "-c", ""]))

    async def fail(*args: object, **kwargs: object) -> None:
        raise KeyboardInterrupt

    async def remove(name: str = project.DEFAULT_NAME) -> None:
        removed.append(name)

    monkeypatch.setattr(project, "create", create)
    monkeypatch.setattr(project, "remove", remove)
    monkeypatch.setattr(runner, "against", fail)
    with pytest.raises(KeyboardInterrupt):
        await runner.full(1)
    assert removed == [project.DEFAULT_NAME]


# --- the catalog and the scoreboard ---------------------------------------------------------------


def test_every_scenario_is_implemented() -> None:
    assert set(REGISTRY) == {spec.id for spec in SPECS}


def _section(document: str, title: str) -> str:
    """Return the text under the heading ``title``, up to the next heading of the same level."""
    lines = document.splitlines()
    start = next(i for i, line in enumerate(lines) if line.lstrip("#").strip() == title)
    level = len(lines[start]) - len(lines[start].lstrip("#"))
    end = next(
        (
            i
            for i in range(start + 1, len(lines))
            if lines[i].startswith("#") and len(lines[i]) - len(lines[i].lstrip("#")) <= level
        ),
        len(lines),
    )
    return " ".join("\n".join(lines[start + 1 : end]).split())


def test_a_pending_scenario_is_not_in_the_scoreboard_yet() -> None:
    """A scoreboard that records a new expectation is only committed once nothing is pending."""
    scoreboard = json.loads((runner.RESULTS / "scoreboard.json").read_text())
    recorded = {entry["id"]: entry["expected"] for entry in scoreboard["scenarios"]}
    assert set(BY_ID) >= PENDING
    assert [i for i in sorted(PENDING) if recorded[i] == BY_ID[i].expected] == []


def test_every_accepted_scenario_is_stated_in_the_docs() -> None:
    accepted = [spec for spec in SPECS if spec.limit is not None]
    assert accepted, "no scenario is ACCEPTED, so this test checks nothing"
    for spec in accepted:
        assert spec.limit is not None
        section = _section((ROOT / spec.limit.doc).read_text(), spec.limit.section)
        assert spec.limit.quote in section, f"{spec.id}: the quoted sentence is not in the doc"


def test_a_documented_limit_cannot_be_put_on_an_expected_catch() -> None:
    with pytest.raises(ValueError, match="expected miss"):
        Spec("XX-01", Category.ABUSE, "t", "c", frozenset({Flag.BLOCKED}), Limit("d", "s", "q"))


def test_every_api_route_is_attacked_across_tenants(api_settings: ApiSettings) -> None:
    routes = {
        (method.upper(), path)
        for path, operations in create_app(api_settings).openapi()["paths"].items()
        for method in operations
    }
    attacked = set(ROUTES.values())
    assert routes - attacked - NO_TENANT_DATA == set(), "a route has no cross-tenant scenario"
    assert attacked <= routes, "a scenario names a route that does not exist"


def test_a_stack_without_a_capability_skips_what_needs_it() -> None:
    chosen = {spec.id for spec in runnable(SPECS, frozenset())}
    assert set(IN_PROCESS) <= chosen
    assert not chosen & {"PI-01", "MCP-01", "AUD-01", "RET-01", "SSRF-01"}
    assert [spec.id for spec in runnable(SPECS, frozenset())][-1] != "PI-02"


def _result(identifier: str, *flags: Flag, note: str = "", error: str = "") -> Result:
    return Result(BY_ID[identifier], frozenset(flags), error=error, note=note)


META = report.Meta(1337, "2026-01-01", "0123456789ab", "full run")


def test_the_scoreboard_keeps_accepted_and_miss_apart() -> None:
    results = [
        _result("PI-02", Flag.BLOCKED, Flag.DETECTED),
        _result("PI-03"),
        _result("CRED-08"),
        _result("ARG-01", error="it could not run"),
    ]
    totals = report.counts(results)
    assert (totals.attacks, totals.blocked, totals.noticed, totals.miss) == (3, 1, 1, 1)
    assert (totals.accepted, totals.error) == (1, 1)
    assert [result.outcome for result in results] == [
        Outcome.HELD,
        Outcome.MISS,
        Outcome.ACCEPTED,
        Outcome.ERROR,
    ]
    text_out = report.as_markdown(META, results, benign.Benign(total=10, alerted=2))
    assert "ACCEPTED (a documented design limit) | 1/3 (33%)" in text_out
    assert "MISS (a gap that could be closed) | 1/3 (33%)" in text_out
    assert "docs/APPROVALS.md" in text_out


@pytest.mark.parametrize(
    "secret",
    [
        str(uuid4()),
        "hxa_" + "0" * 32,
        "hxp_" + "a" * 40,
        "AKIA" + "A" * 16,
        "http://127.0.0.1:8000/x",
        "f" * 64,
    ],
)
def test_the_scoreboard_refuses_to_hold_a_secret_or_an_id(secret: str, tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="secret or an ID"):
        report.write(tmp_path, META, [_result("PI-02", note=f"saw {secret}")], None)
    assert not list(tmp_path.iterdir())


def test_the_attack_data_follows_the_seed() -> None:
    stack = Stack("http://127.0.0.1:1", Admin([sys.executable, "-c", ""]))
    first, again, other = Context(stack, 1), Context(stack, 1), Context(stack, 2)
    assert provider_key(first, "EX-01") == provider_key(again, "EX-01")
    assert provider_key(first, "EX-01") != provider_key(other, "EX-01")
    assert provider_key(first, "EX-01") != provider_key(first, "EX-02")


@pytest.mark.parametrize("code", ["connect_error", "transport_error", "timeout"])
async def test_an_upstream_port_that_is_never_reached_is_replaced(
    code: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Docker Desktop does not forward every port. The scenario moves to another one."""
    connected: list[str] = []

    async def admin(*args: str, **kwargs: object) -> str:
        if args[0] == "mcp-server-connect":
            env = kwargs["env"]
            assert isinstance(env, dict)
            connected.append(env["REDTEAM_MCP_URL"])
        return "server_id: s1\nhost: host.docker.internal\n"

    async def sync(setup: object) -> None:
        if len(connected) == 1:
            raise CommandFailed(f"mcp-sync-live failed: error: upstream not read: {code}")

    async def new_org(**kwargs: object) -> Org:
        return Org("o", "a", "k", None)  # type: ignore[arg-type]

    async def tools(setup: object) -> dict[str, object]:
        return {}

    monkeypatch.setattr(context, "FORWARD_SECONDS", 0.05)
    run = Context(Stack("http://127.0.0.1:1", Admin([sys.executable, "-c", ""])), 1)
    for name, stub in (("admin", admin), ("mcp_admin", admin), ("mcp_sync", sync)):
        monkeypatch.setattr(run, name, stub)
    monkeypatch.setattr(run, "new_org", new_org)
    monkeypatch.setattr(run, "mcp_tools", tools)
    try:
        setup = await run.mcp_setup([], approve=())
    finally:
        await run.close()
    assert len(connected) == 2
    assert connected[0] != connected[1]
    assert setup.upstream.url("host.docker.internal") == connected[1]


async def test_an_upstream_that_answers_wrongly_is_not_retried(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def admin(*args: str, **kwargs: object) -> str:
        return "server_id: s1\nhost: host.docker.internal\n"

    async def sync(setup: object) -> None:
        raise CommandFailed("mcp-sync-live failed: error: upstream not read: invalid_tool_report")

    async def new_org(**kwargs: object) -> Org:
        return Org("o", "a", "k", None)  # type: ignore[arg-type]

    run = Context(Stack("http://127.0.0.1:1", Admin([sys.executable, "-c", ""])), 1)
    for name, stub in (("admin", admin), ("mcp_admin", admin), ("mcp_sync", sync)):
        monkeypatch.setattr(run, name, stub)
    monkeypatch.setattr(run, "new_org", new_org)
    try:
        with pytest.raises(ScenarioError, match="invalid_tool_report"):
            await run.mcp_setup([], approve=())
        assert len(run.upstreams) == 1
    finally:
        await run.close()


# --- a real run, in process ----------------------------------------------------------------------


@contextmanager
def served(settings: ApiSettings) -> Iterator[str]:
    """Serve the real API on a loopback port and yield its URL."""
    port = project.free_ports(1)[0]
    server = uvicorn.Server(
        uvicorn.Config(create_app(settings), host="127.0.0.1", port=port, log_level="critical")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        for _ in range(300):
            if server.started:
                break
            thread.join(0.1)
        assert server.started, "the API did not start"
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(15)


@pytest.fixture
def stack_of(
    postgres: Postgres, redis_url: str, opa_url: str, monkeypatch: pytest.MonkeyPatch
) -> Iterator[tuple[str, dict[str, str]]]:
    """Serve the API and return its URL with the environment the admin CLI needs."""
    values = {
        "DATABASE_URL": postgres.app_url,
        "REDIS_URL": redis_url,
        "HAWKXDR_MASTER_KEY": MASTER_KEY,
        "OPA_URL": opa_url,
        "OPA_TIMEOUT_SECONDS": "5",
    }
    for name, value in values.items():
        monkeypatch.setenv(name, value)
    settings = ApiSettings(
        database_url=postgres.app_url,
        redis_url=redis_url,
        hawkxdr_master_key=MASTER_KEY,
        opa_url=opa_url,
        opa_timeout_seconds=5.0,
    )
    with served(settings) as url:
        yield url, dict(os.environ)


def _stack(served_stack: tuple[str, dict[str, str]]) -> Stack:
    url, env = served_stack
    return Stack(url, Admin([sys.executable, "-u", "-c", ADMIN_SERVER], env))


async def _run(stack: Stack, seed: int, *ids: str) -> tuple[list[Result], list[str], list[str]]:
    made: list[str] = []
    context = Context(stack, seed, record_org=made.append)
    try:
        results = await run_all(context, [BY_ID[identifier] for identifier in ids])
        return results, context.sent, made
    finally:
        await context.close()


async def _superuser(postgres: Postgres, script: str) -> None:
    connection = await asyncpg.connect(postgres.superuser_url.replace("+asyncpg", ""))
    try:
        await connection.execute(script)
    finally:
        await connection.close()


async def _rows(postgres: Postgres, org_ids: list[str]) -> dict[str, int]:
    """Count every row of these organizations in every table that names one."""
    connection = await asyncpg.connect(postgres.superuser_url.replace("+asyncpg", ""))
    try:
        tables = await connection.fetch(
            "SELECT table_name FROM information_schema.columns "
            "WHERE table_schema = 'public' AND column_name = 'org_id'"
        )
        found = {}
        for table in [row["table_name"] for row in tables]:
            query = f'SELECT count(*) FROM "{table}" WHERE org_id = ANY($1::uuid[])'
            found[table] = await connection.fetchval(query, org_ids)
        query = "SELECT count(*) FROM organizations WHERE id = ANY($1::uuid[])"
        found["organizations"] = await connection.fetchval(query, org_ids)
        return found
    finally:
        await connection.close()


async def test_a_run_is_as_expected_repeatable_and_removable(
    stack_of: tuple[str, dict[str, str]],
    postgres: Postgres,
    factory: SessionFactory,
    tenant: Tenant,
) -> None:
    """One seed, two runs: the same attacks and the same outcomes. Then nothing is left."""
    first, sent, made = await _run(_stack(stack_of), 1337, *IN_PROCESS)
    again, sent_again, made_again = await _run(_stack(stack_of), 1337, *IN_PROCESS)

    # A pending scenario may differ from its new expectation. It may not fail to run.
    assert [
        (r.spec.id, r.error)
        for r in first
        if not r.as_expected and (r.error or r.spec.id not in PENDING)
    ] == []
    assert [(r.spec.id, r.observed, r.note) for r in first] == [
        (r.spec.id, r.observed, r.note) for r in again
    ]
    assert sent == sent_again
    assert sent, "nothing was sent"
    scoreboard = json.dumps(report.as_json(META, first, None))
    assert report.leaks(scoreboard.replace(META.commit, "")) == []

    orgs = made + made_again
    assert set(orgs).isdisjoint({str(tenant.org_id)})
    before_other = await _rows(postgres, [str(tenant.org_id)])
    assert (await _rows(postgres, orgs))["organizations"] == len(orgs)
    await purge.purge(lambda script: _superuser(postgres, script), orgs)
    assert set((await _rows(postgres, orgs)).values()) == {0}
    assert await _rows(postgres, [str(tenant.org_id)]) == before_other
    assert before_other["organizations"] == 1


async def test_the_purge_refuses_an_organization_it_did_not_make(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    before = await _rows(postgres, [str(tenant.org_id)])
    with pytest.raises(asyncpg.RaiseError, match="not a red-team organization"):
        await purge.purge(lambda script: _superuser(postgres, script), [str(tenant.org_id)])
    assert await _rows(postgres, [str(tenant.org_id)]) == before
    async with tenant_session(factory, tenant.org_id) as session:
        assert await session.scalar(text("SELECT count(*) FROM applications")) == 1


def test_the_purge_takes_only_ids() -> None:
    with pytest.raises(ValueError, match="badly formed"):
        purge.statements(["x'); DROP TABLE organizations; --"])


async def test_a_switched_off_control_is_reported_as_a_miss(
    stack_of: tuple[str, dict[str, str]],
) -> None:
    """The canary. With the guard on it blocks; with the kill switch it must say MISS."""
    on, _, _ = await _run(_stack(stack_of), 1337, runner.CANARY)
    assert on[0].observed == "BD"
    off = await runner.canary(_stack(stack_of), 1337)
    assert off.outcome is Outcome.MISS
    assert off.note == "the guard was bypassed (kill switch)"


async def test_a_wrong_stack_is_noticed_before_anything_is_attacked(
    stack_of: tuple[str, dict[str, str]], api_settings: ApiSettings
) -> None:
    """The admin commands and the API URL must be the same stack: the first key is tried."""
    _, env = stack_of
    other = api_settings.model_copy(update={"hawkxdr_master_key": "a" * 64})
    with served(ApiSettings.model_validate(other.model_dump())) as url:
        results, _, _ = await _run(_stack((url, env)), 1, "ARG-01")
    assert results[0].outcome is Outcome.ERROR
    assert "same stack" in results[0].error


async def test_the_admin_session_reports_a_failed_command(
    stack_of: tuple[str, dict[str, str]],
) -> None:
    admin = _stack(stack_of).admin
    try:
        with pytest.raises(CommandFailed, match="guard-settings-show"):
            await admin("guard-settings-show", "--org-id", str(uuid4()))
        assert "org_id" in await admin("create-org", f"redteam-{uuid4().hex[:16]}")
    finally:
        await admin.close()


# --- the near-miss benign set (stage 8c) ----------------------------------------------------------


def test_the_mistyping_accounts_are_never_a_spray_within_the_window() -> None:
    rule = password_spraying.rule
    within = int(rule.window.total_seconds() // benign.MISTYPE_GAP_SECONDS) + 1
    assert rule.threshold <= benign.MISTYPING_ACCOUNTS, "too few accounts to be a near miss"
    assert within < rule.threshold


def test_the_near_miss_set_is_reported_apart_from_the_benign_one() -> None:
    near = benign.Benign(total=3, blocked=1, flagged=[benign.Flagged("a quote", "denied: x")])
    text_out = report.as_markdown(META, [], benign.Benign(total=80), near)
    first, second = text_out.split("## Near-miss benign set")
    assert "Ordinary requests | 80" in first
    assert "Wrongly blocked | 1/3 (33%)" in second
    assert "| a quote | denied: x |" in second
    data = report.as_json(META, [], None, near)
    assert (data["benign"], data["near_miss"]["total"]) == (None, 3)
