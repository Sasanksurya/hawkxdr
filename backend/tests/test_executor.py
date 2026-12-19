"""Stage 6b: executing an approval, verifying it at the enforcement point, and the threats."""

import asyncio
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
import uvicorn
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import IntegrityError

from hawkxdr.alerts.sender import Sender
from hawkxdr.alerts.ssrf import Transport
from hawkxdr.alerts.webhook_signing import SIGNATURE_HEADER
from hawkxdr.api import __main__ as api_main
from hawkxdr.approvals import operators, records, service
from hawkxdr.approvals.errors import ApprovalRefused
from hawkxdr.approvals.operators import Role, VerifiedOperator
from hawkxdr.core import actors
from hawkxdr.core.crypto import SecretBox
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import (
    AgentToken,
    Approval,
    ApprovalRecord,
    Execution,
    IncidentRecord,
    McpToolChange,
)
from hawkxdr.core.db.session import tenant_session
from hawkxdr.core.settings import ApiSettings
from hawkxdr.executor import alert as executor_alert
from hawkxdr.executor import apply, verify
from hawkxdr.executor.service import Executor, status
from hawkxdr.executor.verify import LiveEnforcement
from hawkxdr.guard.base import Enforcement
from hawkxdr.guard.opa import OpaPolicyEngine
from hawkxdr.guard.service import CheckInput, Guard
from hawkxdr.guard.settings import CachedTenantSettings
from hawkxdr.investigator import actions
from hawkxdr.investigator.actions import Plan, Target, TargetKind
from hawkxdr.investigator.schema import Action
from hawkxdr.mcp_gateway import registry as mcp_registry
from hawkxdr.mcp_gateway import tokens as agent_tokens
from hawkxdr.mcp_gateway.decision import decide
from hawkxdr.tenants import guard_settings
from hawkxdr.tenants import service as tenants
from tests.alerts_support import add_destination, receiver
from tests.conftest import MASTER_KEY, Tenant, client_for
from tests.mcp_support import free_port
from tests.test_approvals import (
    CANARY,
    HASHER,
    active_ids,
    approval_state,
    approve,
    auth,
    make_investigation,
    make_operator,
    refused_code,
)
from tests.test_guard import body_of, check, with_guard_key, with_settings
from tests.test_investigator import add_token, add_tool, make_incident

SECRET_NAME = "canary-name-7f3a9c"


@pytest.fixture(autouse=True)
async def clean_counters(redis_url: str) -> AsyncIterator[None]:
    """Rate-limit counters live in the shared Redis: start and end each test with none."""
    import redis.asyncio as aioredis

    client = aioredis.Redis.from_url(redis_url)
    for phase in ("before", "after"):
        for key in await client.keys("hawkxdr:rl:operator*"):
            await client.delete(key)
        if phase == "before":
            yield
    await client.aclose()


# --- the rig: an executor over real Postgres, a real OPA and real destinations ---------------


def fast(settings: ApiSettings, **changes: Any) -> ApiSettings:
    """Return settings with a short guard cache, so the verify wait is half a second."""
    values: dict[str, Any] = {
        "guard_settings_cache_seconds": 0.3,
        "executor_verify_margin_seconds": 0.2,
        "executor_verify_max_wait_seconds": 2.0,
        "executor_alert_attempts": 2,
        "executor_alert_retry_seconds": 0.05,
        "alerts_allow_insecure_destinations": True,
    }
    return with_settings(settings, **(values | changes))


@dataclass
class Scripted:
    """An enforcement port with scripted answers, and a record of what it was asked."""

    code: str | dict[UUID, str] = "ok"
    raises: bool = False
    calls: list[tuple[str, UUID]] = field(default_factory=list)

    def _answer(self, name: str, target: UUID) -> str:
        self.calls.append((name, target))
        if self.raises:
            raise RuntimeError("probe broke")
        return self.code if isinstance(self.code, str) else self.code.get(target, "ok")

    async def agent_token(self, org_id: UUID, token_id: UUID) -> str:
        return self._answer("agent_token", token_id)

    async def mcp_tool(self, org_id: UUID, tool_id: UUID) -> str:
        return self._answer("mcp_tool", tool_id)

    async def api_key(self, org_id: UUID, key_id: UUID) -> str:
        return self._answer("api_key", key_id)

    async def guard(self, org_id: UUID) -> str:
        return self._answer("guard", org_id)


async def no_sleep(_: float) -> None:
    return None


@dataclass
class Rig:  # noqa: D101
    executor: Executor
    guard: Guard
    settings: ApiSettings
    factory: SessionFactory


@pytest.fixture
async def rigs(
    api_settings: ApiSettings, factory: SessionFactory
) -> AsyncIterator[Callable[..., Rig]]:
    made: list[Guard] = []

    def build(
        enforcing: verify.Enforcing | None = None,
        sleep: Callable[[float], Awaitable[None]] | None = None,
        **changes: Any,
    ) -> Rig:
        settings = fast(api_settings, **changes)
        guard = Guard(
            OpaPolicyEngine(str(settings.opa_url), settings.opa_timeout_seconds),
            CachedTenantSettings(
                lambda org_id: guard_settings.load(factory, org_id),
                settings.guard_settings_cache_seconds,
            ),
            factory,
            settings.guard_max_content_bytes,
        )
        made.append(guard)
        transport = Transport(
            allow_insecure=True,
            connect_timeout=1,
            total_timeout=2,
            max_response_bytes=64,
            slack_hosts=frozenset({"127.0.0.1"}),
        )
        executor = Executor(
            settings,
            factory,
            HASHER,
            enforcing or LiveEnforcement(factory, guard),
            SecretBox(bytes.fromhex(MASTER_KEY), 1),
            Sender(transport),
            sleep or asyncio.sleep,
        )
        return Rig(executor, guard, settings, factory)

    yield build
    for guard in made:
        await guard.close()


@pytest.fixture
async def rig(rigs: Callable[..., Rig]) -> Rig:
    return rigs()


# --- cases: one approved action of each kind ---------------------------------------------------


@dataclass
class Case:  # noqa: D101
    action: Action
    investigation_id: UUID
    approved: service.Approved
    approver: VerifiedOperator
    ids: list[UUID]
    """Agent tokens, or the tool or key, or the organization."""
    raw: str | None = None
    """A raw credential the executor never sees: an agent token or an API key."""


async def case_revoke(factory: SessionFactory, tenant: Tenant, approver: VerifiedOperator) -> Case:
    """Two tokens, one of them with a raw value the gateway can be asked about."""
    incident_id, _ = await make_incident(factory, tenant)
    raw, prefix, digest = agent_tokens.generate_token(tenant.org_id)
    known = uuid4()
    async with tenant_session(factory, tenant.org_id) as session:
        session.add(
            AgentToken(
                id=known,
                org_id=tenant.org_id,
                app_id=tenant.app_id,
                token_prefix=prefix,
                token_hash=digest,
                tools=["a__b"],
                expires_at=datetime.now(UTC) + timedelta(hours=1),
                created_by="test",
            )
        )
    other = await add_token(factory, tenant)
    investigation_id = await make_investigation(
        factory,
        tenant,
        incident_id,
        Action.REVOKE_AGENT_TOKENS,
        Target(TargetKind.APP_TOKENS, tenant.app_id),
    )
    approved = await approve(factory, approver, investigation_id)
    ids = [known, other]
    # The seeded token of the tenant is in the set too: the snapshot holds every active one.
    return Case(Action.REVOKE_AGENT_TOKENS, investigation_id, approved, approver, ids, raw)


async def case_block(factory: SessionFactory, tenant: Tenant, approver: VerifiedOperator) -> Case:
    server, tool = f"srv{uuid4().hex[:6]}", "tool"
    tool_id = await add_tool(factory, tenant, server, tool)
    incident_id, _ = await make_incident(
        factory,
        tenant,
        rows=(("gateway_denial", {"server": server, "tool": tool, "reason": "upstream_changed"}),),
    )
    investigation_id = await make_investigation(
        factory, tenant, incident_id, Action.BLOCK_MCP_TOOL, Target(TargetKind.MCP_TOOL, tool_id)
    )
    approved = await approve(factory, approver, investigation_id)
    return Case(Action.BLOCK_MCP_TOOL, investigation_id, approved, approver, [tool_id])


async def case_key(factory: SessionFactory, tenant: Tenant, approver: VerifiedOperator) -> Case:
    key = await tenants.issue_api_key(
        factory, tenant.org_id, tenant.app_id, "victim", ["events:write"]
    )
    incident_id, _ = await make_incident(factory, tenant)
    investigation_id = await make_investigation(
        factory, tenant, incident_id, Action.DISABLE_API_KEY, None, needs_human=True
    )
    approved = await approve(factory, approver, investigation_id, target_id=key.key_id)
    return Case(Action.DISABLE_API_KEY, investigation_id, approved, approver, [key.key_id], key.raw)


async def case_guard(
    factory: SessionFactory, tenant: Tenant, approver: VerifiedOperator, **settings: Any
) -> Case:
    await guard_settings.change(
        factory, tenant.org_id, "t", enforcement=Enforcement.ALERT_ONLY, **settings
    )
    incident_id, _ = await make_incident(factory, tenant)
    investigation_id = await make_investigation(
        factory,
        tenant,
        incident_id,
        Action.ENABLE_GUARD_BLOCK_MODE,
        Target(TargetKind.ORG, tenant.org_id),
    )
    approved = await approve(factory, approver, investigation_id)
    return Case(
        Action.ENABLE_GUARD_BLOCK_MODE, investigation_id, approved, approver, [tenant.org_id]
    )


BUILDERS = {
    "revoke_agent_tokens": case_revoke,
    "block_mcp_tool": case_block,
    "disable_api_key": case_key,
    "enable_guard_block_mode": case_guard,
}


async def run(rig: Rig, operator: VerifiedOperator, case: Case) -> dict[str, Any]:
    return await rig.executor.execute(operator, case.approved.approval_id, case.approved.token)


async def table(factory: SessionFactory, tenant: Tenant, name: str) -> list[str]:
    """Return every visible row of ``name`` as JSON text, in a stable order."""
    async with tenant_session(factory, tenant.org_id) as session:
        return list(
            await session.scalars(
                text(f"SELECT row_to_json(t)::text AS j FROM {name} t ORDER BY j")
            )
        )


async def kinds(factory: SessionFactory, tenant: Tenant, approval_id: UUID) -> list[str]:
    async with tenant_session(factory, tenant.org_id) as session:
        return list(
            await session.scalars(
                select(ApprovalRecord.kind)
                .where(ApprovalRecord.approval_id == approval_id)
                .order_by(ApprovalRecord.seq)
            )
        )


async def executions_of(factory: SessionFactory, tenant: Tenant, case: "Case") -> int:
    """Count executions of one approval (the seeded tenant has an execution of its own)."""
    return await count(
        factory,
        tenant,
        f"SELECT count(*) FROM executions WHERE approval_id = '{case.approved.approval_id}'",
    )


async def count(factory: SessionFactory, tenant: Tenant, query: str) -> int:
    async with tenant_session(factory, tenant.org_id) as session:
        return int(await session.scalar(text(query)) or 0)


# --- 0: the proxy-header fix -----------------------------------------------------------------


def test_the_server_options_do_not_trust_forwarded_headers(api_settings: ApiSettings) -> None:
    options = api_main.server_options(api_settings)
    assert options["proxy_headers"] is False
    assert options["factory"] is True
    assert options["app"] == "hawkxdr.api.app:create_app"


def test_main_passes_those_options_to_uvicorn(
    api_settings: ApiSettings, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}
    monkeypatch.setattr(api_main, "ApiSettings", lambda: api_settings)
    monkeypatch.setattr(api_main, "configure_logging", lambda level: None)
    monkeypatch.setattr(uvicorn, "run", lambda **kwargs: seen.update(kwargs))
    api_main.main()
    assert seen["proxy_headers"] is False


async def peer_seen_by_a_real_server(proxy_headers: bool) -> str:
    """Start uvicorn on loopback and return the peer address its app sees for a forwarded call."""
    seen: list[str] = []

    async def app(scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return
        seen.append(scope["client"][0])
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    port = free_port()
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_level="error",
            proxy_headers=proxy_headers,
            forwarded_allow_ips="127.0.0.1",  # uvicorn's own default: trust loopback
        )
    )
    task = asyncio.create_task(server.serve())
    try:
        for _ in range(100):
            if server.started:
                break
            await asyncio.sleep(0.05)
        async with httpx.AsyncClient() as client:
            await client.get(f"http://127.0.0.1:{port}/", headers={"X-Forwarded-For": "10.9.8.7"})
    finally:
        server.should_exit = True
        await task
    return seen[0]


async def test_a_real_server_with_our_options_keeps_the_direct_peer(
    api_settings: ApiSettings,
) -> None:
    ours = api_main.server_options(api_settings)["proxy_headers"]
    assert await peer_seen_by_a_real_server(ours) == "127.0.0.1"
    # The contrast: uvicorn's default would let a loopback caller choose its address.
    assert await peer_seen_by_a_real_server(True) == "10.9.8.7"


# --- the settings -----------------------------------------------------------------------------


def test_verify_must_wait_at_least_as_long_as_the_guard_cache(api_settings: ApiSettings) -> None:
    with pytest.raises(ValueError, match="EXECUTOR_VERIFY_MAX_WAIT_SECONDS"):
        with_settings(
            api_settings,
            guard_settings_cache_seconds=10,
            executor_verify_margin_seconds=1,
            executor_verify_max_wait_seconds=5,
        )
    ok = with_settings(
        api_settings,
        guard_settings_cache_seconds=10,
        executor_verify_margin_seconds=1,
        executor_verify_max_wait_seconds=11,
    )
    assert verify.wait_seconds(Action.ENABLE_GUARD_BLOCK_MODE, ok, ok) == 11
    # Paths with no cache do not wait at all.
    for action in (Action.REVOKE_AGENT_TOKENS, Action.BLOCK_MCP_TOOL, Action.DISABLE_API_KEY):
        assert verify.wait_seconds(action, ok, ok) == 0
        assert verify.cache_ttl_seconds(action, ok) == 0
    assert ApiSettings.model_fields["executor_require_different_operator"].default is False


# --- 1, 2: executing, with the existing services -----------------------------------------------


@pytest.mark.parametrize("name", list(BUILDERS))
async def test_each_action_is_performed_recorded_and_verified(
    rig: Rig, factory: SessionFactory, tenant: Tenant, name: str
) -> None:
    approver, _ = await make_operator(factory, tenant)
    executing, _ = await make_operator(factory, tenant)
    case = await BUILDERS[name](factory, tenant, approver)
    done = await run(rig, executing, case)
    assert done["replayed"] is False
    assert done["outcome"] == "applied"
    assert done["verify"]["state"] == "verify_passed"
    assert done["alert"]["state"] == "not_needed"
    assert done["executed_by"]["operator_id"] == str(executing.operator_id)
    assert done["will_change"] == actions.change_description(case.action)
    assert await approval_state(factory, tenant, case.approved.approval_id) == "consumed"
    assert await kinds(factory, tenant, case.approved.approval_id) == [
        "approved",
        "consumed",
        "executed",
        "verify_passed",
    ]
    async with tenant_session(factory, tenant.org_id) as session:
        executed = await session.scalar(
            select(ApprovalRecord).where(
                ApprovalRecord.approval_id == case.approved.approval_id,
                ApprovalRecord.kind == "executed",
            )
        )
    assert executed is not None
    assert executed.operator_id == executing.operator_id  # verified, not typed
    assert executed.operator_name == executing.name
    assert executed.detail is not None
    assert executed.detail["will_change"] == actions.change_description(case.action)
    assert executed.detail["plan"] == "apply"
    # The state really changed, through the existing service's own tables.
    if name == "revoke_agent_tokens":
        assert not set(map(str, case.ids)) & set(await active_ids(factory, tenant))
        assert done["result"]["revoked"] >= 2
    elif name == "block_mcp_tool":
        async with tenant_session(factory, tenant.org_id) as session:
            change = await session.scalar(
                select(McpToolChange).where(McpToolChange.tool_id == case.ids[0])
            )
        assert change is not None
        assert change.new_status == "blocked"
        assert str(executing.operator_id) in change.actor  # the verified operator is the actor
    elif name == "disable_api_key":
        assert await tenants.verify_api_key(factory, case.raw or "") is None
    else:
        current = await guard_settings.load(factory, tenant.org_id)
        assert (current.enforcement, current.dry_run, current.kill_switch) == (
            Enforcement.BLOCK,
            False,
            False,
        )
        async with tenant_session(factory, tenant.org_id) as session:
            actor = await session.scalar(
                text("SELECT actor FROM guard_settings_changes ORDER BY created_at DESC LIMIT 1")
            )
        assert str(executing.operator_id) in (actor or "")


async def test_guard_execution_sets_enforcement_and_dry_run_and_leaves_the_rest(
    rig: Rig, factory: SessionFactory, tenant: Tenant
) -> None:
    approver, _ = await make_operator(factory, tenant)
    await guard_settings.change(factory, tenant.org_id, "t", dry_run=True, kill_switch=True)
    case = await case_guard(factory, tenant, approver)
    shown = await service.show(factory, tenant.org_id, case.investigation_id)
    # The approver is told exactly what will change, and what will not.
    assert shown["will_change"] == {
        "table": "tenant_guard_settings",
        "sets": {"enforcement": "block", "dry_run": False},
        "untouched": ["kill_switch", "fail_mode"],
    }
    done = await run(rig, approver, case)
    after = await guard_settings.load(factory, tenant.org_id)
    assert (after.enforcement, after.dry_run) == (Enforcement.BLOCK, False)
    assert after.kill_switch is True  # untouched
    assert done["result"]["changed_fields"] == ["dry_run", "enforcement"]
    # With the kill switch on the guard does not run, so verification honestly fails.
    assert done["verify"]["state"] == "verify_failed"
    assert done["verify"]["outcome"] == "kill_switch_on"


# --- 3: idempotence and no-ops ---------------------------------------------------------------


@pytest.mark.parametrize("name", list(BUILDERS))
async def test_a_second_execute_returns_the_first_and_does_nothing_else(
    rig: Rig, factory: SessionFactory, tenant: Tenant, name: str
) -> None:
    approver, _ = await make_operator(factory, tenant)
    case = await BUILDERS[name](factory, tenant, approver)
    first = await run(rig, approver, case)
    before = {
        name_: await table(factory, tenant, name_)
        for name_ in ("agent_tokens", "mcp_tools", "mcp_tool_changes", "api_keys")
    }
    changes = await table(factory, tenant, "guard_settings_changes")
    again = await run(rig, approver, case)
    assert again["replayed"] is True
    assert {k: v for k, v in again.items() if k != "replayed"} == {
        k: v for k, v in first.items() if k != "replayed"
    }
    after = {name_: await table(factory, tenant, name_) for name_ in before}
    assert after == before
    assert await table(factory, tenant, "guard_settings_changes") == changes
    assert await kinds(factory, tenant, case.approved.approval_id) == [
        "approved",
        "consumed",
        "executed",
        "verify_passed",
    ]
    async with tenant_session(factory, tenant.org_id) as session:
        second = Execution(
            org_id=tenant.org_id,
            approval_id=case.approved.approval_id,
            investigation_id=case.investigation_id,
            incident_id=await _incident_of(factory, tenant, case),
            action=case.action.value,
            target_kind=case.approved.target.kind.value,
            target_id=case.approved.target.id,
            outcome="applied",
            approved_snapshot_sha256="0" * 64,
            executed_snapshot_sha256="0" * 64,
            result={},
            operator_id=approver.operator_id,
        )
        session.add(second)
        with pytest.raises(IntegrityError):
            await session.flush()  # one execution per approval, by the database itself


async def reach_goal(factory: SessionFactory, tenant: Tenant, case: Case) -> None:
    """Make the action's goal true by another route, after the approval."""
    if case.action is Action.REVOKE_AGENT_TOKENS:
        async with tenant_session(factory, tenant.org_id) as session:
            await session.execute(
                text(
                    "UPDATE agent_tokens SET revoked_at = now()"
                    ", revoked_by = 'cli:test (self-declared)' WHERE app_id = :a"
                ),
                {"a": tenant.app_id},
            )
    elif case.action is Action.BLOCK_MCP_TOOL:
        await mcp_registry.block(factory, tenant.org_id, case.ids[0], "someone")
    elif case.action is Action.DISABLE_API_KEY:
        await tenants.revoke_api_key(factory, tenant.org_id, case.ids[0], "t")
    else:
        await guard_settings.change(
            factory, tenant.org_id, "someone", enforcement=Enforcement.BLOCK, dry_run=False
        )


TARGET_TABLES = {
    "revoke_agent_tokens": ("agent_tokens",),
    "block_mcp_tool": ("mcp_tools", "mcp_tool_changes"),
    "disable_api_key": ("api_keys",),
    "enable_guard_block_mode": ("tenant_guard_settings", "guard_settings_changes"),
}


@pytest.mark.parametrize("name", list(BUILDERS))
async def test_an_already_reached_goal_is_a_recorded_no_op_that_writes_nothing_to_the_target(
    rig: Rig, factory: SessionFactory, tenant: Tenant, name: str
) -> None:
    approver, _ = await make_operator(factory, tenant)
    case = await BUILDERS[name](factory, tenant, approver)
    await reach_goal(factory, tenant, case)
    before = {t: await table(factory, tenant, t) for t in TARGET_TABLES[name]}
    done = await run(rig, approver, case)
    assert done["outcome"] == "noop_already_reached"
    assert done["verify"]["state"] == "verify_passed"  # the goal does hold where it is enforced
    # Nothing at all was written to the target's tables (including their change records).
    assert {t: await table(factory, tenant, t) for t in TARGET_TABLES[name]} == before
    # The approval is spent, and the no-op is on the record with both snapshot hashes.
    assert await approval_state(factory, tenant, case.approved.approval_id) == "consumed"
    assert await kinds(factory, tenant, case.approved.approval_id) == [
        "approved",
        "consumed",
        "executed",
        "verify_passed",
    ]
    assert done["approved_snapshot_sha256"] != done["executed_snapshot_sha256"]
    assert done["result"] == {"changed": 0}
    # And it is single use like any other.
    assert (await run(rig, approver, case))["replayed"] is True


def test_the_no_op_rule_is_one_pure_function() -> None:
    sha = "a" * 64
    other = "b" * 64
    approved = {"kind": "app_tokens", "id": "x", "token_ids": ["1", "2"]}
    cases: list[tuple[Action, dict[str, Any], dict[str, object], Plan]] = [
        (Action.REVOKE_AGENT_TOKENS, approved, {**approved, "token_ids": []}, Plan.NOOP),
        # A token issued after approval is not part of the set, so it does not matter.
        (Action.REVOKE_AGENT_TOKENS, approved, {**approved, "token_ids": ["3"]}, Plan.NOOP),
        # Part of the set still active, part gone: a person must look again.
        (Action.REVOKE_AGENT_TOKENS, approved, {**approved, "token_ids": ["2"]}, Plan.CHANGED),
        (Action.REVOKE_AGENT_TOKENS, approved, {**approved, "token_ids": ["1", "2"]}, Plan.APPLY),
        (Action.BLOCK_MCP_TOOL, {}, {"tool": ["blocked", "d", "s"]}, Plan.NOOP),
        (Action.BLOCK_MCP_TOOL, {}, {"tool": ["approved", "d", "s"]}, Plan.CHANGED),
        (Action.BLOCK_MCP_TOOL, {}, {"tool": None}, Plan.CHANGED),
        (Action.DISABLE_API_KEY, {}, {"active": False}, Plan.NOOP),
        (Action.ENABLE_GUARD_BLOCK_MODE, {}, {"guard": ["block", False]}, Plan.NOOP),
        (Action.ENABLE_GUARD_BLOCK_MODE, {}, {"guard": ["block", True]}, Plan.CHANGED),
        (Action.ENABLE_GUARD_BLOCK_MODE, {}, {"guard": None}, Plan.CHANGED),
    ]
    for action, was, now, expected in cases:
        same = sha if expected is Plan.APPLY else other
        assert actions.execution_plan(action, was, sha, now, same) is expected, (action, now)
    # Equal hashes always apply when the goal is not reached.
    assert (
        actions.execution_plan(Action.DISABLE_API_KEY, {}, sha, {"active": True}, sha) is Plan.APPLY
    )


# --- the snapshot, staleness and the approval's own state: refused without burning ------------


async def test_a_changed_target_is_refused_without_burning_the_approval(
    rig: Rig, factory: SessionFactory, tenant: Tenant
) -> None:
    approver, _ = await make_operator(factory, tenant)
    case = await case_revoke(factory, tenant, approver)
    await add_token(factory, tenant)  # the active set is no longer the approved one
    assert await refused_code(run(rig, approver, case)) == "target_changed"
    assert await approval_state(factory, tenant, case.approved.approval_id) == "active"
    assert await kinds(factory, tenant, case.approved.approval_id) == ["approved"]
    assert set(map(str, case.ids)) <= set(await active_ids(factory, tenant))
    assert await executions_of(factory, tenant, case) == 0


async def test_a_token_revoked_after_approval_needs_a_new_approval(
    rig: Rig, factory: SessionFactory, tenant: Tenant
) -> None:
    approver, _ = await make_operator(factory, tenant)
    case = await case_revoke(factory, tenant, approver)
    await agent_tokens.revoke(factory, tenant.org_id, case.ids[1], "someone")
    assert await refused_code(run(rig, approver, case)) == "target_changed"
    assert await approval_state(factory, tenant, case.approved.approval_id) == "active"
    assert case.ids[0] in {UUID(item) for item in await active_ids(factory, tenant)}


@pytest.mark.parametrize(
    ("change", "code"),
    [("escalate", "stale_severity"), ("resolve", "incident_resolved")],
)
async def test_a_stale_incident_is_refused_without_burning(
    rig: Rig, factory: SessionFactory, tenant: Tenant, change: str, code: str
) -> None:
    approver, _ = await make_operator(factory, tenant)
    case = await case_revoke(factory, tenant, approver)
    async with tenant_session(factory, tenant.org_id) as session:
        if change == "escalate":
            await session.execute(
                update(IncidentRecord)
                .where(IncidentRecord.id == await _incident_of(factory, tenant, case))
                .values(severity="critical")
            )
        else:
            await session.execute(
                update(IncidentRecord)
                .where(IncidentRecord.id == await _incident_of(factory, tenant, case))
                .values(status="resolved")
            )
    assert await refused_code(run(rig, approver, case)) == code
    assert await approval_state(factory, tenant, case.approved.approval_id) == "active"
    assert await executions_of(factory, tenant, case) == 0
    assert set(map(str, case.ids)) <= set(await active_ids(factory, tenant))


async def _incident_of(factory: SessionFactory, tenant: Tenant, case: Case) -> UUID:
    async with tenant_session(factory, tenant.org_id) as session:
        found = await session.scalar(
            select(Approval.incident_id).where(Approval.id == case.approved.approval_id)
        )
    assert found is not None
    return found


async def test_an_expired_denied_or_wrong_token_is_refused_and_uniform(
    rig: Rig, factory: SessionFactory, tenant: Tenant
) -> None:
    approver, _ = await make_operator(factory, tenant)
    expired = await case_revoke(factory, tenant, approver)
    async with tenant_session(factory, tenant.org_id) as session:
        await session.execute(
            text("UPDATE approvals SET state = 'revoked' WHERE id = :i"),
            {"i": expired.approved.approval_id},
        )
    assert await refused_code(run(rig, approver, expired)) == "refused"
    other = await case_revoke(factory, tenant, approver)
    # The right approval ID with another approval's token, and the right token on another ID.
    assert (
        await refused_code(
            rig.executor.execute(approver, other.approved.approval_id, expired.approved.token)
        )
        == "refused"
    )
    assert (
        await refused_code(
            rig.executor.execute(approver, expired.approved.approval_id, other.approved.token)
        )
        == "refused"
    )
    assert await refused_code(rig.executor.execute(approver, uuid4(), "hxp_nonsense")) == "refused"
    assert await approval_state(factory, tenant, other.approved.approval_id) == "active"


async def test_a_short_lived_approval_expires_by_the_database_clock(
    rig: Rig, factory: SessionFactory, tenant: Tenant
) -> None:
    approver, _ = await make_operator(factory, tenant)
    incident_id, _ = await make_incident(factory, tenant)
    await add_token(factory, tenant)
    investigation_id = await make_investigation(
        factory,
        tenant,
        incident_id,
        Action.REVOKE_AGENT_TOKENS,
        Target(TargetKind.APP_TOKENS, tenant.app_id),
    )
    approved = await approve(factory, approver, investigation_id, ttl=1)
    await asyncio.sleep(1.4)
    case = Case(Action.REVOKE_AGENT_TOKENS, investigation_id, approved, approver, [])
    assert await refused_code(run(rig, approver, case)) == "refused"
    assert await approval_state(factory, tenant, approved.approval_id) == "active"


async def test_the_executor_may_be_required_to_differ_from_the_approver(
    rigs: Callable[..., Rig], factory: SessionFactory, tenant: Tenant
) -> None:
    strict = rigs(executor_require_different_operator=True)
    approver, _ = await make_operator(factory, tenant)
    second, _ = await make_operator(factory, tenant)
    case = await case_revoke(factory, tenant, approver)
    assert await refused_code(run(strict, approver, case)) == "same_operator"
    assert await approval_state(factory, tenant, case.approved.approval_id) == "active"
    assert (await run(strict, second, case))["outcome"] == "applied"
    # Off by default: the approver may execute their own approval.
    lax = rigs()
    again = await case_block(factory, tenant, approver)
    assert (await run(lax, approver, again))["outcome"] == "applied"


# --- who may execute -------------------------------------------------------------------------


async def test_a_viewer_cannot_execute_and_nothing_is_consumed(
    rig: Rig, factory: SessionFactory, tenant: Tenant
) -> None:
    approver, _ = await make_operator(factory, tenant)
    viewer, _ = await make_operator(factory, tenant, Role.VIEWER)
    case = await case_revoke(factory, tenant, approver)
    assert await refused_code(run(rig, viewer, case)) == "forbidden"
    assert await approval_state(factory, tenant, case.approved.approval_id) == "active"
    assert await kinds(factory, tenant, case.approved.approval_id) == ["approved"]


async def test_the_approval_token_alone_is_useless(
    rig: Rig, factory: SessionFactory, tenant: Tenant, other_tenant: Tenant
) -> None:
    approver, _ = await make_operator(factory, tenant)
    gone, _ = await make_operator(factory, tenant)
    cut, _ = await make_operator(factory, tenant)
    stranger, _ = await make_operator(factory, other_tenant)
    case = await case_revoke(factory, tenant, approver)
    await operators.disable(factory, tenant.org_id, gone.operator_id, "t")
    await operators.revoke_token(factory, tenant.org_id, cut.token_id, "t")
    # A disabled operator, a revoked token (both stale identities) and another organization.
    assert await refused_code(run(rig, gone, case)) == "forbidden"
    assert await refused_code(run(rig, cut, case)) == "forbidden"
    assert await refused_code(run(rig, stranger, case)) == "refused"
    assert await approval_state(factory, tenant, case.approved.approval_id) == "active"
    with pytest.raises(ApprovalRefused) as missing:
        await status(factory, other_tenant.org_id, case.approved.approval_id)
    assert missing.value.code == "not_found"


async def test_another_tenant_cannot_execute_or_read_an_execution(
    rig: Rig, factory: SessionFactory, tenant: Tenant, other_tenant: Tenant
) -> None:
    approver, _ = await make_operator(factory, tenant)
    stranger, _ = await make_operator(factory, other_tenant)
    case = await case_block(factory, tenant, approver)
    await run(rig, approver, case)
    assert await refused_code(run(rig, stranger, case)) == "refused"
    assert await refused_code(status(factory, other_tenant.org_id, case.approved.approval_id)) == (
        "not_found"
    )
    async with tenant_session(factory, other_tenant.org_id) as session:
        assert (
            await session.scalar(
                select(func.count())
                .select_from(Execution)
                .where(Execution.approval_id == case.approved.approval_id)
            )
            == 0
        )


# --- atomicity and concurrency ----------------------------------------------------------------


@pytest.mark.parametrize("where", ["apply", "executed_record"])
async def test_a_failure_after_consume_rolls_everything_back(
    rig: Rig, factory: SessionFactory, tenant: Tenant, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    approver, _ = await make_operator(factory, tenant)
    case = await case_revoke(factory, tenant, approver)
    before = {t: await table(factory, tenant, t) for t in ("agent_tokens", "approvals")}
    original = records.append

    async def failing_append(*args: Any, **kwargs: Any) -> UUID:
        if kwargs.get("kind") == "executed":
            raise RuntimeError("forced failure after the action")
        return await original(*args, **kwargs)

    async def failing_apply(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("forced failure after consume")

    with monkeypatch.context() as patched:
        if where == "apply":
            patched.setattr(apply, "apply_action", failing_apply)
        else:
            patched.setattr(records, "append", failing_append)
        with pytest.raises(RuntimeError, match="forced"):
            await run(rig, approver, case)
    # Not burned, not revoked, nothing recorded: as if it had never been tried.
    assert await approval_state(factory, tenant, case.approved.approval_id) == "active"
    assert {t: await table(factory, tenant, t) for t in before} == before
    assert await kinds(factory, tenant, case.approved.approval_id) == ["approved"]
    assert await executions_of(factory, tenant, case) == 0
    # And it still works afterwards: the approval was not spent.
    assert (await run(rig, approver, case))["outcome"] == "applied"


@pytest.mark.parametrize("name", ["revoke_agent_tokens", "block_mcp_tool"])
async def test_twenty_concurrent_executes_give_one_execution(
    rig: Rig, factory: SessionFactory, tenant: Tenant, name: str
) -> None:
    approver, _ = await make_operator(factory, tenant)
    case = await BUILDERS[name](factory, tenant, approver)
    answers = await asyncio.gather(*(run(rig, approver, case) for _ in range(20)))
    assert sorted(a["replayed"] for a in answers) == [False] + [True] * 19
    assert len({a["execution_id"] for a in answers}) == 1
    assert await executions_of(factory, tenant, case) == 1
    assert await kinds(factory, tenant, case.approved.approval_id) == [
        "approved",
        "consumed",
        "executed",
        "verify_passed",
    ]
    if name == "block_mcp_tool":
        # The action itself ran once: one change row, not twenty.
        assert (
            await count(
                factory,
                tenant,
                "SELECT count(*) FROM mcp_tool_changes WHERE kind = 'blocked'"
                f" AND tool_id = '{case.ids[0]}'",
            )
            == 1
        )


async def test_an_execute_waits_for_an_escalation_instead_of_acting_on_old_data(
    rig: Rig, factory: SessionFactory, tenant: Tenant
) -> None:
    approver, _ = await make_operator(factory, tenant)
    case = await case_revoke(factory, tenant, approver)
    incident = await _incident_of(factory, tenant, case)
    holding, release = asyncio.Event(), asyncio.Event()

    async def hold() -> None:
        async with tenant_session(factory, tenant.org_id) as session:
            await session.execute(
                update(IncidentRecord)
                .where(IncidentRecord.id == incident)
                .values(severity="critical")
            )
            holding.set()
            await release.wait()

    holder = asyncio.create_task(hold())
    await holding.wait()
    executing = asyncio.create_task(run(rig, approver, case))
    await asyncio.sleep(0.8)
    assert not executing.done()  # waiting for the incident's lock
    release.set()
    await holder
    with pytest.raises(ApprovalRefused) as caught:
        await executing
    assert caught.value.code == "stale_severity"
    assert set(map(str, case.ids)) <= set(await active_ids(factory, tenant))


# --- 4: verify at the enforcement point -------------------------------------------------------


async def test_the_real_enforcement_points_refuse_after_execution(
    rig: Rig, factory: SessionFactory, tenant: Tenant, api_settings: ApiSettings
) -> None:
    approver, _ = await make_operator(factory, tenant)
    revoke = await case_revoke(factory, tenant, approver)
    assert revoke.raw is not None
    assert await agent_tokens.authenticate(factory, revoke.raw) is not None
    await run(rig, approver, revoke)
    assert await agent_tokens.authenticate(factory, revoke.raw) is None  # the gateway's check

    block = await case_block(factory, tenant, approver)
    await run(rig, approver, block)
    async with tenant_session(factory, tenant.org_id) as session:
        server, tool, app_id = (
            await session.execute(
                text(
                    "SELECT s.name, t.name, s.app_id FROM mcp_tools t"
                    " JOIN mcp_servers s ON s.id = t.server_id WHERE t.id = :t"
                ),
                {"t": block.ids[0]},
            )
        ).one()
        registry = await agent_tokens.load_app_registry(session, tenant.org_id, app_id)
    refused = decide(tenant.org_id, app_id, server, tool, registry)
    assert (refused.allowed, refused.reason.value) == (False, "blocked")

    key = await case_key(factory, tenant, approver)
    assert await tenants.verify_api_key(factory, key.raw or "") is not None
    await run(rig, approver, key)
    assert await tenants.verify_api_key(factory, key.raw or "") is None  # API authentication

    other = await with_guard_key(factory, tenant)
    guard_case = await case_guard(factory, other, approver)
    probe = body_of(verify.PROBE_TEXT)
    # Before: alert only, so the real guard route lets the bad input through (with an alert).
    assert (await check(fast(api_settings), other, probe))["action"] == "alert"
    await run(rig, approver, guard_case)
    # After: a new process (a fresh cache) blocks it through the real guard route.
    assert (await check(fast(api_settings), other, probe))["action"] == "block"


async def test_the_probe_is_blocked_by_the_policy_and_writes_nothing(
    rig: Rig, factory: SessionFactory, tenant: Tenant
) -> None:
    decisions = await count(factory, tenant, "SELECT count(*) FROM guard_decisions")
    outbox = await count(factory, tenant, "SELECT count(*) FROM outbox")
    verdict, outcome = await rig.guard.evaluate(
        tenant.org_id, verify.PROBE_APP, CheckInput(stage="input", content=verify.PROBE_TEXT)
    )
    assert (verdict.action.value, outcome) == ("block", "block")
    assert await count(factory, tenant, "SELECT count(*) FROM guard_decisions") == decisions
    assert await count(factory, tenant, "SELECT count(*) FROM outbox") == outbox
    # `check` still records, as before.
    _, again = await rig.guard.check(
        tenant.org_id, tenant.app_id, CheckInput(stage="input", content=verify.PROBE_TEXT)
    )
    assert again.action.value == "block"
    assert await count(factory, tenant, "SELECT count(*) FROM guard_decisions") == decisions + 1
    assert await count(factory, tenant, "SELECT count(*) FROM outbox") == outbox + 1


async def test_a_stale_cache_can_make_verify_fail_but_never_pass(
    rigs: Callable[..., Rig], factory: SessionFactory, tenant: Tenant, other_tenant: Tenant
) -> None:
    hurried = rigs(
        sleep=no_sleep, guard_settings_cache_seconds=30, executor_verify_max_wait_seconds=60
    )
    approver, _ = await make_operator(factory, tenant)
    case = await case_guard(factory, tenant, approver)
    # The process has the old settings cached (as the gateway could have).
    await hurried.guard.evaluate(
        tenant.org_id, verify.PROBE_APP, CheckInput(stage="input", content="hello")
    )
    done = await run(hurried, approver, case)
    # The row says block, the enforcement point (still on the cache) does not: not a pass.
    assert done["verify"]["state"] == "verify_failed"
    assert done["verify"]["outcome"] == "not_enforcing"
    assert done["verify"]["detail"]["waited_ms"] == 30_200  # it would have waited this long
    # With the wait honoured, a cache that has expired by then gives the true answer.
    patient = rigs()
    stranger, _ = await make_operator(factory, other_tenant)
    case_two = await case_guard(factory, other_tenant, stranger)
    await patient.guard.evaluate(
        other_tenant.org_id, verify.PROBE_APP, CheckInput(stage="input", content="hello")
    )
    waited = await run(patient, stranger, case_two)
    assert waited["verify"]["state"] == "verify_passed"
    assert waited["verify"]["detail"]["waited_ms"] == 500
    assert waited["verify"]["detail"]["cache_ttl_ms"] == 300


async def test_verify_failure_is_recorded_alerted_and_never_reruns_the_action(
    rigs: Callable[..., Rig], factory: SessionFactory, tenant: Tenant
) -> None:
    scripted = Scripted("still_active")
    failing = rigs(scripted)
    approver, _ = await make_operator(factory, tenant)
    case = await case_block(factory, tenant, approver)
    with receiver() as hook, receiver() as slack, receiver() as down:
        await add_destination(factory, tenant, hook.url)
        await add_destination(factory, tenant, slack.url, kind="slack")
        down.script = lambda _n, _r: (500, {})  # a destination that never accepts
        await add_destination(factory, tenant, down.url)
        done = await run(failing, approver, case)
        assert done["verify"]["state"] == "verify_failed"
        assert done["verify"]["outcome"] == "still_active"
        assert done["alert"]["state"] == "alert_sent"  # at least one destination took it
        assert done["alert"]["detail"] == {"destinations": 3, "sent": 2}
        assert len(hook.requests) == 1
        assert len(slack.requests) == 1
        assert len(down.requests) == 2  # the configured attempts, then it gave up on that one
        body = hook.requests[0].json()
        assert body["type"] == "execution.verify_failed"
        assert body["execution"]["failed_checks"] == ["still_active"]
        assert body["execution"]["target"] == {"kind": "mcp_tool", "id": str(case.ids[0])}
        assert body["delivery_id"] == done["execution_id"]
        assert SIGNATURE_HEADER.lower() in hook.requests[0].headers  # signed like any alert
        # Run it again, as a client that missed the answer would: nothing is run or sent twice.
        changes = await table(factory, tenant, "mcp_tool_changes")
        again = await run(failing, approver, case)
        assert again["replayed"] is True
        assert (len(hook.requests), len(slack.requests)) == (1, 1)
        assert await table(factory, tenant, "mcp_tool_changes") == changes
    assert await kinds(factory, tenant, case.approved.approval_id) == [
        "approved",
        "consumed",
        "executed",
        "verify_failed",
        "alert_sent",
    ]
    assert await executions_of(factory, tenant, case) == 1


async def test_with_no_destination_the_alert_failure_is_recorded(
    rigs: Callable[..., Rig], factory: SessionFactory, tenant: Tenant
) -> None:
    approver, _ = await make_operator(factory, tenant)
    case = await case_block(factory, tenant, approver)
    done = await run(rigs(Scripted("not_blocked")), approver, case)
    assert done["verify"]["state"] == "verify_failed"
    assert (done["alert"]["state"], done["alert"]["outcome"]) == ("alert_failed", "no_destination")


async def test_a_probe_that_cannot_run_fails_closed(
    rigs: Callable[..., Rig], factory: SessionFactory, tenant: Tenant
) -> None:
    approver, _ = await make_operator(factory, tenant)
    case = await case_key(factory, tenant, approver)
    done = await run(rigs(Scripted(raises=True)), approver, case)
    assert done["verify"]["state"] == "verify_failed"
    assert done["verify"]["outcome"] == "probe_unavailable"
    assert "probe broke" not in str(done)  # the error text is never kept


async def test_a_partly_effective_revocation_fails_and_names_what_held(
    rigs: Callable[..., Rig], factory: SessionFactory, tenant: Tenant
) -> None:
    approver, _ = await make_operator(factory, tenant)
    case = await case_revoke(factory, tenant, approver)
    scripted = Scripted({case.ids[1]: "still_active"})
    done = await run(rigs(scripted), approver, case)
    checks = done["verify"]["detail"]["checks"]
    assert done["verify"]["state"] == "verify_failed"
    assert sum(1 for c in checks if not c["ok"]) == 1
    assert len(checks) == len(await _approved_ids(factory, tenant, case))
    assert {name for name, _ in scripted.calls} == {"agent_token"}


async def _approved_ids(factory: SessionFactory, tenant: Tenant, case: Case) -> list[UUID]:
    async with tenant_session(factory, tenant.org_id) as session:
        snapshot = await session.scalar(
            select(Approval.snapshot).where(Approval.id == case.approved.approval_id)
        )
    assert snapshot is not None
    return [UUID(item) for item in snapshot["token_ids"]]


async def test_status_never_verifies_or_alerts_and_only_execute_resumes(
    rigs: Callable[..., Rig],
    factory: SessionFactory,
    tenant: Tenant,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    scripted = Scripted("still_active")
    failing = rigs(scripted)
    approver, _ = await make_operator(factory, tenant)
    case = await case_block(factory, tenant, approver)
    with receiver() as hook:
        await add_destination(factory, tenant, hook.url)

        async def crashed(self: Executor, operator: VerifiedOperator, execution_id: UUID) -> None:
            raise RuntimeError("process died after the commit")

        with monkeypatch.context() as patched:
            patched.setattr(Executor, "finish", crashed)
            first = await run(failing, approver, case)
        assert first["verify"]["state"] == "pending"
        # Reading never verifies and never alerts, however often it is done.
        for _ in range(3):
            seen = await status(factory, tenant.org_id, case.approved.approval_id)
            assert seen["verify"]["state"] == "pending"
        assert scripted.calls == []
        assert hook.requests == []
        assert await kinds(factory, tenant, case.approved.approval_id) == [
            "approved",
            "consumed",
            "executed",
        ]
        # Only a POST by an approver finishes it: verify, then (it failed) the alert.
        # Partial: the verify is done and the alert is not.
        with monkeypatch.context() as patched:

            async def no_alert(*args: Any, **kwargs: Any) -> Any:
                raise RuntimeError("process died before the send")

            patched.setattr(executor_alert, "alert_verify_failed", no_alert)
            half = await run(failing, approver, case)
        assert half["replayed"] is True
        assert half["verify"]["state"] == "verify_failed"
        assert half["alert"]["state"] == "pending"
        calls = len(scripted.calls)
        for _ in range(3):
            assert (await status(factory, tenant.org_id, case.approved.approval_id))["alert"][
                "state"
            ] == "pending"
        assert (len(scripted.calls), hook.requests) == (calls, [])
        done = await run(failing, approver, case)
        assert done["alert"]["state"] == "alert_sent"
        assert len(hook.requests) == 1
        assert len(scripted.calls) == calls  # the verification was not repeated
    assert await executions_of(factory, tenant, case) == 1


async def test_a_concurrent_resume_gives_one_verification_record(
    rigs: Callable[..., Rig],
    factory: SessionFactory,
    tenant: Tenant,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    rig_ = rigs()
    approver, _ = await make_operator(factory, tenant)
    case = await case_key(factory, tenant, approver)

    async def crashed(self: Executor, operator: VerifiedOperator, execution_id: UUID) -> None:
        raise RuntimeError("process died after the commit")

    with monkeypatch.context() as patched:
        patched.setattr(Executor, "finish", crashed)
        await run(rig_, approver, case)
    answers = await asyncio.gather(*(run(rig_, approver, case) for _ in range(5)))
    assert {a["verify"]["state"] for a in answers} == {"verify_passed"}
    assert (await kinds(factory, tenant, case.approved.approval_id)).count("verify_passed") == 1


# --- the alert leaks nothing -------------------------------------------------------------------


async def test_alerts_and_logs_carry_no_secret_name_reason_or_token(
    rigs: Callable[..., Rig],
    factory: SessionFactory,
    tenant: Tenant,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    caplog.set_level(logging.DEBUG)
    approver_id = await operators.create(factory, tenant.org_id, SECRET_NAME, Role.APPROVER, "t")
    issued = await operators.issue_token(
        factory,
        HASHER,
        tenant.org_id,
        approver_id,
        "t",
        ttl_seconds=None,
        default_ttl_seconds=3600,
        max_ttl_seconds=7200,
    )
    approver = await operators.authenticate(factory, HASHER, issued.raw)
    assert approver is not None
    server, tool = f"srv-{SECRET_NAME}", f"tool-{SECRET_NAME}"
    tool_id = await add_tool(factory, tenant, server, tool)
    incident_id, _ = await make_incident(
        factory,
        tenant,
        rows=(("gateway_denial", {"server": server, "tool": tool, "reason": "upstream_changed"}),),
    )
    investigation_id = await make_investigation(
        factory, tenant, incident_id, Action.BLOCK_MCP_TOOL, Target(TargetKind.MCP_TOOL, tool_id)
    )
    approved = await approve(factory, approver, investigation_id, reason=f"approve {CANARY}")
    case = Case(Action.BLOCK_MCP_TOOL, investigation_id, approved, approver, [tool_id])
    with receiver() as hook, receiver() as slack:
        await add_destination(factory, tenant, hook.url)
        await add_destination(factory, tenant, slack.url, kind="slack")
        done = await run(rigs(Scripted("not_blocked")), approver, case)
        sent = [r.body.decode() for r in hook.requests + slack.requests]
    assert done["alert"]["state"] == "alert_sent"
    assert len(sent) == 2
    seen = "\n".join(sent) + caplog.text + capsys.readouterr().out + capsys.readouterr().err
    for secret in (
        SECRET_NAME,
        CANARY,
        approved.token,
        approved.token.split("_")[3],
        issued.raw,
        issued.raw.split("_")[3],
        "hxo_",
        "hxp_",
        hook.url.rsplit("/", 1)[1],
    ):
        assert secret not in seen
    for body in sent:
        assert str(tool_id) in body  # IDs are what an alert is made of


# --- records ----------------------------------------------------------------------------------


async def test_every_record_of_an_execution_has_a_reproducible_hash(
    rig: Rig, factory: SessionFactory, tenant: Tenant
) -> None:
    approver, _ = await make_operator(factory, tenant)
    case = await case_key(factory, tenant, approver)
    await run(rig, approver, case)
    async with tenant_session(factory, tenant.org_id) as session:
        rows = list(
            await session.scalars(
                select(ApprovalRecord).where(
                    ApprovalRecord.approval_id == case.approved.approval_id
                )
            )
        )
    assert {row.kind for row in rows} == {"approved", "consumed", "executed", "verify_passed"}
    for row in rows:
        assert records.content_hash(records.canonical_fields(row)) == row.content_hash
        expected = 2 if row.kind in records.EXECUTION_KINDS else 1
        assert row.schema_version == expected
        assert (row.execution_id is not None) == (row.kind in records.EXECUTION_KINDS)
    # A version 1 record hashes exactly the fields it always did.
    approved_row = next(row for row in rows if row.kind == "approved")
    assert not {"execution_id", "outcome", "detail"} & set(records.canonical_fields(approved_row))
    # No text from a model or an operator is in any detail.
    for row in rows:
        assert CANARY not in str(row.detail)


def test_a_record_of_an_execution_needs_an_execution() -> None:
    async def attempt(kind: str, execution_id: UUID | None) -> None:
        await records.append(
            None,  # type: ignore[arg-type]
            kind=kind,
            operator=None,  # type: ignore[arg-type]
            investigation_id=uuid4(),
            incident_id=uuid4(),
            action="block_mcp_tool",
            investigation_hash="0" * 64,
            execution_id=execution_id,
        )

    with pytest.raises(ValueError, match="needs an execution"):
        asyncio.run(attempt("executed", None))
    with pytest.raises(ValueError, match="needs an execution"):
        asyncio.run(attempt("consumed", uuid4()))
    with pytest.raises(ValueError, match="unknown"):
        asyncio.run(attempt("shrugged", None))


# --- the refactored services keep their behaviour and join a transaction -----------------------


async def test_the_joinable_services_behave_like_their_wrappers(
    factory: SessionFactory, tenant: Tenant
) -> None:
    token = await add_token(factory, tenant)
    by = actors.cli_actor("a")
    async with tenant_session(factory, tenant.org_id) as session:
        assert await agent_tokens.revoke_in(session, token, by) is True
        assert await agent_tokens.revoke_in(session, token, by) is False  # no error
        with pytest.raises(tenants.TenantError):
            await agent_tokens.revoke_in(session, uuid4(), by)
        with pytest.raises(tenants.TenantError, match="revoked_by"):
            await agent_tokens.revoke_in(session, token, "free text")
    await agent_tokens.revoke(factory, tenant.org_id, token, "a")  # unchanged for old callers
    with pytest.raises(tenants.TenantError, match="actor"):
        await agent_tokens.revoke(factory, tenant.org_id, token, " ")
    key = await tenants.issue_api_key(factory, tenant.org_id, tenant.app_id, "k")
    async with tenant_session(factory, tenant.org_id) as session:
        await tenants.revoke_api_key_in(session, key.key_id, by)
        await tenants.revoke_api_key_in(session, key.key_id, by)
        assert not await tenants.key_is_active(session, key.key_id)
    after, changes = None, None
    async with tenant_session(factory, tenant.org_id) as session:
        after, changes = await guard_settings.change_in(
            session, tenant.org_id, "a", enforcement=Enforcement.ALERT_ONLY
        )
    assert after.enforcement is Enforcement.ALERT_ONLY
    assert changes == {"enforcement": {"from": "block", "to": "alert_only"}}
    async with tenant_session(factory, tenant.org_id) as session:
        _, nothing = await guard_settings.change_in(
            session, tenant.org_id, "a", enforcement=Enforcement.ALERT_ONLY
        )
    assert nothing == {}  # already so: no row written


async def test_a_joined_change_is_undone_with_its_transaction(
    factory: SessionFactory, tenant: Tenant
) -> None:
    tool_id = await add_tool(factory, tenant, "joined", "tool")
    with pytest.raises(RuntimeError):
        async with tenant_session(factory, tenant.org_id) as session:
            await mcp_registry.block_in(session, tenant.org_id, tool_id, "a")
            raise RuntimeError("stop")
    changes = f"SELECT count(*) FROM mcp_tool_changes WHERE tool_id = '{tool_id}'"
    blocked = f"SELECT count(*) FROM mcp_tools WHERE status = 'blocked' AND id = '{tool_id}'"
    assert await count(factory, tenant, changes) == 0
    assert await count(factory, tenant, blocked) == 0


# --- the API and the commands ----------------------------------------------------------------


@pytest.fixture
async def api(api_settings: ApiSettings) -> AsyncIterator[httpx.AsyncClient]:
    settings = fast(api_settings, operator_rate_decisions_per_minute=1000)
    async with client_for(settings) as client:
        yield client


async def test_the_api_executes_once_and_reports_the_state(
    factory: SessionFactory, tenant: Tenant, api: httpx.AsyncClient
) -> None:
    approver, raw = await make_operator(factory, tenant)
    viewer, viewer_raw = await make_operator(factory, tenant, Role.VIEWER)
    case = await case_key(factory, tenant, approver)
    path = f"/v1/operator/approvals/{case.approved.approval_id}"
    body = {"approval_token": case.approved.token}
    assert (await api.post(f"{path}/execute", json=body)).status_code == 401
    assert (
        await api.post(f"{path}/execute", headers=auth(viewer_raw), json=body)
    ).status_code == 403
    assert (await api.get(f"{path}/execution", headers=auth(viewer_raw))).status_code == 404
    bad = await api.post(
        f"{path}/execute", headers=auth(raw), json={"approval_token": "hxp_" + "0" * 30}
    )
    assert (bad.status_code, bad.json()["detail"]) == (409, "refused")
    extra = await api.post(f"{path}/execute", headers=auth(raw), json=body | {"x": 1})
    assert extra.status_code == 422
    ok = await api.post(f"{path}/execute", headers=auth(raw), json=body)
    assert ok.status_code == 200
    assert ok.headers["cache-control"] == "no-store"
    answer = ok.json()
    assert (answer["outcome"], answer["replayed"]) == ("applied", False)
    assert answer["verify"]["state"] == "verify_passed"
    assert case.approved.token not in ok.text
    again = await api.post(f"{path}/execute", headers=auth(raw), json=body)
    assert again.json()["replayed"] is True
    assert again.json()["execution_id"] == answer["execution_id"]
    # A viewer may read it.
    seen = await api.get(f"{path}/execution", headers=auth(viewer_raw))
    assert seen.status_code == 200
    assert seen.headers["cache-control"] == "no-store"
    assert seen.json()["execution_id"] == answer["execution_id"]
    assert viewer.role is Role.VIEWER


async def test_the_get_never_runs_the_executor_and_the_post_is_a_decision_for_the_limit(
    factory: SessionFactory,
    tenant: Tenant,
    api_settings: ApiSettings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    approver, raw = await make_operator(factory, tenant)
    case = await case_block(factory, tenant, approver)
    settings = fast(
        api_settings, operator_rate_decisions_per_minute=2, operator_rate_reads_per_minute=50
    )
    path = f"/v1/operator/approvals/{case.approved.approval_id}"
    body = {"approval_token": case.approved.token}
    async with client_for(settings) as client:
        await client.post(f"{path}/execute", headers=auth(raw), json=body)

        async def forbidden(*args: Any, **kwargs: Any) -> None:
            raise AssertionError("a read must not verify or alert")

        monkeypatch.setattr(Executor, "finish", forbidden)
        monkeypatch.setattr(Executor, "execute", forbidden)
        for _ in range(5):  # reads have their own, larger bucket
            assert (await client.get(f"{path}/execution", headers=auth(raw))).status_code == 200
        monkeypatch.undo()
        assert (
            await client.post(f"{path}/execute", headers=auth(raw), json=body)
        ).status_code == 200
        limited = await client.post(f"{path}/execute", headers=auth(raw), json=body)
        assert limited.status_code == 429
        assert int(limited.headers["retry-after"]) >= 1


async def test_an_execution_that_fails_is_a_500_and_leaves_the_approval_usable(
    factory: SessionFactory,
    tenant: Tenant,
    api: httpx.AsyncClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    approver, raw = await make_operator(factory, tenant)
    case = await case_key(factory, tenant, approver)
    path = f"/v1/operator/approvals/{case.approved.approval_id}/execute"

    async def failing(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("forced")

    with monkeypatch.context() as patched:
        patched.setattr(apply, "apply_action", failing)
        broken = await api.post(
            path, headers=auth(raw), json={"approval_token": case.approved.token}
        )
    assert broken.status_code == 500
    assert case.approved.token not in broken.text
    assert await approval_state(factory, tenant, case.approved.approval_id) == "active"
    ok = await api.post(path, headers=auth(raw), json={"approval_token": case.approved.token})
    assert ok.status_code == 200


def test_the_commands_take_the_approval_token_from_a_named_variable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from typer.testing import CliRunner

    from hawkxdr.approvals import cli as operator_cli

    runner = CliRunner()
    help_text = runner.invoke(operator_cli.app, ["execute", "--help"]).output
    assert "--actor" not in help_text
    assert "--approval-token-env" in help_text
    assert "--approval-token " not in help_text
    approval_id = str(uuid4())
    token = "hxp_" + "a" * 40
    monkeypatch.setenv("HAWKXDR_OPERATOR_TOKEN", "hxo_secret")
    monkeypatch.setenv("HAWKXDR_API_URL", "https://api.example.test")
    # A token pasted where a variable name belongs is refused, and never echoed.
    pasted = runner.invoke(
        operator_cli.app, ["execute", approval_id, "--approval-token-env", token]
    )
    assert pasted.exit_code == 2
    assert token not in pasted.output
    monkeypatch.delenv("MY_APPROVAL", raising=False)
    assert (
        runner.invoke(
            operator_cli.app, ["execute", approval_id, "--approval-token-env", "MY_APPROVAL"]
        ).exit_code
        == 2
    )
    seen: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["method"] = request.method
        seen["body"] = request.content.decode()
        seen["auth"] = request.headers["authorization"]
        return httpx.Response(200, json={"verify": {"state": "verify_passed"}, "x": "\x1b[2J"})

    real = httpx.Client
    monkeypatch.setattr(
        httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(handler), **kw)
    )
    monkeypatch.setenv("MY_APPROVAL", token)
    done = runner.invoke(
        operator_cli.app, ["execute", approval_id, "--approval-token-env", "MY_APPROVAL"]
    )
    assert done.exit_code == 0
    assert seen["method"] == "POST"
    assert seen["url"].endswith(f"/v1/operator/approvals/{approval_id}/execute")
    assert token in seen["body"]  # in the body only
    assert token not in seen["url"]
    assert "\x1b" not in done.output
    assert token not in done.output
    seen.clear()
    shown = runner.invoke(operator_cli.app, ["status", approval_id])
    assert shown.exit_code == 0
    assert seen["method"] == "GET"
    assert seen["url"].endswith(f"/v1/operator/approvals/{approval_id}/execution")
    assert seen["body"] == ""
