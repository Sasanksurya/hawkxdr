"""Stage 7a: the read endpoints behind the console."""

import json
from collections.abc import AsyncIterator, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
from redis.asyncio import Redis
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from hawkxdr.api.app import create_app
from hawkxdr.approvals import records, service
from hawkxdr.approvals.operators import Role, VerifiedOperator
from hawkxdr.audit import tenant_check, verify
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import (
    Approval,
    ApprovalRecord,
    Event,
    Execution,
    IncidentRecord,
    OperatorToken,
)
from hawkxdr.core.db.session import tenant_session
from hawkxdr.core.pagination import Cursor, CursorInvalid
from hawkxdr.core.settings import ApiSettings
from hawkxdr.investigator.schema import Action
from tests.conftest import Postgres, Tenant, client_for
from tests.test_approvals import (
    approve,
    auth,
    consume,
    make_investigation,
    make_operator,
    revoke_case,
)
from tests.test_audit import add_denials, tamper
from tests.test_investigator import add_token, make_incident

BASE = "/v1/operator"
LISTS = ("incidents", "approvals", "executions")
PATHS = ("me", *LISTS, "audit/status")
NOTICE = "self-check by the API, not an independent audit; no anchors checked"


@pytest.fixture(autouse=True)
async def clean_counters(redis_url: str) -> None:
    """Each test starts with empty rate limit windows."""
    async with Redis.from_url(redis_url) as redis:
        async for key in redis.scan_iter("hawkxdr:rl:*"):
            await redis.delete(key)


@pytest.fixture
async def viewer(factory: SessionFactory, tenant: Tenant) -> tuple[VerifiedOperator, str]:
    return await make_operator(factory, tenant, Role.VIEWER)


@pytest.fixture
async def client(api_settings: ApiSettings) -> AsyncIterator[httpx.AsyncClient]:
    async with client_for(api_settings) as http:
        yield http


async def get(client: httpx.AsyncClient, raw: str, path: str) -> dict[str, Any]:
    response = await client.get(f"{BASE}/{path}", headers=auth(raw))
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    body: dict[str, Any] = response.json()
    return body


async def pages(client: httpx.AsyncClient, raw: str, name: str, key: str, limit: int) -> list[str]:
    """Follow ``next_cursor`` to the end and return each row's ``key``, in order."""
    found: list[str] = []
    cursor = ""
    for _ in range(200):
        body = await get(client, raw, f"{name}?limit={limit}{cursor}")
        assert len(body[name]) <= limit
        found += [row[key] for row in body[name]]
        if body["next_cursor"] is None:
            return found
        cursor = f"&cursor={body['next_cursor']}"
    raise AssertionError("paging did not end")


async def add_incidents(
    factory: SessionFactory, tenant: Tenant, seen: Sequence[datetime], **changes: Any
) -> list[UUID]:
    ids = [uuid4() for _ in seen]
    async with tenant_session(factory, tenant.org_id) as session:
        for incident_id, at in zip(ids, seen, strict=True):
            values: dict[str, Any] = {
                "rule_id": "paging",
                "title": "t",
                "severity": "medium",
                "correlation_key": f"actor:{uuid4().hex}",
            } | changes
            session.add(
                IncidentRecord(
                    id=incident_id,
                    org_id=tenant.org_id,
                    app_id=tenant.app_id,
                    active=False,
                    first_seen=at,
                    last_seen=at,
                    item_count=1,
                    **values,
                )
            )
    return ids


# --- who may read ----------------------------------------------------------------------------


async def test_every_read_needs_a_valid_token_and_both_roles_may_read(
    factory: SessionFactory, tenant: Tenant, client: httpx.AsyncClient
) -> None:
    _, viewer_raw = await make_operator(factory, tenant, Role.VIEWER)
    _, approver_raw = await make_operator(factory, tenant, Role.APPROVER)
    incident_id, _ = await make_incident(factory, tenant)
    for path in (*PATHS, f"incidents/{incident_id}"):
        for headers in ({}, {"Authorization": "Bearer hxo_nonsense"}):
            response = await client.get(f"{BASE}/{path}", headers=headers)
            assert (response.status_code, response.json()) == (401, {"detail": "unauthorized"})
        for raw in (viewer_raw, approver_raw):
            await get(client, raw, path)


async def test_a_bad_query_from_an_unknown_caller_is_still_only_401(
    client: httpx.AsyncClient,
) -> None:
    response = await client.get(f"{BASE}/incidents?limit=abc&nonsense=1")
    assert (response.status_code, response.json()) == (401, {"detail": "unauthorized"})


async def test_me_reports_the_role_and_expiry_the_server_knows(
    factory: SessionFactory, tenant: Tenant, client: httpx.AsyncClient
) -> None:
    operator, raw = await make_operator(factory, tenant, Role.VIEWER, ttl=600)
    body = await get(client, raw, "me")
    assert body["role"] == "viewer"
    assert body["name"] == operator.name
    assert body["org_id"] == str(tenant.org_id)
    assert 500 < body["token_expires_in_seconds"] <= 600
    assert datetime.fromisoformat(body["token_expires_at"]).tzinfo is not None


async def test_the_only_operator_writes_are_the_three_decisions(api_settings: ApiSettings) -> None:
    app = create_app(api_settings)
    writes = {
        (method, path)
        for path, operations in app.openapi()["paths"].items()
        if path.startswith(BASE)
        for method in operations
        if method != "get"
    }
    assert writes == {
        ("post", f"{BASE}/investigations/{{investigation_id}}/approve"),
        ("post", f"{BASE}/investigations/{{investigation_id}}/deny"),
        ("post", f"{BASE}/approvals/{{approval_id}}/execute"),
    }


# --- incidents -------------------------------------------------------------------------------


async def test_incident_pages_are_stable_and_hold_only_this_organization(
    factory: SessionFactory,
    tenant: Tenant,
    other_tenant: Tenant,
    viewer: tuple[VerifiedOperator, str],
    client: httpx.AsyncClient,
) -> None:
    now = datetime.now(UTC)
    # Ties on the sort key: only the ID tie-break keeps pages from skipping or repeating.
    mine = await add_incidents(factory, tenant, [now] * 5 + [now - timedelta(minutes=1)] * 4)
    canary = await add_incidents(factory, other_tenant, [now] * 3, rule_id="canary-rule")
    whole = [
        row["id"] for row in (await get(client, viewer[1], "incidents?limit=100"))["incidents"]
    ]
    assert {str(item) for item in mine} <= set(whole)
    assert not {str(item) for item in canary} & set(whole)
    assert len(whole) == 10  # nine here and the seeded one
    assert whole[:5] == sorted(str(item) for item in mine[:5])
    for limit in (1, 2, 3, 100):
        assert await pages(client, viewer[1], "incidents", "id", limit) == whole


async def test_a_cursor_taken_from_another_organization_gives_no_more_of_it(
    factory: SessionFactory,
    tenant: Tenant,
    other_tenant: Tenant,
    viewer: tuple[VerifiedOperator, str],
    client: httpx.AsyncClient,
) -> None:
    now = datetime.now(UTC)
    theirs = await add_incidents(factory, other_tenant, [now + timedelta(minutes=1)] * 2)
    forged = Cursor(now + timedelta(minutes=1), UUID(int=0)).encode()
    body = await get(client, viewer[1], f"incidents?cursor={forged}")
    assert not {str(item) for item in theirs} & {row["id"] for row in body["incidents"]}


async def test_incidents_filter_by_severity_and_status(
    factory: SessionFactory,
    tenant: Tenant,
    viewer: tuple[VerifiedOperator, str],
    client: httpx.AsyncClient,
) -> None:
    now = datetime.now(UTC)
    [high] = await add_incidents(factory, tenant, [now], severity="high", status="acknowledged")
    await add_incidents(factory, tenant, [now], severity="high")
    await add_incidents(factory, tenant, [now], severity="critical", status="acknowledged")
    body = await get(client, viewer[1], "incidents?severity=high&status=acknowledged")
    assert [row["id"] for row in body["incidents"]] == [str(high)]
    assert len((await get(client, viewer[1], "incidents?severity=high"))["incidents"]) == 2


@pytest.mark.parametrize(
    ("query", "code"),
    [
        ("limit=101", "limit_invalid"),
        ("limit=0", "limit_invalid"),
        ("limit=-1", "limit_invalid"),
        ("limit=1e2", "limit_invalid"),
        ("limit=%C2%B2", "limit_invalid"),
        ("cursor=not-a-cursor", "cursor_invalid"),
        ("cursor=" + "A" * 300, "cursor_invalid"),
        ("severity=urgent", "filter_invalid"),
        ("status=closed", "filter_invalid"),
        ("org_id=" + "0" * 32, "filter_invalid"),
        ("limit=1&limit=100", "filter_invalid"),
    ],
)
async def test_bad_parameters_are_refused_with_a_closed_code(
    query: str,
    code: str,
    viewer: tuple[VerifiedOperator, str],
    client: httpx.AsyncClient,
) -> None:
    response = await client.get(f"{BASE}/incidents?{query}", headers=auth(viewer[1]))
    assert (response.status_code, response.json()) == (422, {"detail": code})


@pytest.mark.parametrize("name", LISTS)
async def test_no_list_gives_more_than_a_hundred_rows(
    name: str, viewer: tuple[VerifiedOperator, str], client: httpx.AsyncClient
) -> None:
    response = await client.get(f"{BASE}/{name}?limit=101", headers=auth(viewer[1]))
    assert (response.status_code, response.json()) == (422, {"detail": "limit_invalid"})


def test_a_cursor_round_trips_and_refuses_what_it_did_not_write() -> None:
    cursor = Cursor(datetime.now(UTC), uuid4())
    assert Cursor.decode(cursor.encode()) == cursor
    naive = Cursor(datetime(2026, 1, 1), uuid4()).encode()
    for bad in ("", "!!", "aGVsbG8", naive):
        with pytest.raises(CursorInvalid):
            Cursor.decode(bad)


async def test_an_incident_shows_masked_evidence_investigations_and_what_fits_now(
    factory: SessionFactory,
    tenant: Tenant,
    viewer: tuple[VerifiedOperator, str],
    client: httpx.AsyncClient,
) -> None:
    incident_id, items = await make_incident(
        factory,
        tenant,
        key="actor:victim@example.com",
        rows=(("event", {"event_type": "ai.input", "content": "<img src=x onerror=a()>"}),),
    )
    await add_token(factory, tenant)
    investigation_id = await make_investigation(
        factory, tenant, incident_id, Action.ESCALATE_TO_HUMAN, None
    )
    body = await get(client, viewer[1], f"incidents/{incident_id}")
    assert "victim@example.com" not in json.dumps(body)
    assert body["items_truncated"] is False
    assert [item["item_id"] for item in body["items"]] == [str(items[0])]
    assert body["evidence"][0]["untrusted_fields"]["content"] == "<img src=x onerror=a()>"
    assert [row["investigation_id"] for row in body["investigations"]] == [str(investigation_id)]
    available = body["actions_available_now"]
    assert "escalate_to_human" in available
    assert "revoke_agent_tokens" in available
    assert "monitor" not in available  # too quiet for a high incident


async def test_an_incident_lists_at_most_a_hundred_items(
    factory: SessionFactory,
    tenant: Tenant,
    viewer: tuple[VerifiedOperator, str],
    client: httpx.AsyncClient,
) -> None:
    incident_id, items = await make_incident(
        factory, tenant, rows=[("event", {"event_type": "ai.input"})] * 101
    )
    body = await get(client, viewer[1], f"incidents/{incident_id}")
    assert body["items_truncated"] is True
    assert [item["item_id"] for item in body["items"]] == [str(item) for item in items[:100]]
    assert len(body["evidence"]) == 100


async def test_another_organizations_incident_does_not_exist(
    factory: SessionFactory,
    other_tenant: Tenant,
    viewer: tuple[VerifiedOperator, str],
    client: httpx.AsyncClient,
) -> None:
    incident_id, _ = await make_incident(factory, other_tenant)
    for unknown in (incident_id, uuid4()):
        response = await client.get(f"{BASE}/incidents/{unknown}", headers=auth(viewer[1]))
        assert (response.status_code, response.json()) == (404, {"detail": "not_found"})


# --- approvals and executions ----------------------------------------------------------------


async def test_the_approval_history_shows_each_decision_and_the_approvals_state(
    factory: SessionFactory,
    postgres: Postgres,
    tenant: Tenant,
    client: httpx.AsyncClient,
) -> None:
    operator, raw = await make_operator(factory, tenant)
    _, first, _ = await revoke_case(factory, tenant)
    consumed = await approve(factory, operator, first, reason="<b>checked</b>")
    await consume(factory, operator, consumed)
    _, second, _ = await revoke_case(factory, tenant)
    expired = await approve(factory, operator, second)
    # The runtime role may not move an expiry; the superuser stands in for time passing.
    await tamper(
        postgres,
        (
            "UPDATE approvals SET issued_at = now() - interval '2 minutes',"
            " expires_at = now() - interval '1 minute' WHERE id = :i",
            {"i": expired.approval_id},
        ),
    )
    _, third, _ = await revoke_case(factory, tenant)
    await service.deny(factory, operator, third, reason=None)

    body = await get(client, raw, "approvals")
    rows = {row["investigation_id"]: row for row in body["approvals"]}
    assert rows[str(first)]["approval_state"] == "consumed"
    assert rows[str(first)]["reason"] == "<b>checked</b>"
    assert rows[str(first)]["consumed_at"] is not None
    assert rows[str(second)]["approval_state"] == "expired"
    assert (rows[str(third)]["decision"], rows[str(third)]["approval_state"]) == ("denied", None)
    # The consumption itself is not a decision of its own.
    assert {row["decision"] for row in body["approvals"]} == {"approved", "denied"}
    text_body = json.dumps(body)
    for secret in (consumed.token, expired.token, "token_hash", "token_prefix", "snapshot"):
        assert secret not in text_body


async def test_approval_pages_are_stable_with_ties_and_hold_only_this_organization(
    factory: SessionFactory,
    tenant: Tenant,
    other_tenant: Tenant,
    client: httpx.AsyncClient,
) -> None:
    operator, raw = await make_operator(factory, tenant)
    theirs, _ = await make_operator(factory, other_tenant)
    mine = await add_denials(factory, tenant, operator, 4)
    canary = await add_denials(factory, other_tenant, theirs, 3, reason="CANARY-other-org")
    whole = [row["record_id"] for row in (await get(client, raw, "approvals"))["approvals"]]
    assert {str(item) for item in mine} <= set(whole)
    assert not {str(item) for item in canary} & set(whole)
    assert "CANARY-other-org" not in json.dumps(await get(client, raw, "approvals?limit=100"))
    # The seeded approval and denial were written in one transaction: the same time.
    assert len(whole) == 6
    for limit in (1, 2, 100):
        assert await pages(client, raw, "approvals", "record_id", limit) == whole


async def add_executions(
    factory: SessionFactory, tenant: Tenant, count: int, at: datetime
) -> list[UUID]:
    """Add executions that share one creation time, each with its own approval."""
    async with tenant_session(factory, tenant.org_id) as session:
        seeded = (await session.scalars(select(Approval).limit(1))).one()
        ids = []
        for _ in range(count):
            approval_id, execution_id = uuid4(), uuid4()
            session.add(
                Approval(
                    id=approval_id,
                    org_id=tenant.org_id,
                    investigation_id=seeded.investigation_id,
                    incident_id=seeded.incident_id,
                    action=seeded.action,
                    target_kind="org",
                    target_id=tenant.org_id,
                    snapshot={},
                    snapshot_sha256="0" * 64,
                    token_prefix="seed",
                    token_hash=uuid4().hex + uuid4().hex,
                    operator_id=seeded.operator_id,
                    expires_at=at + timedelta(hours=1),
                    state="revoked",
                )
            )
            await session.flush()
            session.add(
                Execution(
                    id=execution_id,
                    org_id=tenant.org_id,
                    approval_id=approval_id,
                    investigation_id=seeded.investigation_id,
                    incident_id=seeded.incident_id,
                    action=seeded.action,
                    target_kind="org",
                    target_id=tenant.org_id,
                    outcome="applied",
                    approved_snapshot_sha256="0" * 64,
                    executed_snapshot_sha256="0" * 64,
                    result={},
                    operator_id=seeded.operator_id,
                    created_at=at,
                )
            )
            ids.append(execution_id)
    return ids


async def test_execution_pages_are_stable_and_hold_only_this_organization(
    factory: SessionFactory,
    tenant: Tenant,
    other_tenant: Tenant,
    viewer: tuple[VerifiedOperator, str],
    client: httpx.AsyncClient,
) -> None:
    now = datetime.now(UTC)
    mine = await add_executions(factory, tenant, 4, now)
    canary = await add_executions(factory, other_tenant, 3, now)
    whole = await pages(client, viewer[1], "executions", "execution_id", 100)
    # The four that share a creation time are in ID order; the seeded one is before or after.
    assert [item for item in whole if item in {str(i) for i in mine}] == sorted(map(str, mine))
    assert not {str(item) for item in canary} & set(whole)
    assert len(whole) == 5
    for limit in (1, 2, 3):
        assert await pages(client, viewer[1], "executions", "execution_id", limit) == whole


async def test_an_execution_shows_its_verify_and_alert_state(
    factory: SessionFactory,
    tenant: Tenant,
    client: httpx.AsyncClient,
) -> None:
    operator, raw = await make_operator(factory, tenant)
    [row] = (await get(client, raw, "executions"))["executions"]
    assert (row["verify_state"], row["alert_state"]) == ("pending", "not_needed")
    async with tenant_session(factory, tenant.org_id) as session:
        executed = (
            await session.scalars(select(ApprovalRecord).where(ApprovalRecord.kind == "executed"))
        ).one()

        async def add(kind: str, outcome: str) -> None:
            await records.append(
                session,
                kind=kind,
                operator=operator,
                investigation_id=executed.investigation_id,
                incident_id=executed.incident_id,
                action=executed.action,
                investigation_hash=executed.investigation_hash,
                approval_id=executed.approval_id,
                execution_id=executed.execution_id,
                outcome=outcome,
                target_kind=executed.target_kind,
                target_id=executed.target_id,
                snapshot_sha256=executed.snapshot_sha256,
            )

        await add("verify_failed", "still_active")
    [row] = (await get(client, raw, "executions"))["executions"]
    assert (row["verify_state"], row["alert_state"]) == ("verify_failed", "pending")


# --- rate limits and leaks -------------------------------------------------------------------


@pytest.mark.parametrize("path", PATHS)
async def test_the_read_limit_covers_every_new_endpoint(
    path: str,
    factory: SessionFactory,
    tenant: Tenant,
    api_settings: ApiSettings,
) -> None:
    _, raw = await make_operator(factory, tenant)
    async with client_for(
        api_settings.model_copy(update={"operator_rate_reads_per_minute": 1})
    ) as http:
        assert (await http.get(f"{BASE}/{path}", headers=auth(raw))).status_code == 200
        limited = await http.get(f"{BASE}/{path}", headers=auth(raw))
    assert (limited.status_code, limited.json()) == (429, {"detail": "rate_limited"})
    assert int(limited.headers["retry-after"]) >= 1


async def test_no_read_returns_a_payload_a_token_hash_or_a_destination(
    factory: SessionFactory, tenant: Tenant, client: httpx.AsyncClient
) -> None:
    _, raw = await make_operator(factory, tenant)
    incident_id, _ = await make_incident(factory, tenant)
    async with tenant_session(factory, tenant.org_id) as session:
        session.add(
            Event(
                org_id=tenant.org_id,
                app_id=tenant.app_id,
                event_id=uuid4().hex,
                type="ai.input",
                payload={"content": "CANARY-payload-7d1"},
            )
        )
        hashes = list(await session.scalars(select(OperatorToken.token_hash)))
        hashes += list(await session.scalars(select(Approval.token_hash)))
    for path in (*PATHS, f"incidents/{incident_id}"):
        body = json.dumps(await get(client, raw, path))
        assert "CANARY-payload" not in body
        assert "hooks.slack.com" not in body
        assert raw not in body
        for secret in hashes:
            assert secret not in body


# --- the audit self-check --------------------------------------------------------------------


def test_the_api_is_given_neither_the_audit_url_nor_the_anchor_key() -> None:
    assert not {"audit_database_url", "audit_anchor_key"} & set(ApiSettings.model_fields)


async def test_a_clean_chain_passes_and_says_what_it_is_not(
    factory: SessionFactory,
    tenant: Tenant,
    viewer: tuple[VerifiedOperator, str],
    client: httpx.AsyncClient,
) -> None:
    body = await get(client, viewer[1], "audit/status")
    assert body["notice"] == NOTICE
    assert (body["checked"], body["ok"], body["findings"]) == (True, True, [])
    assert body["records"] == body["chain_length"] == body["head_seq"] == 3
    assert "anchors_checked" not in body


async def test_an_organization_sees_only_its_own_chain(
    factory: SessionFactory,
    postgres: Postgres,
    tenant: Tenant,
    other_tenant: Tenant,
    client: httpx.AsyncClient,
) -> None:
    mine, mine_raw = await make_operator(factory, tenant)
    theirs, theirs_raw = await make_operator(factory, other_tenant)
    canary = await add_denials(factory, other_tenant, theirs, 4)
    await tamper(
        postgres,
        ("UPDATE approval_records SET reason = 'edited' WHERE id = :i", {"i": canary[1]}),
    )
    body = await get(client, mine_raw, "audit/status")
    assert (body["ok"], body["records"], body["org_id"]) == (True, 3, str(tenant.org_id))
    assert str(canary[1]) not in json.dumps(body)
    broken = await get(client, theirs_raw, "audit/status")
    assert (broken["ok"], broken["records"]) == (False, 7)
    assert mine.org_id != theirs.org_id


async def test_a_tampered_chain_is_reported_with_its_place_and_no_record_text(
    factory: SessionFactory,
    postgres: Postgres,
    tenant: Tenant,
    client: httpx.AsyncClient,
) -> None:
    operator, raw = await make_operator(factory, tenant)
    ids = await add_denials(factory, tenant, operator, 2, reason="CANARY-reason")
    await tamper(
        postgres,
        ("UPDATE approval_records SET reason = 'CANARY-edited' WHERE id = :i", {"i": ids[0]}),
    )
    body = await get(client, raw, "audit/status")
    assert body["ok"] is False
    assert body["first_break"] == {
        "kind": verify.CHANGED_RECORD,
        "seq": 4,
        "record_id": str(ids[0]),
    }
    assert "CANARY" not in json.dumps(body)


async def test_a_chain_over_the_maximum_is_not_walked_and_is_not_a_pass(
    factory: SessionFactory, tenant: Tenant
) -> None:
    body = await tenant_check.check_own_chain(factory, tenant.org_id, 2)
    assert (body["checked"], body["reason"], body["max_records"]) == (False, "too_large", 2)
    assert "ok" not in body


async def test_the_check_runs_in_a_snapshot_that_cannot_write(
    factory: SessionFactory, tenant: Tenant
) -> None:
    with pytest.raises(DBAPIError, match="read-only"):
        async with tenant_session(factory, tenant.org_id, read_only_snapshot=True) as session:
            level = await session.scalar(text("SHOW transaction_isolation"))
            assert level == "repeatable read"
            await session.execute(text("UPDATE incidents SET title = 'x'"))


async def test_the_audit_limit_is_per_organization(
    factory: SessionFactory,
    tenant: Tenant,
    other_tenant: Tenant,
    api_settings: ApiSettings,
) -> None:
    _, first = await make_operator(factory, tenant)
    _, second = await make_operator(factory, tenant)
    _, outside = await make_operator(factory, other_tenant)
    async with client_for(
        api_settings.model_copy(update={"operator_rate_audit_per_minute": 1})
    ) as http:
        statuses = [
            (await http.get(f"{BASE}/audit/status", headers=auth(raw))).status_code
            for raw in (first, second, outside)
        ]
    assert statuses == [200, 429, 200]
