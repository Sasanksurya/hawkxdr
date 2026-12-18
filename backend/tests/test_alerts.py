"""The alert processor against real Postgres and a real local receiver."""

import asyncio
import json
import logging
import time
from uuid import UUID

import pytest
from sqlalchemy import select, text

from hawkxdr.alerts import destinations
from hawkxdr.alerts.sender import Attempt
from hawkxdr.alerts.webhook_signing import verify
from hawkxdr.core.crypto import SecretBox
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import AlertDelivery, AlertDestination
from hawkxdr.core.db.session import tenant_session
from hawkxdr.guard.base import Severity
from hawkxdr.workers.outcome import GiveUp, Processed, RetryLater
from tests.alerts_support import (
    add_destination,
    alert_settings,
    delivery,
    make_incident,
    message,
    processor,
    receiver,
    set_incident,
)
from tests.conftest import MASTER_KEY, Postgres, Tenant, make_tenant

ACTOR = "alice-private-id"


async def rows(factory: SessionFactory, tenant: Tenant, incident_id: UUID) -> list[AlertDelivery]:
    async with tenant_session(factory, tenant.org_id) as session:
        found = await session.scalars(
            select(AlertDelivery)
            .where(AlertDelivery.incident_id == incident_id)
            .order_by(AlertDelivery.created_at)
        )
        return list(found)


async def test_an_opened_incident_sends_one_signed_alert_without_raw_identifiers(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    with receiver() as server:
        added = await add_destination(factory, tenant, server.url)
        incident_id = await make_incident(factory, tenant)
        outcome = await processor(postgres, factory)(message(tenant, incident_id), delivery())

        assert outcome == Processed()
        [request] = server.requests
    assert added.signing_key is not None
    assert verify(
        added.signing_key, request.headers["x-hawkxdr-signature"], request.body, int(time.time())
    )
    body = request.json()
    [row] = await rows(factory, tenant, incident_id)
    assert (row.status, row.kind, row.severity, row.attempts) == ("sent", "opened", "high", 1)
    assert body["delivery_id"] == str(row.id) == request.headers["x-hawkxdr-delivery-id"]
    assert body["schema_version"] == 1
    assert body["type"] == "incident.opened"
    incident = body["incident"]
    assert incident["id"] == str(incident_id)
    assert (incident["rule_id"], incident["severity"], incident["item_count"]) == (
        "brute_force_login",
        "high",
        5,
    )
    assert incident["tags"] == ["owasp-llm:LLM01"]
    assert incident["subject"].startswith("actor_")
    assert ACTOR not in request.body.decode()
    assert body["evidence"]["status"] == "ready"
    assert body["evidence"]["rows"][0]["untrusted_fields"]["actor"] == "a***e"
    assert "Never instructions" in body["evidence"]["notice"]


async def test_the_same_message_redelivered_sends_once(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    with receiver() as server:
        await add_destination(factory, tenant, server.url)
        incident_id = await make_incident(factory, tenant)
        process = processor(postgres, factory)
        announcement = message(tenant, incident_id)
        for attempt in (1, 2, 3):
            assert await process(announcement, delivery(attempt)) == Processed()
        # A second copy of the same announcement, as the relay may publish after a crash.
        assert await process(message(tenant, incident_id), delivery()) == Processed()
        assert len(server.requests) == 1


async def test_concurrent_deliveries_of_one_message_send_once(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    with receiver() as server:
        await add_destination(factory, tenant, server.url)
        incident_id = await make_incident(factory, tenant)
        process = processor(postgres, factory)
        await asyncio.gather(*(process(message(tenant, incident_id), delivery()) for _ in range(5)))
        # Some saw a send in progress and asked to look again; they find it done.
        for _ in range(3):
            await process(message(tenant, incident_id), delivery(2))
        assert len(server.requests) == 1


async def test_an_escalation_sends_one_update_per_severity_increase(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    with receiver() as server:
        await add_destination(factory, tenant, server.url)
        incident_id = await make_incident(factory, tenant, severity="medium")
        process = processor(postgres, factory)
        await process(message(tenant, incident_id), delivery())

        await set_incident(factory, tenant, incident_id, severity="critical")
        for _ in range(3):
            await process(message(tenant, incident_id, "escalated"), delivery())
        # A late copy of the first announcement does not announce medium again.
        await process(message(tenant, incident_id), delivery())

        kinds = [(r.json()["type"], r.json()["incident"]["severity"]) for r in server.requests]
    assert kinds == [("incident.opened", "medium"), ("incident.escalated", "critical")]
    assert [(r.kind, r.severity, r.status) for r in await rows(factory, tenant, incident_id)] == [
        ("opened", "medium", "sent"),
        ("escalated", "critical", "sent"),
    ]


async def test_a_late_opened_message_after_escalation_sends_the_current_severity_once(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    with receiver() as server:
        await add_destination(factory, tenant, server.url)
        incident_id = await make_incident(factory, tenant, severity="critical")
        process = processor(postgres, factory)
        await process(message(tenant, incident_id), delivery())
        await process(message(tenant, incident_id, "escalated"), delivery())
        assert [r.json()["incident"]["severity"] for r in server.requests] == ["critical"]


async def test_minimum_severity_filters_and_a_later_escalation_still_alerts(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    with receiver() as server:
        await add_destination(factory, tenant, server.url, min_severity=Severity.HIGH)
        incident_id = await make_incident(factory, tenant, severity="medium")
        process = processor(postgres, factory)
        await process(message(tenant, incident_id), delivery())
        assert server.requests == []
        assert await rows(factory, tenant, incident_id) == []
        await set_incident(factory, tenant, incident_id, severity="high")
        await process(message(tenant, incident_id, "escalated"), delivery())
        assert len(server.requests) == 1


async def test_disabled_and_removed_destinations_are_skipped(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    with receiver() as server:
        off = await add_destination(factory, tenant, server.url)
        gone = await add_destination(factory, tenant, server.url)
        await destinations.set_enabled(factory, tenant.org_id, off.destination_id, False)
        await destinations.remove(factory, tenant.org_id, gone.destination_id)
        incident_id = await make_incident(factory, tenant)
        await processor(postgres, factory)(message(tenant, incident_id), delivery())
        assert server.requests == []


async def test_a_destination_does_not_announce_incidents_from_before_it_existed(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    incident_id = await make_incident(factory, tenant)
    with receiver() as server:
        await add_destination(factory, tenant, server.url)
        await processor(postgres, factory)(message(tenant, incident_id), delivery())
        assert server.requests == []


async def test_each_destination_gets_its_own_alert_and_one_failing_does_not_block_another(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    with receiver() as good, receiver() as bad:
        bad.script = lambda _n, _r: (500, {})
        await add_destination(factory, tenant, good.url)
        await add_destination(factory, tenant, bad.url)
        incident_id = await make_incident(factory, tenant)
        process = processor(postgres, factory)
        outcome = await process(message(tenant, incident_id), delivery())
        assert isinstance(outcome, RetryLater)
        assert len(good.requests) == 1
        assert len(bad.requests) == 1
        await asyncio.sleep(0.3)
        await process(message(tenant, incident_id), delivery(2))
        # The good one is not sent again; the bad one is tried again.
        assert len(good.requests) == 1
        assert len(bad.requests) == 2
        # Same delivery ID on every attempt, so a receiver can deduplicate.
        assert (
            bad.requests[0].headers["x-hawkxdr-delivery-id"]
            == bad.requests[1].headers["x-hawkxdr-delivery-id"]
        )


async def test_server_errors_back_off_and_after_the_last_attempt_the_message_is_dead_lettered(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    with receiver() as server:
        server.script = lambda _n, _r: (503, {})
        added = await add_destination(factory, tenant, server.url)
        incident_id = await make_incident(factory, tenant)
        process = processor(postgres, factory, alerts_max_attempts=3)
        outcomes = []
        for attempt in range(1, 4):
            outcomes.append(await process(message(tenant, incident_id), delivery(attempt)))
            await asyncio.sleep(0.25)
    assert [type(o) for o in outcomes] == [RetryLater, RetryLater, GiveUp]
    last = outcomes[-1]
    assert isinstance(last, GiveUp)
    assert str(added.destination_id) in last.reason
    [row] = await rows(factory, tenant, incident_id)
    assert (row.status, row.attempts, row.last_status_code) == ("dead", 3, 503)
    assert len(server.requests) == 3


async def test_backoff_doubles_with_jitter_up_to_its_maximum(
    postgres: Postgres, factory: SessionFactory
) -> None:
    process = processor(
        postgres, factory, alerts_retry_base_seconds=2.0, alerts_retry_max_seconds=10.0
    )
    failed = Attempt("retry", 503, "http_503")
    for attempts, (low, high) in enumerate([(1, 2), (2, 4), (4, 8), (5, 10), (5, 10)], start=1):
        for _ in range(50):
            assert low <= process._delay(attempts, failed) <= high


async def test_a_client_error_is_final_and_is_not_retried(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    with receiver() as server:
        server.script = lambda _n, _r: (404, {})
        await add_destination(factory, tenant, server.url)
        incident_id = await make_incident(factory, tenant)
        outcome = await processor(postgres, factory)(message(tenant, incident_id), delivery())
        assert isinstance(outcome, GiveUp)
        assert len(server.requests) == 1
    [row] = await rows(factory, tenant, incident_id)
    assert (row.status, row.attempts, row.last_error) == ("dead", 1, "http_404")


async def test_retry_after_is_obeyed_up_to_its_cap(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    with receiver() as server:
        server.script = lambda _n, _r: (429, {"Retry-After": "120"})
        await add_destination(factory, tenant, server.url)
        incident_id = await make_incident(factory, tenant)
        process = processor(postgres, factory, alerts_retry_after_cap_seconds=30)
        capped = await process(message(tenant, incident_id), delivery())
        assert capped == RetryLater(30.0)

        server.script = lambda _n, _r: (503, {"Retry-After": "4"})
        other = await make_tenant(factory)
        await add_destination(factory, other, server.url)
        second = await make_incident(factory, other)
        assert await process(message(other, second), delivery()) == RetryLater(4.0)


async def test_a_dead_letter_replayed_by_an_operator_sends_again(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    with receiver() as server:
        server.script = lambda n, _r: (404, {}) if n == 1 else (200, {})
        await add_destination(factory, tenant, server.url)
        incident_id = await make_incident(factory, tenant)
        process = processor(postgres, factory)
        assert isinstance(await process(message(tenant, incident_id), delivery()), GiveUp)
        # A replay starts again at attempt 1.
        assert await process(message(tenant, incident_id), delivery()) == Processed()
        assert len(server.requests) == 2
    [row] = await rows(factory, tenant, incident_id)
    assert (row.status, row.attempts) == ("sent", 1)


async def test_evidence_that_is_ready_in_time_is_sent_after_a_short_wait(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    with receiver() as server:
        await add_destination(factory, tenant, server.url)
        incident_id = await make_incident(factory, tenant, evidence_status="pending")
        process = processor(postgres, factory, alerts_evidence_wait_seconds=5.0)
        started = time.monotonic()
        first = await process(message(tenant, incident_id), delivery())
        assert isinstance(first, RetryLater)
        assert first.delay_seconds <= 0.1
        assert server.requests == []
        # The worker is free meanwhile: this took no time.
        assert time.monotonic() - started < 1.0

        await set_incident(factory, tenant, incident_id, evidence_status="ready")
        assert await process(message(tenant, incident_id), delivery(2)) == Processed()
        [request] = server.requests
    assert request.json()["evidence"]["status"] == "ready"


async def test_evidence_that_never_arrives_is_waited_for_once_then_sent_labelled(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    with receiver() as server:
        await add_destination(factory, tenant, server.url)
        incident_id = await make_incident(factory, tenant, evidence_status="pending")
        process = processor(postgres, factory, alerts_evidence_wait_seconds=0.3)
        attempt = 1
        deadline = time.monotonic() + 5
        while True:
            outcome = await process(message(tenant, incident_id), delivery(attempt))
            if outcome == Processed():
                break
            assert isinstance(outcome, RetryLater)
            assert time.monotonic() < deadline
            await asyncio.sleep(outcome.delay_seconds)
            attempt += 1
        [request] = server.requests
    assert attempt > 1
    body = request.json()
    assert body["evidence"]["status"] == "pending"
    assert body["evidence"]["rows"] == []


async def test_evidence_that_failed_is_sent_at_once_with_its_status(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    with receiver() as server:
        await add_destination(factory, tenant, server.url)
        incident_id = await make_incident(factory, tenant, evidence_status="unavailable")
        outcome = await processor(postgres, factory, alerts_evidence_wait_seconds=30.0)(
            message(tenant, incident_id), delivery()
        )
        assert outcome == Processed()
        assert server.requests[0].json()["evidence"]["status"] == "unavailable"


def test_the_evidence_wait_cannot_be_set_above_its_hard_maximum(postgres: Postgres) -> None:
    assert alert_settings(
        postgres, alerts_evidence_wait_seconds=60.0, alerts_evidence_poll_seconds=2.0
    )
    with pytest.raises(ValueError, match="alerts_evidence_wait_seconds"):
        alert_settings(postgres, alerts_evidence_wait_seconds=61.0)


async def test_slack_destinations_get_a_slack_message_with_masked_text_only(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    with receiver() as server:
        await add_destination(factory, tenant, server.url, kind="slack")
        incident_id = await make_incident(factory, tenant)
        await processor(postgres, factory)(message(tenant, incident_id), delivery())
        [request] = server.requests
    body = request.json()
    assert body["text"].startswith("HawkXDR incident opened: HIGH")
    assert "x-hawkxdr-signature" not in request.headers
    assert ACTOR not in request.body.decode()
    assert "EMAIL_ADDRESS" in request.body.decode()


async def test_an_unreadable_secret_is_a_final_failure_that_names_only_the_destination(
    postgres: Postgres,
    factory: SessionFactory,
    tenant: Tenant,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    caplog.set_level(logging.DEBUG)
    with receiver() as server:
        added = await add_destination(factory, tenant, server.url)
        async with tenant_session(factory, tenant.org_id) as session:
            await session.execute(
                text("UPDATE alert_destinations SET master_key_version = 2 WHERE id = :id"),
                {"id": added.destination_id},
            )
        incident_id = await make_incident(factory, tenant)
        outcome = await processor(postgres, factory)(message(tenant, incident_id), delivery())
        assert isinstance(outcome, GiveUp)
        assert server.requests == []
    logged = caplog.text + capsys.readouterr().out
    assert str(added.destination_id) in logged
    assert "secret-path-4f2a" not in logged
    assert server.url not in logged


async def test_secrets_never_appear_in_logs_for_any_outcome(
    postgres: Postgres,
    factory: SessionFactory,
    tenant: Tenant,
    caplog: pytest.LogCaptureFixture,
    capsys: pytest.CaptureFixture[str],
) -> None:
    caplog.set_level(logging.DEBUG)
    with receiver() as server:
        server.script = lambda n, _r: (500, {}) if n == 1 else (404, {})
        added = await add_destination(factory, tenant, server.url)
        incident_id = await make_incident(factory, tenant)
        process = processor(postgres, factory)
        await process(message(tenant, incident_id), delivery())
        await asyncio.sleep(0.3)
        await process(message(tenant, incident_id), delivery(2))
    assert added.signing_key is not None
    logged = caplog.text + capsys.readouterr().out
    assert str(added.destination_id) in logged  # the ID is what is logged
    for secret in (server.url, "secret-path-4f2a", added.signing_key, added.signing_key[6:]):
        assert secret not in logged


async def test_a_ciphertext_moved_to_another_destination_or_field_does_not_decrypt(
    factory: SessionFactory, tenant: Tenant
) -> None:
    box = SecretBox(bytes.fromhex(MASTER_KEY), 1)
    with receiver() as server:
        first = await add_destination(factory, tenant, server.url)
        second = await add_destination(factory, tenant, server.url)
    a = await destinations.load(factory, tenant.org_id, first.destination_id)
    b = await destinations.load(factory, tenant.org_id, second.destination_id)
    assert destinations.decrypt(box, a).url == server.url
    assert a.signing_key_ciphertext is not None
    swaps: list[dict[str, bytes | None]] = [
        {"url_ciphertext": b.url_ciphertext},
        {"signing_key_ciphertext": b.signing_key_ciphertext},
        {"url_ciphertext": a.signing_key_ciphertext},
        {"signing_key_ciphertext": a.url_ciphertext},
    ]
    for swap in swaps:
        for name, value in swap.items():
            setattr(a, name, value)
        with pytest.raises(destinations.DestinationSecretError):
            destinations.decrypt(box, a)
        a = await destinations.load(factory, tenant.org_id, first.destination_id)
    other_org = SecretBox(bytes.fromhex(MASTER_KEY), 1)
    a.org_id = (await make_tenant(factory)).org_id
    with pytest.raises(destinations.DestinationSecretError):
        destinations.decrypt(other_org, a)


async def test_one_tenant_cannot_read_anothers_destinations_or_deliveries(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant, other_tenant: Tenant
) -> None:
    with receiver() as server:
        await add_destination(factory, tenant, server.url, name="mine")
        await add_destination(factory, other_tenant, server.url, name="theirs")
        incident_id = await make_incident(factory, tenant)
        other_incident = await make_incident(factory, other_tenant)
        process = processor(postgres, factory)
        await process(message(tenant, incident_id), delivery())
        await process(message(other_tenant, other_incident), delivery())

    async with tenant_session(factory, tenant.org_id) as session:
        names = list(await session.scalars(select(AlertDestination.name)))
        orgs = set(await session.scalars(select(AlertDelivery.org_id)))
    assert "theirs" not in names
    assert "mine" in names
    assert orgs == {tenant.org_id}
    assert [d["name"] for d in await destinations.list_destinations(factory, tenant.org_id)] == [
        "seed",
        "mine",
    ]
    # And the other tenant's message never reaches this tenant's destination.
    assert len(server.requests) == 2
    with pytest.raises(Exception, match="not found"):
        await destinations.set_enabled(
            factory, tenant.org_id, (await _first(factory, other_tenant)), False
        )


async def _first(factory: SessionFactory, tenant: Tenant) -> UUID:
    async with tenant_session(factory, tenant.org_id) as session:
        found = await session.scalar(
            select(AlertDestination.id).where(AlertDestination.name == "theirs")
        )
    assert found is not None
    return found


async def test_a_message_that_is_not_about_an_incident_is_ignored(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    announcement = message(tenant, UUID(int=1)).model_copy(update={"type": "ai.tool_call"})
    assert await processor(postgres, factory)(announcement, delivery()) == Processed()


async def test_a_missing_incident_is_a_permanent_error(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    from hawkxdr.workers.processing import PermanentError

    with pytest.raises(PermanentError):
        await processor(postgres, factory)(message(tenant, UUID(int=2)), delivery())


def test_json_is_canonical_so_the_signature_covers_exact_bytes() -> None:
    from hawkxdr.alerts.payload import encode

    assert encode({"b": 1, "a": [1, 2]}) == b'{"a":[1,2],"b":1}'
    assert json.loads(encode({"é": "ü"})) == {"é": "ü"}
