"""Alerts through the real bus and workers, spans and counters, and the admin commands."""

import json
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from opentelemetry.sdk.metrics.export import InMemoryMetricReader, NumberDataPoint
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from sqlalchemy import select

from hawkxdr.alerts.processor import AlertProcessor
from hawkxdr.alerts.pseudonyms import Pseudonymizer
from hawkxdr.alerts.sender import Sender
from hawkxdr.alerts.ssrf import Transport
from hawkxdr.alerts.webhook_signing import verify
from hawkxdr.core import tracing
from hawkxdr.core.crypto import SecretBox
from hawkxdr.core.db.engine import SessionFactory, create_engine, create_session_factory
from hawkxdr.core.db.models import AlertDelivery
from hawkxdr.core.db.session import tenant_session
from hawkxdr.event_bus import create_bus
from hawkxdr.tenants import service
from hawkxdr.workers import HandlerRegistry
from hawkxdr.workers.runner import Worker
from hawkxdr_sdk import HawkXDRClient, Signer
from tests.alerts_support import Receiver, add_destination, alert_settings, receiver
from tests.conftest import MASTER_KEY, Postgres, Tenant, client_for, make_tenant
from tests.pipeline import Pipeline, empty_outbox, eventually, running
from tests.test_event_bus import cli
from tests.test_incidents import found

ACTOR = "carol.private-account-91c3"
SOURCE = "198.51.100.77"


async def send_failed_logins(pipeline: Pipeline, tenant: Tenant, count: int) -> None:
    signer = Signer(tenant.key.raw, tenant.secret.key_id, tenant.secret.raw)
    async with (
        client_for(pipeline.api()) as api,
        HawkXDRClient("http://test", signer, transport=api._transport) as client,
    ):
        results = await client.send_events(
            [
                {
                    "event_id": uuid4().hex,
                    "type": "auth.login_failed",
                    "occurred_at": datetime.now(UTC).isoformat(),
                    "actor": {"type": "user", "id": ACTOR},
                    "source": SOURCE,
                }
                for _ in range(count)
            ]
        )
    assert [result.status for result in results] == ["accepted"] * count


@asynccontextmanager
async def running_alerts(pipeline: Pipeline, **changes: Any) -> AsyncIterator[None]:
    """Run the alerts process, as ``hawkxdr.alerts.__main__`` builds it, on the pipeline's bus."""
    settings = alert_settings(
        pipeline.postgres,
        redis_url=pipeline.redis_url,
        event_stream=pipeline.stream,
        worker_block_seconds=0.02,
        worker_retry_base_seconds=0.2,
        heartbeat_file=pipeline.heartbeat.with_name("alerts-heartbeat"),
        **changes,
    )
    engine = create_engine(settings)
    sessions = create_session_factory(engine)
    transport = Transport(
        allow_insecure=True,
        connect_timeout=1,
        total_timeout=3,
        max_response_bytes=1024,
    )
    processor = AlertProcessor(
        settings,
        sessions,
        SecretBox(bytes.fromhex(MASTER_KEY), 1),
        Sender(transport),
        Pseudonymizer(bytes.fromhex(MASTER_KEY)),
    )
    bus = create_bus(
        settings,
        block_seconds=0.02,
        group=settings.alerts_consumer_group,
        new_messages_only=True,
    )
    worker = Worker(settings, bus, sessions, HandlerRegistry(), processor)
    try:
        # The group must exist before anything is published, as it does in production.
        await bus.ensure_group()
        async with running(worker.run):
            yield
    finally:
        await bus.close()
        await engine.dispose()


async def test_five_failed_logins_make_one_incident_and_one_signed_alert(
    postgres: Postgres, redis_url: str, tmp_path: Path, factory: SessionFactory
) -> None:
    await empty_outbox(postgres)
    tenant = await make_tenant(factory)
    await empty_outbox(postgres)
    pipeline = Pipeline(postgres, redis_url, f"test:{uuid4().hex}", tmp_path / "heartbeat")
    spans, reader = InMemorySpanExporter(), InMemoryMetricReader()
    tracing.shutdown()
    tracing.configure("test", exporter=spans, metric_reader=reader)
    try:
        with receiver() as server:
            added = await add_destination(factory, tenant, server.url)
            await send_failed_logins(pipeline, tenant, 5)

            async def alerted() -> bool:
                return len(server.requests) >= 1

            async with (
                running_alerts(pipeline),
                pipeline.running_relay(),
                pipeline.running_worker(),
            ):
                await eventually(alerted)
                # Let any wrong second alert arrive, and the evidence finish.
                await eventually(lambda: _ready(factory, tenant))
                async with tenant_session(factory, tenant.org_id) as session:
                    await session.execute(select(1))
                await _settle(server)
            requests = list(server.requests)
        finished = spans.get_finished_spans()
        metrics = reader.get_metrics_data()
        assert metrics is not None
    finally:
        tracing.shutdown()

    [incident] = await found(factory, tenant)
    assert len(requests) == 1
    [request] = requests
    assert added.signing_key is not None
    assert verify(
        added.signing_key,
        request.headers["x-hawkxdr-signature"],
        request.body,
        int(datetime.now(UTC).timestamp()),
    )
    text = request.body.decode()
    assert ACTOR not in text
    assert SOURCE not in text
    assert "private-account" not in text
    body = request.json()
    assert body["incident"]["id"] == str(incident.id)
    assert body["incident"]["subject"].startswith("actor_")
    assert body["incident"]["item_count"] == 5
    async with tenant_session(factory, tenant.org_id) as session:
        deliveries = list(await session.scalars(select(AlertDelivery)))
    live = [d for d in deliveries if d.incident_id == incident.id]
    assert [(d.status, d.severity) for d in live] == [("sent", incident.severity)]

    [deliver] = [span for span in finished if span.name == "alerts.deliver"]
    assert dict(deliver.attributes or {}) == {
        "hawkxdr.destination_id": str(added.destination_id),
        "hawkxdr.destination_kind": "webhook",
        "hawkxdr.alert_kind": "opened",
        "hawkxdr.attempt": 1,
        "hawkxdr.alert_result": "sent",
        "http.response.status_code": 200,
    }
    everything = json.dumps([span.to_json() for span in finished]) + str(metrics.to_json())
    for secret in (server.url, "secret-path-4f2a", added.signing_key, ACTOR, SOURCE):
        assert secret not in everything
    points = [
        point
        for resource in metrics.resource_metrics
        for scope in resource.scope_metrics
        for metric in scope.metrics
        if metric.name == "hawkxdr.alerts.deliveries"
        for point in metric.data.data_points
    ]
    [point] = points
    assert isinstance(point, NumberDataPoint)
    assert point.value == 1
    assert dict(point.attributes or {}) == {
        "destination_id": str(added.destination_id),
        "kind": "webhook",
        "attempt": 1,
        "result": "sent",
        "status_code": 200,
    }


async def _ready(factory: SessionFactory, tenant: Tenant) -> bool:
    records = await found(factory, tenant)
    return bool(records) and records[0].evidence_status == "ready"


async def _settle(server: Receiver) -> None:
    import asyncio

    await asyncio.sleep(1.0)


async def test_a_message_published_twice_is_still_one_alert(
    postgres: Postgres, redis_url: str, tmp_path: Path, factory: SessionFactory
) -> None:
    await empty_outbox(postgres)
    tenant = await make_tenant(factory)
    await empty_outbox(postgres)
    pipeline = Pipeline(postgres, redis_url, f"test:{uuid4().hex}", tmp_path / "heartbeat")
    with receiver() as server:
        await add_destination(factory, tenant, server.url)
        await send_failed_logins(pipeline, tenant, 5)
        async with (
            running_alerts(pipeline),
            pipeline.running_relay(),
            pipeline.running_worker(),
        ):
            await eventually(lambda: _sent(server))
            [incident] = await found(factory, tenant)
            async with pipeline.bus() as bus:
                from hawkxdr.event_bus import Envelope

                announcement = Envelope(
                    message_id=uuid4(),
                    org_id=tenant.org_id,
                    app_id=tenant.app_id,
                    event_row_id=incident.id,
                    received_at=datetime.now(UTC),
                    type="incident.opened",
                )
                await bus.publish([announcement, announcement])
            await _settle(server)
        assert len(server.requests) == 1


async def _sent(server: Receiver) -> bool:
    return bool(server.requests)


async def test_an_alerts_dead_letter_is_replayed_to_the_alerts_group(
    postgres: Postgres,
    redis_url: str,
    tmp_path: Path,
    factory: SessionFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await empty_outbox(postgres)
    tenant = await make_tenant(factory)
    await empty_outbox(postgres)
    monkeypatch.setenv("DATABASE_URL", postgres.app_url)
    pipeline = Pipeline(postgres, redis_url, f"test:{uuid4().hex}", tmp_path / "heartbeat")
    with receiver() as server:
        server.script = lambda n, _r: (404, {}) if n == 1 else (200, {})
        await add_destination(factory, tenant, server.url)
        await send_failed_logins(pipeline, tenant, 5)
        async with (
            running_alerts(pipeline),
            pipeline.running_relay(),
            pipeline.running_worker(),
        ):
            await eventually(lambda: _sent(server))

            async def dead() -> bool:
                return bool((await cli(pipeline, "dlq-list")).stdout.strip())

            await eventually(dead)
            [letter] = [
                json.loads(line) for line in (await cli(pipeline, "dlq-list")).stdout.splitlines()
            ]
            replayed = await cli(pipeline, "dlq-replay", letter["id"], "--group", "alerts")
            assert replayed.exit_code == 0

            async def twice() -> bool:
                return len(server.requests) == 2

            await eventually(twice)
    async with tenant_session(factory, tenant.org_id) as session:
        rows = list(
            await session.scalars(select(AlertDelivery).where(AlertDelivery.status == "sent"))
        )
    assert len(rows) == 1


@pytest.fixture
def cli_env(postgres: Postgres, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", postgres.app_url)
    monkeypatch.setenv("HAWKXDR_MASTER_KEY", MASTER_KEY)
    monkeypatch.setenv("ALERTS_ALLOW_INSECURE_DESTINATIONS", "true")


async def test_the_destination_commands(
    pipeline_for_cli: Pipeline,
    cli_env: None,
    factory: SessionFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pipeline = pipeline_for_cli
    org = await service.create_organization(factory, f"org-{uuid4().hex}")
    base = ("--org-id", str(org))
    with receiver() as server:
        secret_path = "secret-path-4f2a"
        added = await cli(
            pipeline,
            "alerts-add",
            *base,
            "--name",
            "ops",
            "--kind",
            "webhook",
            "--url-stdin",
            "--min-severity",
            "high",
            answer=server.url + "\n",
        )
        assert added.exit_code == 0, added.output
        lines = dict(line.split(": ", 1) for line in added.stdout.splitlines())
        assert lines["host"] == "127.0.0.1"
        signing_key = lines["signing_key"]
        assert signing_key.startswith("whsec_")
        assert secret_path not in added.output

        monkeypatch.setenv("SLACK_URL_FOR_TEST", server.url)
        slack = await cli(
            pipeline, "alerts-add", *base, "--name", "chat", "--kind", "slack",
            "--url-env", "SLACK_URL_FOR_TEST",
        )  # fmt: skip
        assert slack.exit_code == 1
        assert "not_slack_host" in slack.output

        listed = await cli(pipeline, "alerts-list", *base)
        assert secret_path not in listed.output
        assert signing_key not in listed.output
        assert server.url not in listed.output
        [row] = [json.loads(line) for line in listed.stdout.splitlines()]
        assert row["host"] == "127.0.0.1"
        assert row["enabled"] is True
        assert row["min_severity"] == "high"
        assert "url" not in row

        tested = await cli(
            pipeline, "alerts-test", *base, "--destination-id", lines["destination_id"]
        )
        assert tested.exit_code == 0, tested.output
        [request] = server.requests
        assert request.json()["type"] == "test"
        assert verify(
            signing_key,
            request.headers["x-hawkxdr-signature"],
            request.body,
            int(datetime.now(UTC).timestamp()),
        )
        assert secret_path not in tested.output
        assert signing_key not in tested.output

        off = await cli(
            pipeline, "alerts-disable", *base, "--destination-id", lines["destination_id"]
        )
        assert off.exit_code == 0
        assert json.loads((await cli(pipeline, "alerts-list", *base)).stdout)["enabled"] is False
        on = await cli(
            pipeline, "alerts-enable", *base, "--destination-id", lines["destination_id"]
        )
        assert on.exit_code == 0
        gone = await cli(
            pipeline, "alerts-remove", *base, "--destination-id", lines["destination_id"]
        )
        assert gone.exit_code == 0
        assert (await cli(pipeline, "alerts-list", *base)).stdout.strip() == ""
        missing = await cli(
            pipeline, "alerts-remove", *base, "--destination-id", lines["destination_id"]
        )
        assert missing.exit_code == 1


async def test_secrets_are_read_from_stdin_or_a_variable_never_an_argument(
    pipeline_for_cli: Pipeline, cli_env: None, factory: SessionFactory
) -> None:
    pipeline = pipeline_for_cli
    org = await service.create_organization(factory, f"org-{uuid4().hex}")
    base = ("--org-id", str(org), "--name", "x", "--kind", "webhook")
    argument = await cli(pipeline, "alerts-add", *base, "--url", "https://example.com/x")
    assert argument.exit_code == 2
    neither = await cli(pipeline, "alerts-add", *base)
    assert neither.exit_code == 2
    both = await cli(
        pipeline, "alerts-add", *base, "--url-stdin", "--url-env", "PATH", answer="x\n"
    )
    assert both.exit_code == 2
    unset = await cli(pipeline, "alerts-add", *base, "--url-env", "HAWKXDR_NOT_SET_ANYWHERE")
    assert unset.exit_code == 2


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com/x",
        "https://169.254.169.254/latest/meta-data",
        "https://user:pw@example.com/x",
        "https://example.com:8443/x",
    ],
)
async def test_the_cli_refuses_unsafe_destinations_in_production_mode(
    pipeline_for_cli: Pipeline,
    cli_env: None,
    factory: SessionFactory,
    monkeypatch: pytest.MonkeyPatch,
    url: str,
) -> None:
    monkeypatch.setenv("ALERTS_ALLOW_INSECURE_DESTINATIONS", "false")
    org = await service.create_organization(factory, f"org-{uuid4().hex}")
    refused = await cli(
        pipeline_for_cli, "alerts-add", "--org-id", str(org), "--name", "x", "--kind", "webhook",
        "--url-stdin", answer=url + "\n",
    )  # fmt: skip
    assert refused.exit_code == 1
    assert "refused" in refused.output
    assert url not in refused.output


@pytest.fixture
async def pipeline_for_cli(postgres: Postgres, redis_url: str, tmp_path: Path) -> Pipeline:
    return Pipeline(postgres, redis_url, f"test:{uuid4().hex}", tmp_path / "heartbeat")
