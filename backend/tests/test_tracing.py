"""One trace per request from intake to worker, carrying identifiers only."""

import json
import logging
from collections import Counter
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import pytest
import structlog
from opentelemetry import trace
from opentelemetry.instrumentation.utils import suppress_instrumentation
from opentelemetry.sdk.trace import ReadableSpan
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from hawkxdr.core import tracing
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.logging import configure_logging
from hawkxdr.core.settings import TracingSettings
from hawkxdr.event_bus import Envelope
from hawkxdr_sdk import Signer
from tests.conftest import Postgres, Tenant, client_for
from tests.pipeline import (
    Pipeline,
    counting_registry,
    empty_outbox,
    eventually,
    outbox,
    processed,
)

SECRET_VALUE = "attribute-value-that-must-never-be-traced"


@pytest.fixture
def spans() -> Iterator[InMemorySpanExporter]:
    exporter = InMemorySpanExporter()
    tracing.shutdown()
    tracing.configure("test", exporter=exporter)
    yield exporter
    tracing.shutdown()


@pytest.fixture
async def pipeline(postgres: Postgres, redis_url: str, tmp_path: Path, tenant: Tenant) -> Pipeline:
    await empty_outbox(postgres)
    return Pipeline(postgres, redis_url, f"test:{uuid4().hex}", tmp_path / "heartbeat")


def body_of(count: int) -> bytes:
    events = [
        {
            "event_id": uuid4().hex,
            "type": "ai.tool_call",
            "occurred_at": datetime.now(UTC).isoformat(),
            "actor": {"type": "agent", "id": SECRET_VALUE},
            "attributes": {"note": SECRET_VALUE},
        }
        for _ in range(count)
    ]
    return json.dumps({"events": events}).encode()


async def run_pipeline(
    pipeline: Pipeline,
    factory: SessionFactory,
    tenant: Tenant,
    body: bytes,
    headers: dict[str, str],
) -> str:
    """Send ``body`` through intake, relay and worker and return the trace ID."""
    signer = Signer(tenant.key.raw, tenant.secret.key_id, tenant.secret.raw)
    async with client_for(pipeline.api()) as client:
        response = await client.post(
            "/v1/events",
            content=body,
            headers={**signer.headers("POST", "/v1/events", body), **headers},
        )
    assert response.status_code == 202, response.text
    # The test's own queries must not show up among the pipeline's spans.
    with suppress_instrumentation():
        rows = await outbox(factory, tenant)
    ids = [UUID(row.payload["event_row_id"]) for row in rows if row.topic == "events.received"]

    async def done() -> bool:
        with suppress_instrumentation():
            return len(await processed(factory, tenant, ids)) == len(ids)

    async with pipeline.running_relay(), pipeline.running_worker(counting_registry(Counter())):
        await eventually(done)
    return str(response.headers["x-hawkxdr-trace-id"])


def named(exporter: InMemorySpanExporter, name: str) -> list[ReadableSpan]:
    return [span for span in exporter.get_finished_spans() if span.name == name]


async def test_a_batch_is_one_connected_trace_with_a_branch_per_event(
    spans: InMemorySpanExporter, pipeline: Pipeline, factory: SessionFactory, tenant: Tenant
) -> None:
    spans.clear()  # Setting up the tenant was traced too.
    # A client's own trace context is ignored.
    theirs = "ab" * 16
    headers = {"traceparent": f"00-{theirs}-{'cd' * 8}-01"}
    trace_id = await run_pipeline(pipeline, factory, tenant, body_of(2), headers)
    assert trace_id != theirs

    by_id = {s.context.span_id: s for s in spans.get_finished_spans() if s.context}
    processes = named(spans, "events.process")
    assert len(processes) == 2
    for process in processes:
        chain = [process]
        while chain[-1].parent is not None:
            chain.append(by_id[chain[-1].parent.span_id])
        assert [s.name for s in chain] == ["events.process", "events.publish", "POST /v1/events"]
        assert {trace.format_trace_id(s.context.trace_id) for s in chain if s.context} == {trace_id}
        assert dict(process.attributes or {})["hawkxdr.outcome"] == "processed"
    [batch] = named(spans, "relay.publish_batch")
    assert len(batch.links) == 2
    # Database and Redis work appears inside the trace; idle polling does not.
    children = [s for s in spans.get_finished_spans() if s.parent and s.parent.span_id in by_id]
    assert {"INSERT", "SET"} <= {s.name.split()[0] for s in children}
    # Nothing starts a trace of its own but the request and the relay's batch.
    roots = {s.name for s in spans.get_finished_spans() if s.parent is None}
    assert roots == {"POST /v1/events", "relay.publish_batch"}


async def test_spans_carry_no_secrets_or_event_data(
    spans: InMemorySpanExporter, pipeline: Pipeline, factory: SessionFactory, tenant: Tenant
) -> None:
    await run_pipeline(pipeline, factory, tenant, body_of(1), {})
    finished = spans.get_finished_spans()
    assert finished
    exported = "".join(span.to_json() for span in finished)
    for forbidden in (SECRET_VALUE, tenant.key.raw, tenant.secret.raw, "INSERT INTO", "Bearer"):
        assert forbidden not in exported
    for span in finished:
        assert set(span.attributes or {}) <= tracing.ALLOWED_ATTRIBUTES
        assert not span.events


async def test_exception_messages_are_not_exported(spans: InMemorySpanExporter) -> None:
    with pytest.raises(ValueError, match="quoted"), tracing.tracer().start_as_current_span("x"):
        raise ValueError(f"quoted {SECRET_VALUE}")
    [span] = spans.get_finished_spans()
    assert SECRET_VALUE not in span.to_json()


def test_logs_inside_a_span_carry_its_ids(
    spans: InMemorySpanExporter, capsys: pytest.CaptureFixture[str]
) -> None:
    root = logging.getLogger()
    handlers, level = root.handlers, root.level
    try:
        configure_logging("INFO")
        with tracing.tracer().start_as_current_span("x") as span:
            structlog.get_logger("test").info("inside")
        structlog.get_logger("test").info("outside")
    finally:
        root.handlers, root.level = handlers, level
    inside, outside = (json.loads(line) for line in capsys.readouterr().err.splitlines())
    assert inside["trace_id"] == trace.format_trace_id(span.get_span_context().trace_id)
    assert inside["span_id"] == trace.format_span_id(span.get_span_context().span_id)
    assert "trace_id" not in outside


async def test_without_an_endpoint_nothing_is_traced_and_nothing_breaks(
    pipeline: Pipeline, factory: SessionFactory, tenant: Tenant, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    tracing.shutdown()
    signer = Signer(tenant.key.raw, tenant.secret.key_id, tenant.secret.raw)
    body = body_of(1)
    async with client_for(pipeline.api()) as client:
        response = await client.post(
            "/v1/events", content=body, headers=signer.headers("POST", "/v1/events", body)
        )
    assert response.status_code == 202
    assert "x-hawkxdr-trace-id" not in response.headers
    [row] = [r for r in await outbox(factory, tenant) if r.topic == "events.received"]
    assert "traceparent" not in row.payload
    async with pipeline.relay() as relay, pipeline.bus() as bus:
        await relay.publish_batch()
        [delivery] = await bus.consume("a", 1, 0.01)
    assert Envelope.model_validate_json(delivery.body).traceparent is None
    assert b"traceparent" not in delivery.body


def test_tracing_is_switched_by_the_standard_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_SDK_DISABLED"):
        monkeypatch.delenv(name, raising=False)
    assert not TracingSettings().enabled
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://collector:4318")
    assert TracingSettings().enabled
    monkeypatch.setenv("OTEL_SDK_DISABLED", "true")
    assert not TracingSettings().enabled
