"""OpenTelemetry tracing, off unless an OTLP endpoint is configured.

Spans carry identifiers and outcomes only. Every span passes through an allowlist
before export, so SQL, Redis arguments, URLs, headers and exception messages,
which can quote tenant data or secrets, never leave the process.

Trace context travels with an event as a W3C ``traceparent``. Context sent by a
client is ignored: it is unauthenticated input.
"""

import os
from collections.abc import Mapping, Sequence

from fastapi import FastAPI
from opentelemetry import propagate, trace
from opentelemetry.context import Context
from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.instrumentation.redis import RedisInstrumentor
from opentelemetry.instrumentation.sqlalchemy.engine import EngineTracer
from opentelemetry.metrics import Counter, Histogram, NoOpMeter
from opentelemetry.propagators.textmap import (
    CarrierT,
    Getter,
    Setter,
    TextMapPropagator,
    default_getter,
    default_setter,
)
from opentelemetry.sdk.metrics import MeterProvider
from opentelemetry.sdk.metrics.export import MetricReader, PeriodicExportingMetricReader
from opentelemetry.sdk.resources import SERVICE_NAME, Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import (
    BatchSpanProcessor,
    SimpleSpanProcessor,
    SpanExporter,
    SpanExportResult,
)
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator
from opentelemetry.util.types import AttributeValue
from redis.asyncio import Redis
from sqlalchemy.engine import Engine

from hawkxdr.core.settings import TracingSettings

ALLOWED_ATTRIBUTES = frozenset(
    {
        "hawkxdr.org_id",
        "hawkxdr.app_id",
        "hawkxdr.message_id",
        "hawkxdr.event_row_id",
        "hawkxdr.event_type",
        "hawkxdr.outcome",
        "hawkxdr.attempt",
        "hawkxdr.count",
        "hawkxdr.destination_id",
        "hawkxdr.destination_kind",
        "hawkxdr.incident_id",
        "hawkxdr.alert_kind",
        "hawkxdr.alert_result",
        "hawkxdr.mcp.server",
        "hawkxdr.mcp.tool",
        "hawkxdr.mcp.decision_reason",
        "hawkxdr.mcp.result_error",
        "hawkxdr.mcp.args_decision",
        "hawkxdr.mcp.guard_action",
        "hawkxdr.investigator.result_code",
        "hawkxdr.investigator.action",
        "hawkxdr.investigator.input_tokens",
        "hawkxdr.investigator.output_tokens",
        "hawkxdr.investigator.provider",
        "hawkxdr.investigator.model",
        "hawkxdr.investigator.budget",
        "http.method",
        "http.request.method",
        "http.route",
        "http.status_code",
        "http.response.status_code",
        "db.system",
        "db.system.name",
        "db.operation",
        "db.operation.name",
    }
)

_EXCLUDED_URLS = "/healthz,/readyz"
_SCOPE = "hawkxdr"
_w3c = TraceContextTextMapPropagator()


class _IgnoreIncoming(TextMapPropagator):
    """Read no context from requests and add none to outgoing ones."""

    def extract(
        self,
        carrier: CarrierT,
        context: Context | None = None,
        getter: Getter[CarrierT] = default_getter,
    ) -> Context:
        return Context() if context is None else context

    def inject(
        self,
        carrier: CarrierT,
        context: Context | None = None,
        setter: Setter[CarrierT] = default_setter,
    ) -> None:
        return None

    @property
    def fields(self) -> set[str]:
        return set()


_provider: TracerProvider | None = None
_meter_provider: MeterProvider | None = None


def _redact(span: ReadableSpan) -> ReadableSpan:
    attributes: Mapping[str, AttributeValue] = span.attributes or {}
    return ReadableSpan(
        name=span.name,
        context=span.context,
        parent=span.parent,
        resource=span.resource,
        attributes={k: v for k, v in attributes.items() if k in ALLOWED_ATTRIBUTES},
        links=[trace.Link(link.context) for link in span.links],
        kind=span.kind,
        status=trace.Status(span.status.status_code),
        start_time=span.start_time,
        end_time=span.end_time,
        instrumentation_scope=span.instrumentation_scope,
    )


class _RedactingExporter(SpanExporter):
    """Strip everything not on the allowlist, including span events."""

    def __init__(self, exporter: SpanExporter) -> None:
        self._exporter = exporter

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        return self._exporter.export([_redact(span) for span in spans])

    def shutdown(self) -> None:
        self._exporter.shutdown()

    def force_flush(self, timeout_millis: int = 30_000) -> bool:
        return self._exporter.force_flush(timeout_millis)


def configure(
    service_name: str,
    *,
    exporter: SpanExporter | None = None,
    metric_reader: MetricReader | None = None,
) -> None:
    """Turn tracing on for this process, once, if the environment asks for it.

    ``OTEL_EXPORTER_OTLP_ENDPOINT`` (or the traces-specific one) turns it on and
    ``OTEL_SDK_DISABLED=true`` off. The SDK reads the sampler, batching and
    exporter variables itself. Passing ``exporter`` turns it on for tests.

    Metrics are exported only if ``OTEL_EXPORTER_OTLP_METRICS_ENDPOINT`` is set (or a
    ``metric_reader`` is passed, for tests); otherwise counters do nothing.
    """
    global _provider, _meter_provider
    # Never read trace context from incoming requests.
    propagate.set_global_textmap(_IgnoreIncoming())
    if _provider is not None:
        return
    settings = TracingSettings()
    if exporter is None and not settings.enabled:
        return
    attributes = {} if settings.otel_service_name else {SERVICE_NAME: service_name}
    provider = TracerProvider(resource=Resource.create(attributes))
    if exporter is None:
        provider.add_span_processor(BatchSpanProcessor(_RedactingExporter(OTLPSpanExporter())))
    else:
        provider.add_span_processor(SimpleSpanProcessor(_RedactingExporter(exporter)))
    _provider = provider
    reader = metric_reader
    if reader is None and os.environ.get("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT"):
        reader = PeriodicExportingMetricReader(OTLPMetricExporter())
    if reader is not None:
        _meter_provider = MeterProvider(
            resource=Resource.create(attributes), metric_readers=[reader]
        )


def shutdown() -> None:
    """Export what is buffered and turn tracing off. Safe to call when it is off."""
    global _provider, _meter_provider
    if _provider is not None:
        _provider.shutdown()
        _provider = None
    if _meter_provider is not None:
        _meter_provider.shutdown()
        _meter_provider = None


def flush() -> None:
    """Export what is buffered, before the process exits."""
    if _provider is not None:
        _provider.force_flush(5_000)
    if _meter_provider is not None:
        _meter_provider.force_flush(5_000)


def counter(name: str, description: str) -> Counter:
    """Return a counter. It does nothing while metrics are off."""
    if _meter_provider is None:
        return NoOpMeter(_SCOPE).create_counter(name, description=description)
    return _meter_provider.get_meter(_SCOPE).create_counter(name, description=description)


def histogram(name: str, description: str, unit: str = "") -> Histogram:
    """Return a histogram. It does nothing while metrics are off."""
    if _meter_provider is None:
        return NoOpMeter(_SCOPE).create_histogram(name, unit=unit, description=description)
    return _meter_provider.get_meter(_SCOPE).create_histogram(
        name, unit=unit, description=description
    )


def tracer() -> trace.Tracer:
    """Return the platform's tracer; its spans do nothing while tracing is off."""
    if _provider is None:
        return trace.NoOpTracer()
    return _provider.get_tracer(_SCOPE)


def traceparent(context: Context | None = None) -> str | None:
    """Return the W3C ``traceparent`` of the current span, or of ``context``."""
    carrier: dict[str, str] = {}
    _w3c.inject(carrier, context)
    return carrier.get("traceparent")


def context_from(value: object) -> Context:
    """Return a context continuing ``value``, or an empty one if it is not valid."""
    carrier = {"traceparent": value} if isinstance(value, str) else {}
    return _w3c.extract(carrier, Context())


def links_to(contexts: Sequence[Context]) -> list[trace.Link]:
    """Return a link to the span of each context that has one."""
    spans = (trace.get_current_span(context).get_span_context() for context in contexts)
    return [trace.Link(span) for span in spans if span.is_valid]


def instrument_api(app: FastAPI) -> None:
    """Start a server span for every request except the health probes."""
    if _provider is not None:
        FastAPIInstrumentor.instrument_app(
            app,
            tracer_provider=_provider,
            excluded_urls=_EXCLUDED_URLS,
            exclude_spans=["receive", "send"],
        )


def instrument_engine(engine: Engine) -> None:
    """Trace the statements of one SQLAlchemy engine."""
    if _provider is not None:
        # SQLAlchemyInstrumentor instruments only one engine per process.
        counter = NoOpMeter(_SCOPE).create_up_down_counter("db.client.connection.count")
        EngineTracer(_provider.get_tracer(_SCOPE), engine, counter)  # type: ignore[no-untyped-call]


def instrument_redis(client: Redis) -> None:
    """Trace the commands of one Redis client."""
    if _provider is not None:
        RedisInstrumentor.instrument_client(client, tracer_provider=_provider)
