"""Record and export the metrics of :mod:`hawkxdr.core.metric_catalogue`.

Off unless ``OTEL_EXPORTER_OTLP_METRICS_ENDPOINT`` is set. Recording is an in-memory update;
export runs on a background thread. Privacy is held twice: a label value that is not in the
catalogue is recorded as ``other``, and the exporter drops any metric, label or value that the
catalogue does not list. A process is identified by its service name and a random ID only:
``OTEL_SERVICE_NAME`` and ``OTEL_RESOURCE_ATTRIBUTES`` are not applied to metrics.

An endpoint that does not answer, as when the optional observability profile is not running,
is logged once and never affects the caller.
"""

import itertools
import logging
import os
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import replace
from typing import Any, cast
from uuid import uuid4

import structlog
from opentelemetry.exporter.otlp.proto.http.metric_exporter import OTLPMetricExporter
from opentelemetry.metrics import CallbackOptions, Counter, Histogram, Observation
from opentelemetry.sdk.metrics import AlwaysOffExemplarFilter, MeterProvider
from opentelemetry.sdk.metrics.export import (
    MetricExporter,
    MetricExportResult,
    MetricReader,
    MetricsData,
    PeriodicExportingMetricReader,
    ResourceMetrics,
    ScopeMetrics,
)
from opentelemetry.sdk.resources import SERVICE_INSTANCE_ID, SERVICE_NAME, Resource

from hawkxdr.core.metric_catalogue import CATALOGUE, OTHER, PROCESS_UP, Kind, Metric

EXPORT_INTERVAL_MILLIS = 15_000
"""Used unless ``OTEL_METRIC_EXPORT_INTERVAL`` is set."""
EXPORT_TIMEOUT_SECONDS = 2.0
GAUGE_FRESH_SECONDS = 20.0
"""A gauge not set again within this time is no longer reported, rather than reported stale."""

_SCOPE = "hawkxdr"
_OTLP_LOGGER = "opentelemetry.exporter.otlp.proto.http.metric_exporter"

log = structlog.get_logger(__name__)

_provider: MeterProvider | None = None
_counters: dict[str, Counter] = {}
_histograms: dict[str, Histogram] = {}
# Metric name, then label values, to the value and when it was set.
_gauges: dict[str, dict[tuple[tuple[str, str], ...], tuple[int, float]]] = {}


def _permitted(data: MetricsData) -> MetricsData:
    """Return ``data`` with only what the catalogue lists, and no exemplars."""
    resources: list[ResourceMetrics] = []
    for resource in data.resource_metrics:
        scopes: list[ScopeMetrics] = []
        for scope in resource.scope_metrics:
            kept: list[Any] = []
            for metric in scope.metrics:
                listed = CATALOGUE.get(metric.name)
                if listed is None:
                    continue
                points: list[Any] = [
                    replace(point, exemplars=[])
                    for point in metric.data.data_points
                    if listed.allows(dict(point.attributes or {}))
                ]
                if points:
                    kept.append(
                        replace(
                            metric,
                            description=listed.description,
                            unit=listed.unit,
                            data=replace(cast("Any", metric.data), data_points=points),
                        )
                    )
            if kept:
                scopes.append(replace(scope, metrics=kept))
        if scopes:
            identity = {
                key: value
                for key, value in resource.resource.attributes.items()
                if key in (SERVICE_NAME, SERVICE_INSTANCE_ID)
            }
            resources.append(
                replace(resource, resource=Resource(identity), scope_metrics=scopes, schema_url="")
            )
    return MetricsData(resource_metrics=resources)


class FilteringExporter(MetricExporter):
    """Export only catalogued data, and keep an unreachable endpoint quiet."""

    def __init__(self, exporter: MetricExporter) -> None:
        """Wrap ``exporter``. Temporality is cumulative, which Prometheus needs."""
        super().__init__()
        self._exporter = exporter
        self._failing = False

    def export(
        self, metrics_data: MetricsData, timeout_millis: float = 10_000, **kwargs: Any
    ) -> MetricExportResult:
        """Filter and send. A failure is logged when it starts and when it ends."""
        try:
            result = self._exporter.export(_permitted(metrics_data), timeout_millis, **kwargs)
        except Exception:
            result = MetricExportResult.FAILURE
        failing = result is not MetricExportResult.SUCCESS
        if failing != self._failing:
            self._failing = failing
            log.info("metrics_export_unavailable" if failing else "metrics_export_restored")
        return result

    def force_flush(self, timeout_millis: float = 10_000) -> bool:
        """Pass on to the wrapped exporter."""
        return self._exporter.force_flush(timeout_millis)

    def shutdown(self, timeout_millis: float = 30_000, **kwargs: Any) -> None:
        """Pass on to the wrapped exporter."""
        self._exporter.shutdown(timeout_millis, **kwargs)


def _otlp_reader() -> MetricReader:
    # Its own messages repeat at every interval while the endpoint is down, and can quote the
    # response. FilteringExporter says it once instead.
    logging.getLogger(_OTLP_LOGGER).setLevel(logging.CRITICAL + 1)
    interval = None if os.environ.get("OTEL_METRIC_EXPORT_INTERVAL") else EXPORT_INTERVAL_MILLIS
    return PeriodicExportingMetricReader(
        FilteringExporter(OTLPMetricExporter(timeout=EXPORT_TIMEOUT_SECONDS)),
        export_interval_millis=interval,
    )


def _observe(metric: Metric) -> Callable[[CallbackOptions], Iterable[Observation]]:
    def observe(_options: CallbackOptions) -> Iterable[Observation]:
        oldest = time.monotonic() - GAUGE_FRESH_SECONDS
        return [
            Observation(value, dict(labels))
            for labels, (value, at) in list(_gauges.get(metric.name, {}).items())
            if at >= oldest
        ]

    return observe


def start(service_name: str, *, reader: MetricReader | None = None, endpoint: bool = False) -> None:
    """Turn metrics on for this process, once.

    ``endpoint`` says that an OTLP metrics endpoint is configured. ``reader`` is for tests and
    turns metrics on without one.
    """
    global _provider
    if _provider is not None or (reader is None and not endpoint):
        return
    provider = MeterProvider(
        # Not Resource.create, which would add whatever the environment says.
        resource=Resource({SERVICE_NAME: service_name, SERVICE_INSTANCE_ID: uuid4().hex}),
        metric_readers=[reader or _otlp_reader()],
        exemplar_filter=AlwaysOffExemplarFilter(),
    )
    meter = provider.get_meter(_SCOPE)
    for metric in CATALOGUE.values():
        if metric is PROCESS_UP:
            meter.create_observable_gauge(
                metric.name,
                callbacks=[lambda _options: [Observation(1, {})]],
                description=metric.description,
            )
        elif metric.kind is Kind.GAUGE:
            meter.create_observable_gauge(
                metric.name, callbacks=[_observe(metric)], description=metric.description
            )
        elif metric.kind is Kind.COUNTER:
            _counters[metric.name] = meter.create_counter(
                metric.name, description=metric.description
            )
        else:
            _histograms[metric.name] = meter.create_histogram(
                metric.name,
                unit=metric.unit,
                description=metric.description,
                explicit_bucket_boundaries_advisory=metric.buckets,
            )
    _provider = provider


def enabled() -> bool:
    """Return whether this process exports metrics."""
    return _provider is not None


def shutdown() -> None:
    """Export what is buffered and turn metrics off. Safe to call when they are off."""
    global _provider
    if _provider is not None:
        provider, _provider = _provider, None
        provider.shutdown()
    _counters.clear()
    _histograms.clear()
    _gauges.clear()


def flush() -> None:
    """Export what is buffered, before the process exits."""
    if _provider is not None:
        _provider.force_flush(5_000)


def _labels(metric: Metric, given: Mapping[str, str]) -> dict[str, str]:
    """Return the metric's labels, each with its given value if that is listed."""
    return {
        name: value if (value := given.get(name, OTHER)) in allowed else OTHER
        for name, allowed in metric.labels.items()
    }


def add(metric: Metric, amount: int = 1, /, **labels: str) -> None:
    """Count ``amount`` on a counter."""
    if (counter := _counters.get(metric.name)) is not None:
        counter.add(amount, _labels(metric, labels))


def record(metric: Metric, value: float, /, **labels: str) -> None:
    """Record one value in a histogram."""
    if (histogram := _histograms.get(metric.name)) is not None:
        histogram.record(value, _labels(metric, labels))


def set_gauge(metric: Metric, value: int, /, **labels: str) -> None:
    """Set a gauge. It is reported until it is older than ``GAUGE_FRESH_SECONDS``."""
    if _provider is not None:
        key = tuple(_labels(metric, labels).items())
        _gauges.setdefault(metric.name, {})[key] = (value, time.monotonic())


def zero(metric: Metric, /, **fixed: str) -> None:
    """Start every series of a counter at 0, with the ``fixed`` labels held.

    So that a graph shows 0, not "No data", before the first event. Only for metrics with few
    combinations.
    """
    names = [name for name in metric.labels if name not in fixed]
    for values in itertools.product(*(sorted(metric.labels[name]) for name in names)):
        add(metric, 0, **fixed, **dict(zip(names, values, strict=True)))
