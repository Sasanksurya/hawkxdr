"""One delivery attempt: sign, send, and sort the answer into sent, retry or permanent.

Retried: timeouts and connection errors, 5xx, 408 and 429. Not retried: any other 4xx and
any 3xx (redirects are never followed), and a destination the policy refuses. A body is
never read for meaning, kept or logged, and no failure carries more than a short code.
"""

import email.utils
import time
from dataclasses import dataclass
from typing import Literal
from uuid import UUID

import structlog
from opentelemetry import trace

from hawkxdr.alerts.ssrf import DestinationRefused, Transport, TransportError
from hawkxdr.alerts.webhook_signing import (
    DELIVERY_HEADER,
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    signature_header,
)
from hawkxdr.core import tracing

RETRYABLE_STATUSES = frozenset({408, 429})
log = structlog.get_logger(__name__)


@dataclass(frozen=True, slots=True)
class Attempt:
    """The result of one attempt."""

    result: Literal["sent", "retry", "permanent"]
    status_code: int | None = None
    error: str | None = None
    """A short code, such as ``timeout`` or ``http_404``."""
    retry_after_seconds: float | None = None
    """What the receiver asked for, uncapped. Absent when it said nothing usable."""


def parse_retry_after(value: str | None, now: float) -> float | None:
    """Return the wait in seconds that a ``Retry-After`` header asks for, if valid."""
    if value is None:
        return None
    value = value.strip()
    if value.isascii() and value.isdigit():
        return float(int(value[:9]))
    try:
        moment = email.utils.parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        return None
    return max(0.0, moment.timestamp() - now)


def classify(status: int, retry_after: float | None) -> Attempt:
    """Sort an HTTP status."""
    if 200 <= status < 300:
        return Attempt("sent", status)
    if status in RETRYABLE_STATUSES or status >= 500:
        return Attempt("retry", status, f"http_{status}", retry_after)
    return Attempt("permanent", status, f"http_{status}")


class Sender:
    """Sends alerts through a :class:`Transport`."""

    def __init__(self, transport: Transport) -> None:
        """Use ``transport`` for every send."""
        self._transport = transport

    async def send(
        self,
        *,
        destination_id: UUID,
        destination_kind: str,
        incident_kind: str,
        url: str,
        signing_key: str | None,
        delivery_id: UUID,
        body: bytes,
        attempt: int,
    ) -> Attempt:
        """Make one attempt. Never raises for a delivery problem, and never quotes the URL."""
        now = int(time.time())
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "HawkXDR-Alerts/1",
            DELIVERY_HEADER: str(delivery_id),
            TIMESTAMP_HEADER: str(now),
        }
        if signing_key is not None:
            headers[SIGNATURE_HEADER] = signature_header(signing_key, now, body)
        with tracing.tracer().start_as_current_span(
            "alerts.deliver",
            kind=trace.SpanKind.CLIENT,
            attributes={
                "hawkxdr.destination_id": str(destination_id),
                "hawkxdr.destination_kind": destination_kind,
                "hawkxdr.alert_kind": incident_kind,
                "hawkxdr.attempt": attempt,
            },
        ) as span:
            result = await self._post(url, destination_kind, body, headers)
            span.set_attribute("hawkxdr.alert_result", result.result)
            if result.status_code is not None:
                span.set_attribute("http.response.status_code", result.status_code)
        tracing.counter("hawkxdr.alerts.deliveries", "Alert delivery attempts by result.").add(
            1,
            {
                "destination_id": str(destination_id),
                "kind": destination_kind,
                "attempt": attempt,
                "result": result.result,
                "status_code": result.status_code or 0,
            },
        )
        log.info(
            "alert_attempt",
            destination_id=str(destination_id),
            delivery_id=str(delivery_id),
            attempt=attempt,
            result=result.result,
            status_code=result.status_code,
            error=result.error,
        )
        return result

    async def _post(self, url: str, kind: str, body: bytes, headers: dict[str, str]) -> Attempt:
        try:
            response = await self._transport.post(url, kind, body, headers)
        except DestinationRefused as refused:
            return Attempt("permanent", error=refused.code[:40])
        except TransportError as failed:
            return Attempt("retry", error=failed.code[:40])
        except Exception:
            # Library errors can quote the URL: keep the class of failure out of reach too.
            return Attempt("retry", error="unexpected_error")
        return classify(response.status_code, parse_retry_after(response.retry_after, time.time()))
