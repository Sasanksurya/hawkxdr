"""Request ID propagation and access logging."""

import re
import time
from uuid import uuid4

import structlog
from opentelemetry import trace
from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

HEADER = "x-request-id"
# Lets a caller, or the gate check, find the request's trace.
TRACE_HEADER = "x-hawkxdr-trace-id"
# A caller-supplied ID is logged and echoed, so only a safe shape is accepted.
_SAFE_ID = re.compile(r"[A-Za-z0-9._-]{1,128}")
log = structlog.get_logger(__name__)


class RequestContextMiddleware:
    """Bind ``request_id`` to the log context and return it to the caller."""

    def __init__(self, app: ASGIApp) -> None:
        """Wrap ``app``."""
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Handle one ASGI connection."""
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        supplied = Headers(scope=scope).get(HEADER, "")
        request_id = supplied if _SAFE_ID.fullmatch(supplied) else uuid4().hex
        status_code = 500

        async def send_with_id(message: Message) -> None:
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = message["status"]
                headers = MutableHeaders(scope=message)
                headers[HEADER] = request_id
                span = trace.get_current_span().get_span_context()
                if span.is_valid:
                    headers[TRACE_HEADER] = trace.format_trace_id(span.trace_id)
            await send(message)

        started = time.perf_counter()
        with structlog.contextvars.bound_contextvars(request_id=request_id):
            try:
                await self.app(scope, receive, send_with_id)
            except Exception:
                log.exception("request_failed", method=scope["method"], path=scope["path"])
                raise
            finally:
                log.info(
                    "request_completed",
                    method=scope["method"],
                    path=scope["path"],
                    status=status_code,
                    duration_ms=round((time.perf_counter() - started) * 1000, 2),
                )
