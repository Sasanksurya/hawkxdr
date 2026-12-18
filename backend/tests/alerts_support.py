"""Helpers for alert tests: a real local HTTP receiver, incidents, destinations, a processor."""

import json
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from uuid import UUID, uuid4

from hawkxdr.alerts import destinations
from hawkxdr.alerts.processor import AlertProcessor
from hawkxdr.alerts.pseudonyms import Pseudonymizer
from hawkxdr.alerts.sender import Sender
from hawkxdr.alerts.ssrf import Resolver, Transport
from hawkxdr.core.crypto import SecretBox
from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import IncidentEvidence, IncidentRecord
from hawkxdr.core.db.session import tenant_session
from hawkxdr.core.settings import AlertSettings
from hawkxdr.event_bus import Delivery, Envelope
from hawkxdr.guard.base import Severity
from tests.conftest import MASTER_KEY, Postgres, Tenant


@dataclass
class Received:
    """One request the receiver got."""

    path: str
    headers: dict[str, str]
    body: bytes

    def json(self) -> dict[str, Any]:
        loaded: dict[str, Any] = json.loads(self.body)
        return loaded


@dataclass
class Receiver:
    """A local server. ``script`` answers each request; the default is 200."""

    port: int
    requests: list[Received] = field(default_factory=list)
    script: Callable[[int, Received], tuple[int, dict[str, str]]] = lambda _n, _r: (200, {})

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}/hook/secret-path-4f2a"


@contextmanager
def receiver() -> Iterator[Receiver]:
    """Run a real HTTP server on a free port for the length of the block."""
    state: Receiver

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", 0))
            request = Received(
                self.path, {k.lower(): v for k, v in self.headers.items()}, self.rfile.read(length)
            )
            state.requests.append(request)
            status, headers = state.script(len(state.requests), request)
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return None

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    state = Receiver(port=server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield state
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)


def alert_settings(postgres: Postgres, **changes: Any) -> AlertSettings:
    """Return settings for a processor that may send to local receivers and retries quickly."""
    values: dict[str, Any] = {
        "database_url": postgres.app_url,
        "redis_url": "redis://127.0.0.1:1",
        "hawkxdr_master_key": MASTER_KEY,
        "alerts_allow_insecure_destinations": True,
        "alerts_retry_base_seconds": 0.05,
        "alerts_retry_max_seconds": 0.2,
        "alerts_evidence_wait_seconds": 0.0,
        "alerts_evidence_poll_seconds": 0.05,
        "worker_max_attempts": 1000,
        **changes,
    }
    return AlertSettings(**values)


def processor(
    postgres: Postgres,
    factory: SessionFactory,
    *,
    resolver: Resolver | None = None,
    **changes: Any,
) -> AlertProcessor:
    """Build an :class:`AlertProcessor` the way the alerts process does."""
    settings = alert_settings(postgres, **changes)
    kwargs: dict[str, Any] = {} if resolver is None else {"resolver": resolver}
    transport = Transport(
        allow_insecure=settings.alerts_allow_insecure_destinations,
        connect_timeout=settings.alerts_connect_timeout_seconds,
        total_timeout=settings.alerts_total_timeout_seconds,
        max_response_bytes=settings.alerts_response_max_bytes,
        slack_hosts=frozenset({"127.0.0.1"}),
        **kwargs,
    )
    return AlertProcessor(
        settings,
        factory,
        SecretBox(bytes.fromhex(MASTER_KEY), 1),
        Sender(transport),
        Pseudonymizer(bytes.fromhex(MASTER_KEY)),
    )


async def add_destination(
    factory: SessionFactory,
    tenant: Tenant,
    url: str,
    *,
    kind: str = "webhook",
    name: str | None = None,
    min_severity: Severity | None = None,
) -> destinations.Added:
    """Add a destination the way the CLI does."""
    box = SecretBox(bytes.fromhex(MASTER_KEY), 1)
    transport = Transport(
        allow_insecure=True,
        connect_timeout=1,
        total_timeout=2,
        max_response_bytes=10,
        slack_hosts=frozenset({"127.0.0.1"}),
    )
    return await destinations.add(
        factory,
        box,
        tenant.org_id,
        name=name or f"d-{uuid4().hex[:8]}",
        kind=kind,
        target=transport.check(url, kind),
        url=url,
        min_severity=min_severity,
    )


async def make_incident(
    factory: SessionFactory,
    tenant: Tenant,
    *,
    severity: str = "high",
    evidence_status: str = "ready",
    key: str = "actor:alice-private-id",
    rule: str = "brute_force_login",
) -> UUID:
    """Insert an incident (after any destination already added) and return its ID."""
    now = datetime.now(UTC)
    incident = IncidentRecord(
        org_id=tenant.org_id,
        app_id=tenant.app_id,
        rule_id=rule,
        correlation_key=key,
        title="Repeated failed logins",
        severity=severity,
        first_seen=now,
        last_seen=now,
        item_count=5,
        tags=["owasp-llm:LLM01"],
        evidence_status=evidence_status,
    )
    async with tenant_session(factory, tenant.org_id) as session:
        session.add(incident)
        await session.flush()
        if evidence_status == "ready":
            session.add(
                IncidentEvidence(
                    incident_id=incident.id,
                    item_id=uuid4(),
                    org_id=tenant.org_id,
                    item_type="event",
                    status="masked",
                    untrusted_fields={
                        "actor": "a***e",
                        "attributes": {"reason": "<EMAIL_ADDRESS>"},
                    },
                    mask_counts={"EMAIL_ADDRESS": 1},
                )
            )
        return incident.id


async def set_incident(
    factory: SessionFactory, tenant: Tenant, incident_id: UUID, **values: Any
) -> None:
    """Change an incident's columns, as correlation or evidence building would."""
    async with tenant_session(factory, tenant.org_id) as session:
        incident = await session.get(IncidentRecord, incident_id)
        assert incident is not None
        for name, value in values.items():
            setattr(incident, name, value)


def message(tenant: Tenant, incident_id: UUID, kind: str = "opened") -> Envelope:
    """Return the bus message that announces an incident."""
    return Envelope(
        message_id=uuid4(),
        org_id=tenant.org_id,
        app_id=tenant.app_id,
        event_row_id=incident_id,
        received_at=datetime.now(UTC),
        type=f"incident.{kind}",
    )


def delivery(attempt: int = 1) -> Delivery:
    """Return a bus delivery, as the processor sees it."""
    return Delivery(source="test", entry_id="1-0", body=b"", attempt=attempt)
