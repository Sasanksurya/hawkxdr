"""The investigator worker: switch, claim, evidence wait, budgets, model retries, the real bus."""

import asyncio
import json
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
import structlog
from opentelemetry.sdk.metrics.export import InMemoryMetricReader, NumberDataPoint
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from sqlalchemy import func, select, text
from sqlalchemy.exc import OperationalError
from typer.testing import CliRunner

from hawkxdr.alerts.pseudonyms import Pseudonymizer
from hawkxdr.core import tracing
from hawkxdr.core.db.engine import SessionFactory, create_engine, create_session_factory
from hawkxdr.core.db.models import (
    IncidentRecord,
    Investigation,
    InvestigationClaim,
    InvestigatorUsage,
)
from hawkxdr.core.db.session import tenant_session
from hawkxdr.core.settings import InvestigatorWorkerSettings
from hawkxdr.event_bus import Delivery, Envelope, create_bus
from hawkxdr.investigator import admin, claims, prompt
from hawkxdr.investigator.budget import Budget
from hawkxdr.investigator.http_providers import ProviderError
from hawkxdr.investigator.processor import InvestigationNotCompleted, InvestigatorProcessor
from hawkxdr.investigator.providers import FakeProvider, ModelReply, ModelRequest
from hawkxdr.tenants.cli import app
from hawkxdr.workers.outcome import Processed, RetryLater
from hawkxdr.workers.runner import Worker
from tests.conftest import MASTER_KEY, Postgres, Tenant, make_tenant
from tests.pipeline import Pipeline, empty_outbox, eventually, running
from tests.test_investigator import CANARY, make_incident, report_json

PSEUDONYMS = Pseudonymizer(bytes.fromhex(MASTER_KEY))


def settings_for(postgres: Postgres, **changes: Any) -> InvestigatorWorkerSettings:
    values: dict[str, Any] = {
        "database_url": postgres.app_url,
        "redis_url": "redis://127.0.0.1:1",
        "hawkxdr_master_key": MASTER_KEY,
        "investigator_evidence_wait_seconds": 0.0,
        "investigator_evidence_poll_seconds": 0.5,
        "investigator_model_retry_base_seconds": 0.05,
        "investigator_model_retry_max_seconds": 0.1,
        "investigator_default_daily_tokens": 1_000_000,
        "investigator_default_hourly_requests": 100,
        "investigator_global_daily_tokens": 10_000_000,
        "worker_max_attempts": 1000,
        **changes,
    }
    return InvestigatorWorkerSettings(**values)


class Counting(FakeProvider):
    """The fake model, slowed down so that workers overlap."""

    def __init__(self, delay: float = 0.0, **kw: Any) -> None:
        """Wait ``delay`` seconds before every answer."""
        super().__init__(**kw)
        self.delay = delay

    async def complete(self, request: ModelRequest) -> ModelReply:
        await asyncio.sleep(self.delay)
        return await super().complete(request)


def failing(_request: ModelRequest) -> str:
    raise ProviderError("server_error")


def envelope(tenant: Tenant, incident_id: UUID, received: datetime | None = None) -> Envelope:
    return Envelope(
        message_id=uuid4(),
        org_id=tenant.org_id,
        app_id=tenant.app_id,
        event_row_id=incident_id,
        received_at=received or datetime.now(UTC),
        type="incident.opened",
    )


def delivery(attempt: int = 1) -> Delivery:
    return Delivery(source="s", entry_id="1-0", body=b"{}", attempt=attempt)


async def turn_on(factory: SessionFactory, tenant: Tenant, **limits: Any) -> None:
    await admin.change(factory, tenant.org_id, "tester", enabled=True, **limits)


def processor(
    postgres: Postgres,
    factory: SessionFactory,
    provider: FakeProvider,
    **changes: Any,
) -> InvestigatorProcessor:
    return InvestigatorProcessor(settings_for(postgres, **changes), factory, provider, PSEUDONYMS)


async def results(
    factory: SessionFactory, tenant: Tenant, incident_id: UUID
) -> list[Investigation]:
    async with tenant_session(factory, tenant.org_id) as session:
        rows = list(
            await session.scalars(
                select(Investigation).where(
                    Investigation.incident_id == incident_id,
                    Investigation.prompt_version == prompt.load().version,
                )
            )
        )
        for row in rows:
            session.expunge(row)
        return rows


async def usage(factory: SessionFactory, tenant: Tenant) -> dict[str, int]:
    return await Budget(factory, settings_for_none()).usage(tenant.org_id)


def settings_for_none() -> Any:
    from hawkxdr.core.settings import InvestigatorSettings

    return InvestigatorSettings()


# --- the switch ----------------------------------------


async def test_a_tenant_that_was_never_switched_on_makes_no_call_and_stores_nothing(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    # Pending evidence: the wait must not even start for a disabled tenant.
    incident_id, _ = await make_incident(factory, tenant, evidence_status="pending")
    model = Counting()
    work = processor(postgres, factory, model, investigator_evidence_wait_seconds=30.0)
    outcome = await work(envelope(tenant, incident_id), delivery())
    assert outcome == Processed()
    assert model.calls == 0
    assert await results(factory, tenant, incident_id) == []
    async with tenant_session(factory, tenant.org_id) as session:
        claimed = await session.scalar(
            select(func.count())
            .select_from(InvestigationClaim)
            .where(InvestigationClaim.incident_id == incident_id)
        )
    assert claimed == 0
    assert (await usage(factory, tenant))["hour_requests"] == 0


async def test_switched_off_again_is_off(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    await turn_on(factory, tenant)
    await admin.change(factory, tenant.org_id, "tester", enabled=False)
    incident_id, _ = await make_incident(factory, tenant)
    model = Counting()
    assert await processor(postgres, factory, model)(envelope(tenant, incident_id), delivery()) == (
        Processed()
    )
    assert model.calls == 0


async def test_switching_on_later_still_investigates_the_same_incident(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    incident_id, _ = await make_incident(factory, tenant)
    model = Counting()
    work = processor(postgres, factory, model)
    await work(envelope(tenant, incident_id), delivery())
    assert await results(factory, tenant, incident_id) == []
    await turn_on(factory, tenant)
    await work(envelope(tenant, incident_id), delivery())
    assert len(await results(factory, tenant, incident_id)) == 1
    assert model.calls == 1


async def test_one_tenant_switched_on_does_not_switch_on_another(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant, other_tenant: Tenant
) -> None:
    await turn_on(factory, tenant)
    incident_id, _ = await make_incident(factory, other_tenant)
    model = Counting()
    await processor(postgres, factory, model)(envelope(other_tenant, incident_id), delivery())
    assert model.calls == 0
    budget = Budget(factory, settings_for_none())
    assert (await budget.limits(tenant.org_id)).enabled
    assert not (await budget.limits(other_tenant.org_id)).enabled


async def test_a_message_that_is_not_an_incident_is_ignored(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    await turn_on(factory, tenant)
    other = envelope(tenant, uuid4()).model_copy(update={"type": "ai.tool_call"})
    assert await processor(postgres, factory, Counting())(other, delivery()) == Processed()


# --- redelivery and claims ----------------------------------------


async def test_a_redelivered_message_calls_the_model_once(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    await turn_on(factory, tenant)
    incident_id, _ = await make_incident(factory, tenant)
    model = Counting()
    work = processor(postgres, factory, model)
    message = envelope(tenant, incident_id)
    first = await work(message, delivery())
    again = await work(message, delivery(2))
    assert first == Processed(new=True)
    assert again == Processed(new=False)
    assert model.calls == 1
    assert len(await results(factory, tenant, incident_id)) == 1


async def test_two_workers_on_the_same_message_call_the_model_once(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    await turn_on(factory, tenant)
    incident_id, _ = await make_incident(factory, tenant)
    model = Counting(delay=0.4)  # shared, so one count covers both workers
    one = processor(postgres, factory, model)
    two = processor(postgres, factory, model)
    message = envelope(tenant, incident_id)
    first, second = await asyncio.gather(one(message, delivery()), two(message, delivery(2)))
    assert sorted(type(item).__name__ for item in (first, second)) == ["Processed", "RetryLater"]
    assert model.calls == 1
    # The one that waited finds the result on its next delivery.
    assert await two(message, delivery(3)) == Processed(new=False)
    assert model.calls == 1
    assert len(await results(factory, tenant, incident_id)) == 1


async def test_a_crashed_workers_claim_is_taken_over_after_its_lease(
    factory: SessionFactory, tenant: Tenant
) -> None:
    incident_id, _ = await make_incident(factory, tenant)
    key = (tenant.org_id, incident_id, "v", "high")
    assert await claims.acquire(factory, *key, lease_seconds=60) == 1
    assert await claims.acquire(factory, *key, lease_seconds=60) is None  # held
    await claims.release(factory, *key)
    assert await claims.acquire(factory, *key, lease_seconds=0.2) == 2
    await asyncio.sleep(0.5)  # the lease ran out: its holder is presumed dead
    assert await claims.acquire(factory, *key, lease_seconds=60) == 3


# --- the evidence wait ----------------------------------------


async def make_ready(factory: SessionFactory, tenant: Tenant, incident_id: UUID) -> None:
    async with tenant_session(factory, tenant.org_id) as session:
        await session.execute(
            text("UPDATE incidents SET evidence_status = 'ready' WHERE id = :id"),
            {"id": incident_id},
        )


async def test_pending_evidence_waits_without_blocking_then_investigates_when_ready(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    await turn_on(factory, tenant)
    incident_id, _ = await make_incident(factory, tenant, evidence_status="pending")
    model = Counting()
    work = processor(
        postgres,
        factory,
        model,
        investigator_evidence_wait_seconds=30.0,
        investigator_evidence_poll_seconds=2.0,
    )
    message = envelope(tenant, incident_id)
    started = asyncio.get_running_loop().time()
    waiting = await work(message, delivery())
    assert isinstance(waiting, RetryLater)
    assert 0.5 <= waiting.delay_seconds <= 2.0
    assert asyncio.get_running_loop().time() - started < 1  # it returned, it did not sleep
    assert model.calls == 0
    assert await results(factory, tenant, incident_id) == []
    await make_ready(factory, tenant, incident_id)
    assert await work(message, delivery(2)) == Processed(new=True)
    assert model.calls == 1


async def test_pending_evidence_after_the_wait_is_investigated_anyway_and_escalates(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    await turn_on(factory, tenant)
    incident_id, _ = await make_incident(factory, tenant, evidence_status="pending")
    model = Counting()
    work = processor(postgres, factory, model, investigator_evidence_wait_seconds=5.0)
    old = envelope(tenant, incident_id, datetime.now(UTC) - timedelta(seconds=60))
    assert await work(old, delivery()) == Processed(new=True)
    [stored] = await results(factory, tenant, incident_id)
    assert stored.recommended_action == "escalate_to_human"
    assert stored.result_code == "evidence_unavailable"
    assert model.calls == 0  # nothing to analyse, so nothing was sent
    assert (await usage(factory, tenant))["hour_requests"] == 0


@asynccontextmanager
async def running_investigator(
    pipeline: Pipeline, provider: FakeProvider, **changes: Any
) -> AsyncIterator[Worker]:
    """Run the process as ``hawkxdr.investigator.__main__`` builds it, on the pipeline's bus."""
    settings = settings_for(
        pipeline.postgres,
        redis_url=pipeline.redis_url,
        event_stream=pipeline.stream,
        worker_block_seconds=0.02,
        worker_retry_base_seconds=0.2,
        heartbeat_file=pipeline.heartbeat.with_name("investigator-heartbeat"),
        **changes,
    )
    engine = create_engine(settings)
    sessions = create_session_factory(engine)
    bus = create_bus(
        settings,
        block_seconds=settings.worker_block_seconds,
        group=settings.investigator_consumer_group,
    )
    from hawkxdr.workers.registry import HandlerRegistry

    work = InvestigatorProcessor(settings, sessions, provider, PSEUDONYMS)
    worker = Worker(settings, bus, sessions, HandlerRegistry(), work)
    try:
        async with running(worker.run):
            yield worker
    finally:
        await bus.close()
        await engine.dispose()


async def publish(pipeline: Pipeline, messages: list[Envelope]) -> None:
    async with pipeline.bus() as bus:
        await bus.publish(messages)


async def test_an_incident_stuck_in_pending_ends_in_an_investigation_not_the_dead_letter_queue(
    postgres: Postgres,
    redis_url: str,
    tmp_path: Path,
    factory: SessionFactory,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await empty_outbox(postgres)
    tenant = await make_tenant(factory)
    await empty_outbox(postgres)
    await turn_on(factory, tenant)
    incident_id, _ = await make_incident(factory, tenant, evidence_status="pending")
    pipeline = Pipeline(postgres, redis_url, f"test:{uuid4().hex}", tmp_path / "heartbeat")
    model = Counting()
    calls: list[int] = []
    original = InvestigatorProcessor.__call__

    async def counted(self: InvestigatorProcessor, message: Envelope, item: Delivery) -> Any:
        calls.append(item.attempt)
        return await original(self, message, item)

    monkeypatch.setattr(InvestigatorProcessor, "__call__", counted)
    async with pipeline.bus() as bus:
        await bus.publish(
            [envelope(tenant, incident_id).model_copy(update={"type": "incident.opened"})]
        )
        async with running_investigator(
            pipeline,
            model,
            investigator_evidence_wait_seconds=2.0,
            investigator_evidence_poll_seconds=0.5,
            worker_max_attempts=40,
        ):

            async def done() -> bool:
                return bool(await results(factory, tenant, incident_id))

            await eventually(done)
        assert await bus.list_dead_letters(10) == []
    [stored] = await results(factory, tenant, incident_id)
    assert stored.result_code == "evidence_unavailable"
    assert stored.recommended_action == "escalate_to_human"
    # Several deliveries were spent waiting, and the limit (40) was never the thing that ended it.
    assert 3 <= len(calls) < 40
    assert model.calls == 0


def test_the_dead_letter_limit_must_leave_room_for_the_wait(postgres: Postgres) -> None:
    with pytest.raises(ValueError, match="WORKER_MAX_ATTEMPTS"):
        settings_for(
            postgres,
            investigator_evidence_wait_seconds=60.0,
            investigator_evidence_poll_seconds=1.0,
            worker_max_attempts=60,
        )
    with pytest.raises(ValueError, match="INVESTIGATOR_MODEL_TIMEOUT_SECONDS"):
        settings_for(postgres, investigator_model_timeout_seconds=55.0)


# --- budgets ----------------------------------------


async def test_an_exhausted_budget_makes_no_call_and_stores_budget_exceeded(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    await turn_on(factory, tenant, hourly_requests=1)
    model = Counting()
    work = processor(postgres, factory, model)
    first, _ = await make_incident(factory, tenant)
    second, _ = await make_incident(factory, tenant)
    assert await work(envelope(tenant, first), delivery()) == Processed(new=True)
    assert await work(envelope(tenant, second), delivery()) == Processed(new=True)
    assert model.calls == 1
    [stored] = await results(factory, tenant, second)
    assert stored.result_code == "budget_exceeded"
    assert stored.recommended_action == "escalate_to_human"
    assert stored.status == "rejected"
    assert stored.report is None
    assert (stored.input_tokens, stored.output_tokens) == (0, 0)
    # It is not retried when the budget resets (an open item), and it costs nothing again.
    assert await work(envelope(tenant, second), delivery(2)) == Processed(new=False)
    assert model.calls == 1


async def test_a_call_bigger_than_the_daily_budget_is_refused_up_front(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    await turn_on(factory, tenant, daily_tokens=10)
    incident_id, _ = await make_incident(factory, tenant)
    model = Counting()
    await processor(postgres, factory, model)(envelope(tenant, incident_id), delivery())
    assert model.calls == 0
    [stored] = await results(factory, tenant, incident_id)
    assert stored.result_code == "budget_exceeded"
    assert (await usage(factory, tenant))["day_tokens"] == 0


async def test_a_zero_hourly_limit_stops_everything(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    await turn_on(factory, tenant, hourly_requests=0)
    incident_id, _ = await make_incident(factory, tenant)
    model = Counting()
    await processor(postgres, factory, model)(envelope(tenant, incident_id), delivery())
    assert model.calls == 0


async def test_concurrent_workers_cannot_overspend_the_request_limit(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    await turn_on(factory, tenant, hourly_requests=3)
    model = Counting(delay=0.05)
    incidents = [(await make_incident(factory, tenant))[0] for _ in range(12)]
    workers = [processor(postgres, factory, model) for _ in incidents]
    outcomes = await asyncio.gather(
        *(w(envelope(tenant, i), delivery()) for w, i in zip(workers, incidents, strict=True))
    )
    assert all(isinstance(item, Processed) for item in outcomes)
    assert model.calls == 3
    codes = []
    for incident_id in incidents:
        codes.append((await results(factory, tenant, incident_id))[0].result_code)
    assert codes.count("budget_exceeded") == 9
    assert (await usage(factory, tenant))["hour_requests"] == 3


@pytest.mark.parametrize("racers", [20])
async def test_concurrent_reservations_never_pass_the_daily_token_limit(
    factory: SessionFactory, tenant: Tenant, racers: int
) -> None:
    budget = Budget(factory, settings_for_none())
    await turn_on(factory, tenant, daily_tokens=550, hourly_requests=1000)
    answers = await asyncio.gather(*(budget.reserve(tenant.org_id, 100) for _ in range(racers)))
    granted = [item for item in answers if not isinstance(item, str)]
    assert len(granted) == 5
    assert {item for item in answers if isinstance(item, str)} == {"daily_tokens"}
    assert (await budget.usage(tenant.org_id))["day_tokens"] == 500
    # Giving back lets the next one in.
    await budget.settle(granted[0], None)
    assert not isinstance(await budget.reserve(tenant.org_id, 100), str)


async def test_the_global_daily_cap_holds_across_organizations(
    factory: SessionFactory, tenant: Tenant, other_tenant: Tenant
) -> None:
    from hawkxdr.core.settings import InvestigatorSettings

    # Whatever other tests used today is counted too, so measure from where it stands.
    async with tenant_session(factory, tenant.org_id) as session:
        used = await session.scalar(
            text("SELECT COALESCE(max(tokens), 0) FROM investigator_global_usage WHERE day = :d"),
            {"d": datetime.now(UTC).date()},
        )
    budget = Budget(factory, InvestigatorSettings(investigator_global_daily_tokens=used + 250))
    for who in (tenant, other_tenant):
        await admin.change(
            factory, who.org_id, "t", enabled=True, daily_tokens=10_000, hourly_requests=100
        )
    answers = await asyncio.gather(
        *(budget.reserve(who.org_id, 100) for who in (tenant, other_tenant) for _ in range(3))
    )
    assert sum(not isinstance(item, str) for item in answers) == 2
    assert {item for item in answers if isinstance(item, str)} == {"global_tokens"}


async def test_the_counters_are_corrected_to_the_tokens_actually_used(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    await turn_on(factory, tenant)
    incident_id, _ = await make_incident(factory, tenant)
    model = Counting()
    await processor(postgres, factory, model)(envelope(tenant, incident_id), delivery())
    [stored] = await results(factory, tenant, incident_id)
    now = await usage(factory, tenant)
    assert now["day_tokens"] == stored.input_tokens + stored.output_tokens > 0
    assert now["hour_requests"] == 1


# --- model failures ----------------------------------------


async def test_a_failing_model_is_retried_a_bounded_number_of_times_then_stored_for_a_person(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    await turn_on(factory, tenant)
    incident_id, _ = await make_incident(factory, tenant)
    model = Counting(responder=failing)
    work = processor(postgres, factory, model, investigator_model_max_attempts=3)
    message = envelope(tenant, incident_id)
    for attempt in (1, 2):
        outcome = await work(message, delivery(attempt))
        assert isinstance(outcome, RetryLater)
        assert await results(factory, tenant, incident_id) == []
        # Each try counts as a request, and the reserved tokens went back.
        now = await usage(factory, tenant)
        assert (now["hour_requests"], now["day_tokens"]) == (attempt, 0)
    assert await work(message, delivery(3)) == Processed(new=True)
    [stored] = await results(factory, tenant, incident_id)
    assert (stored.result_code, stored.recommended_action) == ("model_error", "escalate_to_human")
    assert stored.report is None
    assert model.calls == 3
    now = await usage(factory, tenant)
    assert (now["hour_requests"], now["day_tokens"]) == (3, 0)
    assert await work(message, delivery(4)) == Processed(new=False)
    assert model.calls == 3


async def test_a_model_that_recovers_gives_a_normal_result(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    await turn_on(factory, tenant)
    incident_id, _ = await make_incident(factory, tenant)
    state = {"n": 0}

    def flaky(request: ModelRequest) -> str:
        state["n"] += 1
        if state["n"] == 1:
            raise ProviderError("timeout")
        return report_json()

    work = processor(postgres, factory, Counting(responder=flaky))
    message = envelope(tenant, incident_id)
    assert isinstance(await work(message, delivery()), RetryLater)
    assert await work(message, delivery(2)) == Processed(new=True)
    [stored] = await results(factory, tenant, incident_id)
    assert stored.result_code != "model_error"
    assert stored.report is not None


async def test_a_slow_model_is_a_timeout_that_is_retried_then_stored(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    await turn_on(factory, tenant)
    incident_id, _ = await make_incident(factory, tenant)
    model = Counting(delay=1.0)
    work = processor(
        postgres,
        factory,
        model,
        investigator_model_timeout_seconds=0.1,
        investigator_model_max_attempts=2,
    )
    message = envelope(tenant, incident_id)
    assert isinstance(await work(message, delivery()), RetryLater)
    assert await work(message, delivery(2)) == Processed(new=True)
    [stored] = await results(factory, tenant, incident_id)
    assert (stored.result_code, stored.recommended_action) == ("model_timeout", "escalate_to_human")
    assert (await usage(factory, tenant))["day_tokens"] == 0


async def test_an_error_of_the_database_is_raised_for_the_worker_to_retry(
    postgres: Postgres,
    factory: SessionFactory,
    tenant: Tenant,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await turn_on(factory, tenant)
    incident_id, _ = await make_incident(factory, tenant)

    async def down(*_args: Any, **_kw: Any) -> int:
        raise OperationalError("SELECT 1", {}, Exception("connection lost"))

    monkeypatch.setattr(claims, "acquire", down)
    model = Counting()
    with pytest.raises(OperationalError):
        await processor(postgres, factory, model)(envelope(tenant, incident_id), delivery())
    assert model.calls == 0
    assert await results(factory, tenant, incident_id) == []


async def test_a_failure_inside_the_run_is_raised_and_the_claim_is_released(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant, monkeypatch: pytest.MonkeyPatch
) -> None:
    await turn_on(factory, tenant)
    incident_id, _ = await make_incident(factory, tenant)

    async def broken(self: Budget, *_args: Any) -> Any:
        raise OperationalError("SELECT 1", {}, Exception("connection lost"))

    monkeypatch.setattr(Budget, "reserve", broken)
    work = processor(postgres, factory, Counting())
    with pytest.raises(InvestigationNotCompleted):
        await work(envelope(tenant, incident_id), delivery())
    monkeypatch.undo()
    # The claim was given back, so the retry is not told to wait for a dead lease.
    assert await work(envelope(tenant, incident_id), delivery(2)) == Processed(new=True)


async def test_a_failing_model_ends_stored_in_the_real_worker_not_in_the_dead_letter_queue(
    postgres: Postgres, redis_url: str, tmp_path: Path, factory: SessionFactory
) -> None:
    await empty_outbox(postgres)
    tenant = await make_tenant(factory)
    await empty_outbox(postgres)
    await turn_on(factory, tenant)
    incident_id, _ = await make_incident(factory, tenant)
    pipeline = Pipeline(postgres, redis_url, f"test:{uuid4().hex}", tmp_path / "heartbeat")
    model = Counting(responder=failing)
    async with pipeline.bus() as bus:
        await bus.publish([envelope(tenant, incident_id)])
        async with running_investigator(pipeline, model, investigator_model_max_attempts=3):

            async def done() -> bool:
                return bool(await results(factory, tenant, incident_id))

            await eventually(done)
        assert await bus.list_dead_letters(10) == []
    [stored] = await results(factory, tenant, incident_id)
    assert stored.result_code == "model_error"
    assert model.calls == 3


# --- the admin commands ----------------------------------------


@pytest.fixture
def cli_env(postgres: Postgres, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", postgres.app_url)
    monkeypatch.setenv("HAWKXDR_MASTER_KEY", MASTER_KEY)


async def invoke(*args: str) -> tuple[int, str]:
    done = await asyncio.to_thread(CliRunner().invoke, app, list(args))
    return done.exit_code, done.output


@pytest.mark.usefixtures("cli_env")
async def test_the_commands_set_show_and_count(factory: SessionFactory, tenant: Tenant) -> None:
    org = ["--org-id", str(tenant.org_id)]
    code, out = await invoke("investigator-show", *org)
    shown = json.loads(out)
    assert code == 0
    assert shown["enabled"] is False  # off until someone turns it on
    assert shown["daily_token_budget_source"] == "default"
    code, out = await invoke(
        "investigator-set", *org, "--actor", "ops", "--enable",
        "--daily-tokens", "5000", "--hourly-requests", "7",
    )  # fmt: skip
    assert code == 0, out
    shown = json.loads((await invoke("investigator-show", *org))[1])
    assert (shown["enabled"], shown["daily_token_budget"], shown["hourly_request_limit"]) == (
        True,
        5000,
        7,
    )
    assert shown["daily_token_budget_source"] == "organization"
    code, _ = await invoke(
        "investigator-set", *org, "--actor", "ops", "--clear-limits", "--disable"
    )
    assert code == 0
    shown = json.loads((await invoke("investigator-show", *org))[1])
    assert shown["enabled"] is False
    assert shown["daily_token_budget_source"] == "default"
    counted = json.loads((await invoke("investigator-usage", *org))[1])
    assert set(counted) == {"hour_requests", "day_tokens", "day_requests", "global_day_tokens"}


@pytest.mark.usefixtures("cli_env")
async def test_the_commands_refuse_nonsense(tenant: Tenant) -> None:
    org = ["--org-id", str(tenant.org_id), "--actor", "ops"]
    assert (await invoke("investigator-set", *org))[0] == 1  # nothing to change
    assert (await invoke("investigator-set", *org, "--daily-tokens", "-1"))[0] != 0
    code, _ = await invoke("investigator-set", *org, "--clear-limits", "--daily-tokens", "5")
    assert code == 1
    code, _ = await invoke(
        "investigator-set", "--org-id", str(uuid4()), "--actor", "ops", "--enable"
    )
    assert code == 1  # an organization that does not exist


# --- observability and privacy ----------------------------------------


@pytest.fixture
def telemetry() -> Iterator[tuple[InMemorySpanExporter, InMemoryMetricReader]]:
    spans, reader = InMemorySpanExporter(), InMemoryMetricReader()
    tracing.shutdown()
    tracing.configure("test", exporter=spans, metric_reader=reader)
    yield spans, reader
    tracing.shutdown()


def points(reader: InMemoryMetricReader, name: str) -> list[tuple[dict[str, Any], float]]:
    data = reader.get_metrics_data()
    found: list[tuple[dict[str, Any], float]] = []
    for resource in data.resource_metrics if data else []:
        for scope in resource.scope_metrics:
            for metric in scope.metrics:
                if metric.name == name:
                    for point in metric.data.data_points:
                        if isinstance(point, NumberDataPoint):
                            found.append((dict(point.attributes or {}), point.value))
    return found


async def test_spans_and_counters_say_what_happened_and_hold_no_content(
    postgres: Postgres,
    factory: SessionFactory,
    tenant: Tenant,
    telemetry: tuple[InMemorySpanExporter, InMemoryMetricReader],
) -> None:
    spans, reader = telemetry
    await turn_on(factory, tenant, hourly_requests=1)
    rows = [("event", {"attributes": {"content": f"secret-{CANARY}"}})]
    first, _ = await make_incident(factory, tenant, rows=rows)
    second, _ = await make_incident(factory, tenant, rows=rows)
    off_tenant = await make_tenant(factory)
    third, _ = await make_incident(factory, off_tenant)
    work = processor(postgres, factory, Counting())
    for target, who in ((first, tenant), (second, tenant), (third, off_tenant)):
        await work(envelope(who, target), delivery())
    tracing.flush()
    attributes = [
        dict(s.attributes or {}) for s in spans.get_finished_spans() if s.name == "investigator.run"
    ]
    assert {a["hawkxdr.investigator.budget"] for a in attributes} == {"ok", "hourly_requests"}
    assert {a["hawkxdr.investigator.provider"] for a in attributes} == {"fake"}
    assert all("hawkxdr.investigator.model" in a for a in attributes)
    counted = points(reader, "hawkxdr.investigator.investigations")
    assert sum(value for _, value in counted) == 2
    assert points(reader, "hawkxdr.investigator.budget_denials")[0][0]["limit"] == "hourly_requests"
    assert points(reader, "hawkxdr.investigator.skipped")[0][0] == {"reason": "disabled"}
    everything = json.dumps(
        [attributes, counted, [dict(s.attributes or {}) for s in spans.get_finished_spans()]],
        default=str,
    )
    assert CANARY not in everything
    assert str(first) not in json.dumps(counted)  # no ID in a metric


async def test_a_failing_model_leaks_nothing_into_logs_or_results(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    await turn_on(factory, tenant)
    incident_id, _ = await make_incident(factory, tenant)

    def leaky(_request: ModelRequest) -> str:
        raise RuntimeError(f"Bearer {CANARY} rejected for {CANARY}")

    work = processor(
        postgres, factory, Counting(responder=leaky), investigator_model_max_attempts=1
    )
    with structlog.testing.capture_logs() as events:
        await work(envelope(tenant, incident_id), delivery())
    [stored] = await results(factory, tenant, incident_id)
    assert events  # something was logged, and none of it holds the error's text
    assert CANARY not in json.dumps(events, default=str) + json.dumps(stored.report) + str(
        stored.result_code
    )


async def test_incident_rows_are_untouched_by_the_worker(
    postgres: Postgres, factory: SessionFactory, tenant: Tenant
) -> None:
    await turn_on(factory, tenant)
    incident_id, _ = await make_incident(factory, tenant)
    async with tenant_session(factory, tenant.org_id) as session:
        before = (await session.get(IncidentRecord, incident_id)).updated_at  # type: ignore[union-attr]
    await processor(postgres, factory, Counting())(envelope(tenant, incident_id), delivery())
    async with tenant_session(factory, tenant.org_id) as session:
        assert (await session.get(IncidentRecord, incident_id)).updated_at == before  # type: ignore[union-attr]


async def test_usage_rows_of_another_tenant_are_invisible(
    factory: SessionFactory, tenant: Tenant, other_tenant: Tenant
) -> None:
    budget = Budget(factory, settings_for_none())
    await turn_on(factory, tenant, hourly_requests=10)
    assert not isinstance(await budget.reserve(tenant.org_id, 10), str)
    async with tenant_session(factory, other_tenant.org_id) as session:
        seen = await session.scalars(
            select(InvestigatorUsage.org_id).where(InvestigatorUsage.tokens == 10)
        )
        assert tenant.org_id not in list(seen)
    assert (await budget.usage(other_tenant.org_id))["hour_requests"] == 0
