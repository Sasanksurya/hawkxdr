"""Stage 8c: failed logins across many accounts of one application.

Times are the server's receipt times, set here so that a whole day can be played at once.
"""

from datetime import timedelta
from typing import Any

from sqlalchemy import func, select

from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import CorrelationSignal, IncidentRecord
from hawkxdr.core.db.session import tenant_session
from hawkxdr.incidents.rules import brute_force_login, password_spraying
from hawkxdr.tenants import service
from tests.conftest import Tenant
from tests.test_incidents import failed_login, run

RULE = "password_spraying"
THRESHOLD = 15


async def _fail(factory: SessionFactory, tenant: Tenant, account: str, **options: Any) -> None:
    """One failed login, from a source of its own unless one is given."""
    options.setdefault("source", f"source-{account}")
    await run(factory, await failed_login(factory, tenant, account, **options))


async def _incidents(factory: SessionFactory, tenant: Tenant) -> list[IncidentRecord]:
    async with tenant_session(factory, tenant.org_id) as session:
        query = select(IncidentRecord).where(IncidentRecord.rule_id == RULE)
        return list(await session.scalars(query))


async def _signals(factory: SessionFactory, tenant: Tenant) -> int:
    async with tenant_session(factory, tenant.org_id) as session:
        query = select(func.count()).where(CorrelationSignal.rule_id == RULE)
        return int(await session.scalar(query) or 0)


def test_the_rule_reads_the_same_events_as_brute_force_with_the_defaults() -> None:
    assert password_spraying.FAILED_LOGIN == brute_force_login.FAILED_LOGIN
    assert password_spraying.rule.threshold == THRESHOLD
    assert password_spraying.rule.window == timedelta(minutes=5)


async def test_the_fifteenth_account_opens_one_incident(
    factory: SessionFactory, tenant: Tenant
) -> None:
    for number in range(THRESHOLD - 1):
        await _fail(factory, tenant, f"user-{number}")
    assert await _incidents(factory, tenant) == []

    await _fail(factory, tenant, "user-last")
    (incident,) = await _incidents(factory, tenant)
    assert (incident.severity, incident.item_count) == ("high", THRESHOLD)
    assert incident.correlation_key == f"app:{tenant.app_id}"
    assert incident.title == "Failed logins across many accounts"

    # Later failures join it.
    await _fail(factory, tenant, "user-more")
    (incident,) = await _incidents(factory, tenant)
    assert incident.item_count == THRESHOLD + 1


async def test_one_account_repeating_counts_once_and_keeps_one_signal(
    factory: SessionFactory, tenant: Tenant
) -> None:
    for number in range(THRESHOLD - 1):
        await _fail(factory, tenant, f"user-{number}")
    for _ in range(10):
        await _fail(factory, tenant, "user-0")

    assert await _incidents(factory, tenant) == []
    # make_tenant seeds one signal of another rule; these are this rule's.
    assert await _signals(factory, tenant) == THRESHOLD - 1


async def test_an_account_counts_by_its_latest_failure(
    factory: SessionFactory, tenant: Tenant
) -> None:
    """One account that failed long ago and again now is still inside the window."""
    await _fail(factory, tenant, "early", after=timedelta(minutes=-8))
    await _fail(factory, tenant, "early", after=timedelta(minutes=-1))
    # Delivered late, and older than what is already counted: it must not replace it.
    await _fail(factory, tenant, "early", after=timedelta(minutes=-9))
    for number in range(THRESHOLD - 1):
        await _fail(factory, tenant, f"user-{number}")

    (incident,) = await _incidents(factory, tenant)
    assert incident.item_count == THRESHOLD


async def test_fifteen_users_mistyping_across_a_day_open_nothing(
    factory: SessionFactory, tenant: Tenant
) -> None:
    """Each mistypes twice, one user every half hour."""
    for number in range(THRESHOLD):
        start = timedelta(hours=-12) + timedelta(minutes=30 * number)
        for attempt in range(2):
            await _fail(
                factory, tenant, f"user-{number}", after=start + timedelta(seconds=20 * attempt)
            )
    assert await _incidents(factory, tenant) == []


async def test_applications_are_counted_apart(factory: SessionFactory, tenant: Tenant) -> None:
    second = await service.create_application(factory, tenant.org_id, "second")
    for number in range(THRESHOLD - 1):
        await _fail(factory, tenant, f"user-{number}")
        await _fail(factory, tenant, f"other-{number}", app_id=second)
    assert await _incidents(factory, tenant) == []


async def test_a_failure_without_an_account_is_not_counted(
    factory: SessionFactory, tenant: Tenant
) -> None:
    for number in range(THRESHOLD + 1):
        await _fail(factory, tenant, "", source=f"source-{number}")
    assert await _incidents(factory, tenant) == []
