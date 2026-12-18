"""Per-organization switch and limits for model calls, and the counters behind them.

Capacity is *reserved* before the model is called, in one transaction, by upserts whose
``WHERE`` clause refuses an increase past the limit. Postgres evaluates it against the latest
row version after any lock wait, so concurrent workers cannot overspend: the sum of what was
granted never passes a limit. After the call the reservation is corrected to the tokens the
provider reported, or given back if the call failed. A crash between the reservation and the
correction leaks the reservation until its bucket ends (the UTC hour or day): the budget is
then too small, never too large. A request that failed still counts against the hourly limit.

Limits: an hourly count of requests and a daily count of tokens per organization, and a daily
count of tokens for all organizations together. An organization without a settings row is
switched off. Nothing here holds or logs content.
"""

import math
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import (
    InvestigatorGlobalUsage,
    InvestigatorTenantSettings,
    InvestigatorUsage,
    Organization,
)
from hawkxdr.core.db.session import tenant_session
from hawkxdr.core.settings import InvestigatorSettings
from hawkxdr.investigator.providers import ModelReply, ModelRequest
from hawkxdr.tenants.service import TenantError

Clock = Callable[[], datetime]


@dataclass(frozen=True, slots=True)
class Limits:
    """What one organization may do. ``enabled`` false means no model call, ever."""

    enabled: bool
    daily_tokens: int
    hourly_requests: int
    daily_tokens_set: bool
    hourly_requests_set: bool
    """Whether the number is the organization's own, not the environment default."""


@dataclass(frozen=True, slots=True)
class Ticket:
    """A granted reservation. Settle it or release it."""

    org_id: UUID
    tokens: int
    day: date
    hour: datetime


class _Exceeded(Exception):
    def __init__(self, which: str) -> None:
        super().__init__(which)
        self.which = which


def estimate(request: ModelRequest, max_output_tokens: int) -> int:
    """Return the tokens to reserve: the input at 3 characters each, plus the maximum output."""
    return math.ceil((len(request.system) + len(request.user)) / 3) + max_output_tokens


def _buckets(now: datetime) -> tuple[date, datetime]:
    now = now.astimezone(UTC)
    return now.date(), now.replace(minute=0, second=0, microsecond=0)


def _day_start(day: date) -> datetime:
    return datetime(day.year, day.month, day.day, tzinfo=UTC)


class Budget:
    """Reads limits and keeps the counters. Holds no per-call state."""

    def __init__(
        self,
        factory: SessionFactory,
        settings: InvestigatorSettings,
        clock: Clock = lambda: datetime.now(UTC),
    ) -> None:
        """Use ``clock`` only in tests."""
        self._factory = factory
        self._settings = settings
        self._clock = clock

    async def limits(self, org_id: UUID) -> Limits:
        """Return the organization's switch and limits, with defaults filled in."""
        async with tenant_session(self._factory, org_id) as session:
            row = await session.get(InvestigatorTenantSettings, org_id)
        return self._limits(row)

    def _limits(self, row: InvestigatorTenantSettings | None) -> Limits:
        settings = self._settings
        if row is None:
            return Limits(
                False,
                settings.investigator_default_daily_tokens,
                settings.investigator_default_hourly_requests,
                False,
                False,
            )
        return Limits(
            row.enabled,
            settings.investigator_default_daily_tokens
            if row.daily_token_budget is None
            else row.daily_token_budget,
            settings.investigator_default_hourly_requests
            if row.hourly_request_limit is None
            else row.hourly_request_limit,
            row.daily_token_budget is not None,
            row.hourly_request_limit is not None,
        )

    async def reserve(self, org_id: UUID, tokens: int) -> Ticket | str:
        """Reserve one request and ``tokens``, or return which limit refused (a closed word).

        Refusals: ``hourly_requests``, ``daily_tokens``, ``global_tokens``. Nothing is changed
        when one refuses: the three counters move together or not at all.
        """
        day, hour = _buckets(self._clock())
        limits = await self.limits(org_id)
        cap = self._settings.investigator_global_daily_tokens
        if limits.hourly_requests < 1:
            return "hourly_requests"
        if tokens > limits.daily_tokens:
            return "daily_tokens"
        if tokens > cap:
            return "global_tokens"
        try:
            async with tenant_session(self._factory, org_id) as session:
                await self._bump(
                    session,
                    org_id,
                    "hour",
                    hour,
                    tokens,
                    1,
                    InvestigatorUsage.requests + 1 <= limits.hourly_requests,
                    "hourly_requests",
                )
                await self._bump(
                    session,
                    org_id,
                    "day",
                    _day_start(day),
                    tokens,
                    1,
                    InvestigatorUsage.tokens + tokens <= limits.daily_tokens,
                    "daily_tokens",
                )
                granted = await session.scalar(
                    insert(InvestigatorGlobalUsage)
                    .values(day=day, tokens=tokens)
                    .on_conflict_do_update(
                        index_elements=[InvestigatorGlobalUsage.day],
                        set_={
                            "tokens": InvestigatorGlobalUsage.tokens + tokens,
                            "updated_at": self._clock(),
                        },
                        where=InvestigatorGlobalUsage.tokens + tokens <= cap,
                    )
                    .returning(InvestigatorGlobalUsage.tokens)
                )
                if granted is None:
                    raise _Exceeded("global_tokens")
        except _Exceeded as refused:
            # The transaction rolled back, so the first two counters did not move either.
            return refused.which
        return Ticket(org_id, tokens, day, hour)

    async def _bump(
        self,
        session: AsyncSession,
        org_id: UUID,
        kind: str,
        start: datetime,
        tokens: int,
        requests: int,
        allowed: Any,
        which: str,
    ) -> None:
        granted = await session.scalar(
            insert(InvestigatorUsage)
            .values(
                org_id=org_id,
                bucket_kind=kind,
                bucket_start=start,
                tokens=tokens,
                requests=requests,
            )
            .on_conflict_do_update(
                index_elements=[
                    InvestigatorUsage.org_id,
                    InvestigatorUsage.bucket_kind,
                    InvestigatorUsage.bucket_start,
                ],
                set_={
                    "tokens": InvestigatorUsage.tokens + tokens,
                    "requests": InvestigatorUsage.requests + requests,
                    "updated_at": self._clock(),
                },
                where=allowed,
            )
            .returning(InvestigatorUsage.requests)
        )
        if granted is None:
            raise _Exceeded(which)

    async def settle(self, ticket: Ticket, actual_tokens: int | None) -> None:
        """Correct the reservation to ``actual_tokens``, or give it back when that is ``None``."""
        delta = -ticket.tokens if actual_tokens is None else actual_tokens - ticket.tokens
        if delta == 0:
            return
        async with tenant_session(self._factory, ticket.org_id) as session:
            for kind, start in (("hour", ticket.hour), ("day", _day_start(ticket.day))):
                await session.execute(
                    update(InvestigatorUsage)
                    .where(
                        InvestigatorUsage.org_id == ticket.org_id,
                        InvestigatorUsage.bucket_kind == kind,
                        InvestigatorUsage.bucket_start == start,
                    )
                    .values(tokens=_floor(InvestigatorUsage.tokens, delta))
                )
            await session.execute(
                update(InvestigatorGlobalUsage)
                .where(InvestigatorGlobalUsage.day == ticket.day)
                .values(tokens=_floor(InvestigatorGlobalUsage.tokens, delta))
            )

    async def usage(self, org_id: UUID) -> dict[str, int]:
        """Return the organization's current hour and day counters and the global day tokens."""
        day, hour = _buckets(self._clock())
        async with tenant_session(self._factory, org_id) as session:
            rows = {
                (row.bucket_kind, row.bucket_start): row
                for row in await session.scalars(select(InvestigatorUsage))
            }
            overall = await session.scalar(
                select(InvestigatorGlobalUsage.tokens).where(InvestigatorGlobalUsage.day == day)
            )
        hour_row, day_row = rows.get(("hour", hour)), rows.get(("day", _day_start(day)))
        return {
            "hour_requests": hour_row.requests if hour_row else 0,
            "day_tokens": day_row.tokens if day_row else 0,
            "day_requests": day_row.requests if day_row else 0,
            "global_day_tokens": overall or 0,
        }

    async def show(self, org_id: UUID) -> dict[str, Any]:
        """Return the switch and limits for the CLI. Raises if the organization is unknown."""
        async with tenant_session(self._factory, org_id) as session:
            if await session.get(Organization, org_id) is None:
                raise TenantError("organization not found")
        limits = await self.limits(org_id)
        settings = self._settings
        return {
            "enabled": limits.enabled,
            "daily_token_budget": limits.daily_tokens,
            "daily_token_budget_source": "organization" if limits.daily_tokens_set else "default",
            "hourly_request_limit": limits.hourly_requests,
            "hourly_request_limit_source": (
                "organization" if limits.hourly_requests_set else "default"
            ),
            "global_daily_token_cap": settings.investigator_global_daily_tokens,
            "provider": settings.investigator_provider,
        }


def _floor(column: Any, delta: int) -> Any:
    """``max(0, column + delta)`` as SQL."""
    return func.greatest(0, column + delta)


class BudgetGate:
    """The graph's gate for one organization: reserve before the call, settle after."""

    def __init__(self, budget: Budget, org_id: UUID, max_output_tokens: int) -> None:
        """Gate the model calls of ``org_id``."""
        self._budget = budget
        self._org_id = org_id
        self._max_output = max_output_tokens

    async def reserve(self, request: ModelRequest) -> Ticket | str:
        """Return a ticket, or the word of the limit that refused."""
        return await self._budget.reserve(self._org_id, estimate(request, self._max_output))

    async def settle(self, ticket: Ticket, reply: ModelReply | None) -> None:
        """Record the tokens the provider reported, or give the reservation back."""
        used = None if reply is None else reply.input_tokens + reply.output_tokens
        await self._budget.settle(ticket, used)
