"""Count (dry run) or delete (apply) what the retention periods allow, one organization at a time.

Every transaction is scoped to one organization by row-level security and has a lock and a
statement timeout. Rows that live traffic holds locked are skipped, never waited for. Each batch
of deletes and its ``retention_log`` row commit together, so a run that stops half way leaves a
true record and can simply be run again.
"""

import json
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import structlog
from sqlalchemy import CursorResult, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.retention import rules

# Lock not available, statement cancelled by its timeout, deadlock, serialization failure, and a
# reference that appeared while we were deleting. The batch is rolled back and left for later.
GIVE_UP = frozenset({"55P03", "57014", "40P01", "40001", "23503"})
INCIDENT_BATCH = 50

log = structlog.get_logger(__name__)

BeforeCommit = Callable[[str, AsyncSession], Awaitable[None]]
"""Called inside each batch's transaction, after its deletes. For tests."""


class RetentionError(Exception):
    """The run cannot start. The message holds no connection details."""


@dataclass(frozen=True)
class Options:
    """What one run uses. Recorded with every batch."""

    periods: dict[str, int | None]
    batch_size: int = 1000
    lock_timeout_ms: int = 1000
    statement_timeout_ms: int = 30_000

    @property
    def enabled(self) -> frozenset[str]:
        """The categories that have a period. The others are kept for ever."""
        return frozenset(name for name, days in self.periods.items() if days is not None)

    def cutoffs(self, as_of: datetime) -> dict[str, datetime]:
        """Rows of a category older than its cutoff may go."""
        return {
            f"{name}_cutoff": as_of - timedelta(days=days)
            for name, days in self.periods.items()
            if days is not None
        }

    def as_record(self) -> dict[str, Any]:
        """Return the settings as ``retention_log`` stores them."""
        return {
            "periods_days": self.periods,
            "batch_size": self.batch_size,
            "lock_timeout_ms": self.lock_timeout_ms,
            "statement_timeout_ms": self.statement_timeout_ms,
        }


@dataclass
class OrgReport:
    """What one organization's run found (dry run) or did (apply)."""

    org_id: UUID
    eligible: dict[str, int] = field(default_factory=dict)
    held: dict[str, dict[str, int]] = field(default_factory=dict)
    deleted: dict[str, int] = field(default_factory=dict)
    interrupted: list[str] = field(default_factory=list)
    """Tables where a batch was given up on a lock or a timeout. Run again for the rest."""
    skipped_incidents: int = 0
    """Incidents left because live traffic held them or a row of theirs."""


def _sqlstate(error: DBAPIError) -> str:
    return str(getattr(error.orig, "sqlstate", "") or "")


@asynccontextmanager
async def scoped(
    factory: SessionFactory, org_id: UUID, options: Options, *, read_only: bool = False
) -> AsyncIterator[AsyncSession]:
    """One retention transaction: the organization's rows only, with both timeouts."""
    async with factory() as session, session.begin():
        if read_only:
            await session.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"))
        await session.execute(
            text(
                "SELECT set_config('app.current_org_id', :org, true), "
                "set_config('lock_timeout', :lock, true), "
                "set_config('statement_timeout', :statement, true)"
            ),
            {
                "org": str(org_id),
                "lock": str(options.lock_timeout_ms),
                "statement": str(options.statement_timeout_ms),
            },
        )
        yield session


async def database_now(factory: SessionFactory) -> datetime:
    """Return the database's clock, which every age is judged by."""
    async with factory() as session:
        now = await session.scalar(text("SELECT clock_timestamp()"))
    assert isinstance(now, datetime)  # noqa: S101 - narrows the type
    return now


async def organizations(factory: SessionFactory) -> list[UUID]:
    """Every organization's ID, which is all the role may see of them."""
    async with factory() as session:
        return list(await session.scalars(text("SELECT id FROM organizations ORDER BY id")))


def _old(table: rules.Table) -> str:
    return f"t.org_id = :org AND t.{table.age} < :{table.category}_cutoff"


def _free(holds: tuple[tuple[str, str], ...]) -> str:
    return "".join(f" AND NOT coalesce({predicate}, false)" for _, predicate in holds)


def _count_statement(table: rules.Table, context: rules.Context) -> tuple[str, list[str]]:
    holds = table.holds(context)
    columns = [f"count(*) FILTER (WHERE true{_free(holds)}) AS eligible"]
    for index, (_, predicate) in enumerate(holds):
        # Each held row is counted once, under the first reason that holds it.
        columns.append(
            f"count(*) FILTER (WHERE coalesce({predicate}, false){_free(holds[:index])}) "
            f"AS held_{index}"
        )
    sql = f"SELECT {', '.join(columns)} FROM public.{table.name} AS t WHERE {_old(table)}"  # noqa: S608
    return sql, [reason for reason, _ in holds]


def _delete_statement(table: rules.Table, context: rules.Context) -> str:
    keys = ", ".join(f"t.{key}" for key in table.keys)
    match = " AND ".join(f"t.{key} = doomed.{key}" for key in table.keys)
    return (
        f"WITH doomed AS MATERIALIZED (SELECT {keys} FROM public.{table.name} AS t "  # noqa: S608
        f"WHERE {_old(table)}{_free(table.holds(context))} "
        "LIMIT :limit FOR UPDATE OF t SKIP LOCKED) "
        f"DELETE FROM public.{table.name} AS t USING doomed WHERE t.org_id = :org AND {match}"
    )


async def plan(
    factory: SessionFactory, org_id: UUID, options: Options, as_of: datetime
) -> OrgReport:
    """Count what an apply with the same ``as_of`` would delete, and what is held. Reads only."""
    report = OrgReport(org_id)
    context = rules.Context(options.enabled, applying=False)
    params = {"org": org_id, **options.cutoffs(as_of)}
    async with scoped(factory, org_id, options, read_only=True) as session:
        if rules.INCIDENTS in options.enabled:
            await _plan_incidents(session, report, params)
        for table in rules.TABLES:
            if table.category not in options.enabled:
                continue
            sql, reasons = _count_statement(table, context)
            row = (await session.execute(text(sql), params)).one()
            report.eligible[table.name] = row.eligible
            held = {
                reason: count
                for index, reason in enumerate(reasons)
                if (count := row._mapping[f"held_{index}"])
            }
            if held:
                report.held[table.name] = held
    return report


async def _plan_incidents(session: AsyncSession, report: OrgReport, params: dict[str, Any]) -> None:
    for child in rules.INCIDENT_CHILDREN:
        report.eligible[child] = int(
            await session.scalar(
                text(
                    f"SELECT count(*) FROM public.{child} AS t WHERE t.org_id = :org "  # noqa: S608
                    "AND EXISTS (SELECT 1 FROM public.incidents x WHERE x.org_id = t.org_id "
                    f"AND x.id = t.incident_id AND {rules.releasable('x')})"
                ),
                params,
            )
            or 0
        )
    old = f"coalesce(t.resolved_at, t.last_seen) < :{rules.INCIDENTS}_cutoff"
    row = (
        await session.execute(
            text(
                f"SELECT count(*) FILTER (WHERE {rules.releasable('t')}) AS eligible, "  # noqa: S608
                "count(*) FILTER (WHERE t.status <> 'resolved') AS unresolved, "
                "count(*) FILTER (WHERE t.status = 'resolved' "
                f"AND NOT ({rules.undecided('t')})) AS decided "
                f"FROM public.incidents AS t WHERE t.org_id = :org AND {old}"
            ),
            params,
        )
    ).one()
    report.eligible["incidents"] = row.eligible
    held = {"unresolved": row.unresolved, "approval": row.decided}
    if any(held.values()):
        report.held["incidents"] = {reason: count for reason, count in held.items() if count}


@dataclass
class _Run:
    factory: SessionFactory
    options: Options
    as_of: datetime
    actor: str
    run_id: UUID
    before_commit: BeforeCommit | None

    async def record(self, session: AsyncSession, org_id: UUID, counts: dict[str, int]) -> None:
        """Write the batch's row, in the batch's own transaction. Never reads it back."""
        await session.execute(
            text(
                "INSERT INTO retention_log (org_id, run_id, as_of, settings, counts, actor) "
                "VALUES (:org, :run, :as_of, CAST(:settings AS jsonb), CAST(:counts AS jsonb), "
                ":actor)"
            ),
            {
                "org": org_id,
                "run": self.run_id,
                "as_of": self.as_of,
                "settings": json.dumps(self.options.as_record(), sort_keys=True),
                "counts": json.dumps(counts, sort_keys=True),
                "actor": self.actor,
            },
        )


async def apply(
    factory: SessionFactory,
    org_id: UUID,
    options: Options,
    as_of: datetime,
    actor: str,
    *,
    run_id: UUID | None = None,
    before_commit: BeforeCommit | None = None,
) -> OrgReport:
    """Delete what is older than the cutoffs of ``as_of`` and held by nothing.

    ``actor`` is ``cli:<name> (self-declared)``; the database refuses any other form.
    """
    run = _Run(factory, options, as_of, actor, run_id or uuid4(), before_commit)
    report = OrgReport(org_id)
    params = {"org": org_id, "limit": options.batch_size, **options.cutoffs(as_of)}
    if rules.INCIDENTS in options.enabled:
        await _apply_incidents(run, report, params)
    context = rules.Context(options.enabled, applying=True)
    for table in rules.TABLES:
        if table.category in options.enabled:
            await _apply_table(run, report, table, _delete_statement(table, context), params)
    if not report.deleted:
        # A run that found nothing is still a run.
        async with scoped(factory, org_id, options) as session:
            await run.record(session, org_id, {})
    return report


async def _apply_table(
    run: _Run, report: OrgReport, table: rules.Table, statement: str, params: dict[str, Any]
) -> None:
    while True:
        try:
            async with scoped(run.factory, report.org_id, run.options) as session:
                result = await session.execute(text(statement), params)
                assert isinstance(result, CursorResult)  # noqa: S101 - narrows the type
                count = result.rowcount
                if count:
                    await run.record(session, report.org_id, {table.name: count})
                    if run.before_commit is not None:
                        await run.before_commit(table.name, session)
        except DBAPIError as error:
            _give_up(error, report, table.name)
            return
        if count:
            report.deleted[table.name] = report.deleted.get(table.name, 0) + count
        if count < run.options.batch_size:
            return


def _give_up(error: DBAPIError, report: OrgReport, table: str) -> None:
    state = _sqlstate(error)
    if state not in GIVE_UP:
        raise error
    log.warning("retention_batch_given_up", org_id=str(report.org_id), table=table, sqlstate=state)
    report.interrupted.append(table)


async def _apply_incidents(run: _Run, report: OrgReport, params: dict[str, Any]) -> None:
    org_id = report.org_id
    async with scoped(run.factory, org_id, run.options, read_only=True) as session:
        candidates = list(
            await session.scalars(
                text(
                    "SELECT t.id FROM public.incidents AS t WHERE t.org_id = :org "  # noqa: S608
                    f"AND {rules.releasable('t')} ORDER BY t.resolved_at, t.id"
                ),
                params,
            )
        )
    size = min(run.options.batch_size, INCIDENT_BATCH)
    for start in range(0, len(candidates), size):
        counts: dict[str, int] = {}
        skipped = 0
        try:
            async with scoped(run.factory, org_id, run.options) as session:
                for incident_id in candidates[start : start + size]:
                    removed = await _delete_incident(session, {**params, "incident": incident_id})
                    if removed is None:
                        skipped += 1
                        continue
                    for table, count in removed.items():
                        counts[table] = counts.get(table, 0) + count
                if counts:
                    await run.record(session, org_id, counts)
                    if run.before_commit is not None:
                        await run.before_commit("incidents", session)
        except DBAPIError as error:
            _give_up(error, report, "incidents")
            return
        report.skipped_incidents += skipped
        for table, count in counts.items():
            report.deleted[table] = report.deleted.get(table, 0) + count


async def _delete_incident(session: AsyncSession, params: dict[str, Any]) -> dict[str, int] | None:
    """Delete one incident and what belongs to it, or nothing (``None``) if it is in use."""
    check = (
        "SELECT t.id FROM public.incidents AS t WHERE t.org_id = :org AND t.id = :incident "  # noqa: S608
        f"AND {rules.releasable('t')}"
    )
    try:
        async with session.begin_nested():
            locked = await session.scalar(text(f"{check} FOR UPDATE OF t SKIP LOCKED"), params)
            # Asked again with the lock held: a decision committed just before it is seen now.
            if locked is None or await session.scalar(text(check), params) is None:
                return None
            removed: dict[str, int] = {}
            for child in rules.INCIDENT_CHILDREN:
                where = (
                    f"FROM public.{child} AS t WHERE t.org_id = :org AND t.incident_id = :incident"
                )
                # NOWAIT: a row in use means this incident waits for a later run.
                await session.execute(text(f"SELECT 1 {where} FOR UPDATE OF t NOWAIT"), params)
                result = await session.execute(text(f"DELETE {where}"), params)
                assert isinstance(result, CursorResult)  # noqa: S101 - narrows the type
                if result.rowcount:
                    removed[child] = result.rowcount
            await session.execute(
                text(
                    "DELETE FROM public.incidents AS t WHERE t.org_id = :org AND t.id = :incident"
                ),
                params,
            )
            removed["incidents"] = 1
            return removed
    except DBAPIError as error:
        if _sqlstate(error) not in GIVE_UP:
            raise
        return None
