"""``hawkxdr-admin retention-run``: a dry run unless ``--apply``.

Reads ``RetentionSettings`` only: ``RETENTION_DATABASE_URL`` (the retention role) and the
periods. It never reads the master key or ``DATABASE_URL``.
"""

import asyncio
import json
from dataclasses import asdict
from datetime import datetime
from typing import Annotated, Any
from uuid import UUID, uuid4

import typer
from pydantic import ValidationError
from sqlalchemy.exc import DBAPIError

from hawkxdr.core.actors import cli_actor
from hawkxdr.core.db.engine import create_engine, create_session_factory
from hawkxdr.core.logging import configure_logging
from hawkxdr.core.settings import DatabaseSettings, RetentionSettings
from hawkxdr.retention import engine
from hawkxdr.tenants.service import TenantError, clean_actor

EXIT_INCOMPLETE = 1
EXIT_ERROR = 2


def _fail(message: str) -> typer.Exit:
    typer.echo(f"error: {message}", err=True)
    return typer.Exit(code=EXIT_ERROR)


def _settings() -> RetentionSettings:
    try:
        return RetentionSettings()
    except ValidationError as error:
        # The names and reasons only; input values are hidden by the settings themselves.
        problems = "; ".join(
            f"{str(item['loc'][0]).upper() if item['loc'] else 'settings'}: {item['msg']}"
            for item in error.errors()
        )
        raise _fail(f"missing or invalid environment variables: {problems}") from None


def _parse_as_of(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise _fail("--as-of must be a time such as 2027-01-31T10:00:00+00:00") from None
    if parsed.tzinfo is None:
        raise _fail("--as-of must say its offset from UTC, such as +00:00")
    return parsed


def options_from(settings: RetentionSettings) -> engine.Options:
    """Return the options one run uses."""
    return engine.Options(
        periods=settings.periods,
        batch_size=settings.retention_batch_size,
        lock_timeout_ms=settings.retention_lock_timeout_ms,
        statement_timeout_ms=settings.retention_statement_timeout_ms,
    )


def _org_json(report: engine.OrgReport, apply: bool) -> dict[str, Any]:
    data = asdict(report)
    data["org_id"] = str(report.org_id)
    unused = ("eligible", "held") if apply else ("deleted", "interrupted", "skipped_incidents")
    for name in unused:
        del data[name]
    return data


def retention_run(
    org_id: Annotated[UUID | None, typer.Option("--org-id", help="One organization.")] = None,
    all_orgs: Annotated[bool, typer.Option("--all", help="Every organization.")] = False,
    apply: Annotated[
        bool, typer.Option("--apply", help="Delete. Without it nothing is changed.")
    ] = False,
    as_of: Annotated[
        str | None,
        typer.Option("--as-of", help="Judge ages at this time. Apply needs the dry run's value."),
    ] = None,
    actor: Annotated[str | None, typer.Option("--actor", help="Your name (self-declared).")] = None,
    yes_all: Annotated[
        bool, typer.Option("--yes-all", help="Confirm that --apply --all deletes everywhere.")
    ] = False,
) -> None:
    """Prune old data. A dry run by default: it says what would go and what is held, and why.

    To delete, run it again with --apply, --as-of (the value the dry run printed) and --actor,
    and with --yes-all for --all. Periods come from RETENTION_*_DAYS; an unset period keeps
    that data for ever. Approval records, the audit chain, approvals and executions are never
    deleted (docs/RETENTION.md). Exit 0 done, 1 some batches were given up (run again), 2 usage
    or configuration error.
    """
    if (org_id is None) == (not all_orgs):
        raise _fail("give exactly one of --org-id and --all")
    if apply and (as_of is None or actor is None):
        raise _fail("--apply needs --as-of (printed by the dry run) and --actor")
    if apply and all_orgs and not yes_all:
        raise _fail("--apply --all deletes from every organization: add --yes-all")
    requested = None if as_of is None else _parse_as_of(as_of)
    revoker = None
    if actor is not None:
        try:
            revoker = cli_actor(clean_actor(actor))
        except TenantError as error:
            raise _fail(str(error)) from None
    settings = _settings()
    configure_logging(settings.log_level)
    options = options_from(settings)

    async def run() -> dict[str, Any]:
        database = create_engine(
            DatabaseSettings(
                database_url=settings.retention_database_url, db_pool_size=1, db_max_overflow=0
            )
        )
        factory = create_session_factory(database)
        try:
            now = await engine.database_now(factory)
            moment = requested or now
            if moment > now:
                raise engine.RetentionError("--as-of is in the future")
            found = await engine.organizations(factory)
            if org_id is not None and org_id not in found:
                raise engine.RetentionError("organization not found")
            run_id = uuid4()
            reports = []
            for org in found if org_id is None else [org_id]:
                if apply:
                    assert revoker is not None  # noqa: S101 - checked above
                    report = await engine.apply(
                        factory, org, options, moment, revoker, run_id=run_id
                    )
                else:
                    report = await engine.plan(factory, org, options, moment)
                reports.append(report)
        finally:
            await database.dispose()
        result: dict[str, Any] = {
            "mode": "apply" if apply else "dry_run",
            "as_of": moment.isoformat(),
            "periods_days": options.periods,
            "kept_for_ever": sorted(set(options.periods) - options.enabled),
            "organizations": [_org_json(report, apply) for report in reports],
        }
        if apply:
            result["run_id"] = str(run_id)
            result["complete"] = not any(report.interrupted for report in reports)
        return result

    try:
        result = asyncio.run(run())
    except engine.RetentionError as error:
        raise _fail(str(error)) from None
    except (DBAPIError, OSError) as error:
        # The class name only: a driver message can quote the connection.
        raise _fail(f"the database could not be used ({type(error).__name__})") from None
    typer.echo(json.dumps(result, indent=2))
    if apply and not result["complete"]:
        raise typer.Exit(code=EXIT_INCOMPLETE)
