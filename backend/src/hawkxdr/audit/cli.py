"""``hawkxdr-admin audit-verify`` and ``audit-anchor``.

Both read ``AuditSettings`` only: ``AUDIT_DATABASE_URL`` (the read-only audit role) and
``AUDIT_ANCHOR_KEY``. They never read the master key or ``DATABASE_URL``, and open no other
database access.
"""

import asyncio
import contextlib
import json
import signal
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated
from uuid import UUID

import structlog
import typer
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from hawkxdr.audit import anchors as anchor_codec
from hawkxdr.audit import verify as verifier
from hawkxdr.core.db.engine import SessionFactory, create_session_factory
from hawkxdr.core.logging import configure_logging
from hawkxdr.core.settings import AuditSettings

log = structlog.get_logger(__name__)

EXIT_BROKEN = 1
EXIT_ERROR = 2
RETRY_SECONDS = 30.0


def _settings() -> AuditSettings:
    try:
        return AuditSettings()
    except ValidationError as error:
        names = ", ".join(str(item["loc"][0]).upper() for item in error.errors())
        typer.echo(f"error: missing or invalid environment variables: {names}", err=True)
        raise typer.Exit(code=EXIT_ERROR) from None


def _engine(settings: AuditSettings) -> AsyncEngine:
    return create_async_engine(
        settings.audit_database_url.get_secret_value(),
        pool_size=2,
        max_overflow=0,
        pool_pre_ping=True,
        hide_parameters=True,
    )


def _read_anchors(source: str, key: bytes) -> tuple[list[anchor_codec.Anchor], int]:
    """Read anchor lines from a file (``-`` is standard input).

    Returns the good ones and the number of lines that claimed to be anchors and were not good.
    """
    lines = sys.stdin if source == "-" else Path(source).read_text(encoding="utf-8").splitlines()
    good: list[anchor_codec.Anchor] = []
    bad = 0
    for line in lines:
        anchor, valid = anchor_codec.parse_line(line, key)
        if anchor is None and valid:
            continue
        if anchor is None or not valid:
            bad += 1
        else:
            good.append(anchor)
    return good, bad


def audit_verify(
    org_id: Annotated[UUID | None, typer.Option("--org-id", help="One organization.")] = None,
    all_orgs: Annotated[bool, typer.Option("--all", help="Every organization.")] = False,
    anchors: Annotated[
        str | None,
        typer.Option("--anchors", help="A file of audit_anchor log lines (- for standard input)."),
    ] = None,
) -> None:
    """Walk the audit chain. Exit 0 if intact, 1 if anything is broken, 2 on a usage error.

    Reports the first broken seq and a closed kind: gap, reorder, broken_link, link_mismatch,
    changed_record, orphan_link, unchained_record, or a record missing for an approval or an
    execution. With --anchors it also finds a rewritten chain and a cut tail. Without anchors
    kept outside the database, those two are not detectable (docs/AUDIT.md).
    """
    if (org_id is None) == (not all_orgs):
        typer.echo("error: give exactly one of --org-id and --all", err=True)
        raise typer.Exit(code=EXIT_ERROR)
    settings = _settings()
    configure_logging(settings.log_level)
    found: list[anchor_codec.Anchor] = []
    bad = 0
    if anchors is not None:
        key = settings.anchor_key
        if key is None:
            typer.echo("error: --anchors needs AUDIT_ANCHOR_KEY", err=True)
            raise typer.Exit(code=EXIT_ERROR)
        try:
            found, bad = _read_anchors(anchors, key)
        except OSError:
            typer.echo("error: the anchors file could not be read", err=True)
            raise typer.Exit(code=EXIT_ERROR) from None

    async def run() -> verifier.Report:
        engine = _engine(settings)
        try:
            return await verifier.verify(
                create_session_factory(engine),
                None if org_id is None else [org_id],
                found,
                bad,
            )
        finally:
            await engine.dispose()

    report = asyncio.run(run())
    typer.echo(json.dumps(report.as_json(), indent=2))
    if not report.ok:
        raise typer.Exit(code=EXIT_BROKEN)


async def emit_anchors(factory: SessionFactory, key: bytes) -> int:
    """Write one anchor log line per organization's chain head. Returns how many."""
    async with factory() as session, session.begin():
        await session.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"))
        heads = await verifier.chain_heads(session)
    now = datetime.now(UTC)
    for org, seq, link in heads:
        anchor = anchor_codec.make_anchor(key, org, seq, link, now)
        log.info(anchor_codec.ANCHOR_EVENT, **anchor_codec.anchor_fields(anchor))
    return len(heads)


async def _loop(settings: AuditSettings, key: bytes, interval: float | None) -> None:
    engine = _engine(settings)
    factory = create_session_factory(engine)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(signum, stop.set)
    try:
        while not stop.is_set():
            try:
                await emit_anchors(factory, key)
            except Exception:
                log.exception("audit_anchor_failed")
                if interval is None:
                    raise
                wait = min(interval, RETRY_SECONDS)
            else:
                if interval is None:
                    return
                wait = interval
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), wait)
    finally:
        await engine.dispose()


def audit_anchor(
    interval_seconds: Annotated[
        float | None,
        typer.Option(
            min=1, help="Keep running and repeat. Default: write the anchors once and exit."
        ),
    ] = None,
) -> None:
    """Write the chain heads outside the database: one `audit_anchor` log line per organization.

    Each line carries an HMAC under AUDIT_ANCHOR_KEY (never the master key). Ship the log to
    storage that whoever can write the database cannot change.
    """
    settings = _settings()
    configure_logging(settings.log_level)
    key = settings.anchor_key
    if key is None:
        typer.echo("error: missing or invalid environment variables: AUDIT_ANCHOR_KEY", err=True)
        raise typer.Exit(code=EXIT_ERROR)
    asyncio.run(_loop(settings, key, interval_seconds))
