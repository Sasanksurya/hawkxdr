"""The partition maintenance command, run as the ``maintenance`` service runs it."""

import asyncio
import os
import signal
import sys

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine
from typer.testing import CliRunner

from hawkxdr.tenants.cli import app
from tests.conftest import Postgres, alembic, scratch_database

COUNT = "SELECT count(*) FROM pg_inherits WHERE inhparent = 'public.events'::regclass"


async def test_one_shot_run_creates_partitions_ahead(postgres: Postgres) -> None:
    async with scratch_database(postgres) as database:
        url = postgres.url("hawkxdr_owner", postgres.owner_password, database)
        alembic(url, "upgrade", "head")
        result = await asyncio.to_thread(
            CliRunner().invoke,
            app,
            ["ensure-partitions", "--months-ahead", "6"],
            env={"MIGRATION_DATABASE_URL": url},
        )
        assert result.exit_code == 0, result.output
        engine = create_async_engine(url)
        try:
            async with engine.connect() as connection:
                assert await connection.scalar(text(COUNT)) == 7
        finally:
            await engine.dispose()


@pytest.mark.parametrize(
    ("reachable", "expected"),
    [(True, "events_partitions_ensured"), (False, "events_partitions_failed")],
)
async def test_service_keeps_running_and_stops_on_sigterm(
    postgres: Postgres, reachable: bool, expected: str
) -> None:
    url = postgres.owner_url if reachable else "postgresql+asyncpg://o:x@127.0.0.1:1/hawkxdr"
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-c",
        "from hawkxdr.tenants.cli import app; app()",
        "ensure-partitions",
        "--interval-seconds",
        "3600",
        env={**os.environ, "MIGRATION_DATABASE_URL": url},
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        assert process.stderr is not None
        async with asyncio.timeout(30):
            while expected not in (await process.stderr.readline()).decode():
                assert process.returncode is None
        process.send_signal(signal.SIGTERM)
        async with asyncio.timeout(10):
            await process.communicate()
        assert process.returncode == 0
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
