"""The database the runner uses: a throw-away container by default, the Compose one on request.

The container is the same Postgres image and role script as the tests, migrated with Alembic, and
it is removed when the run ends. The Compose database is used only when the caller names the
environment variables that hold its URLs; the runner then deletes its own tenants at the end.
"""

import asyncio
import os
import secrets
import subprocess
import sys
import time
from collections.abc import AsyncIterator, Mapping
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from hawkxdr.core.db.engine import SessionFactory, create_engine, create_session_factory
from hawkxdr.core.settings import DatabaseSettings

REPO = Path(__file__).resolve().parents[2]
BACKEND = REPO / "backend"
INIT_SCRIPT = REPO / "deploy" / "postgres" / "init-roles.sh"
DATABASE = "hawkxdr"
IMAGE = "postgres:16"
READY_SECONDS = 60.0


class DatabaseError(Exception):
    """The database could not be prepared. The message never holds a URL or a password."""


def _url(host: str, port: int, role: str, password: str) -> str:
    return f"postgresql+asyncpg://{role}:{password}@{host}:{port}/{DATABASE}"


def _alembic(owner_url: str) -> None:
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=BACKEND,
        env={**os.environ, "MIGRATION_DATABASE_URL": owner_url},
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        raise DatabaseError("the migration failed")


async def _can_log_in(url: str) -> bool:
    engine = create_async_engine(url, poolclass=NullPool, connect_args={"timeout": 5})
    try:
        async with engine.connect() as connection:
            await connection.execute(text("SELECT 1"))
    except Exception:  # a starting server fails in many ways
        return False
    finally:
        await engine.dispose()
    return True


@dataclass(slots=True)
class Database:
    """A session factory for the runtime role, and a way to delete what the runner made."""

    factory: SessionFactory
    cleanup_url: str | None = None
    """Superuser URL of a shared database; none for a throw-away one."""

    async def cleanup(self, org_ids: list[UUID]) -> None:
        """Delete the tenants the runner created. A throw-away database needs nothing."""
        if self.cleanup_url is None or not org_ids:
            return
        engine = create_async_engine(self.cleanup_url, poolclass=NullPool)
        try:
            async with engine.begin() as connection:
                # Foreign keys and append-only triggers would stop a plain delete; a superuser
                # may switch them off for this transaction only.
                await connection.execute(text("SET LOCAL session_replication_role = replica"))
                tables = (
                    (
                        await connection.execute(
                            text(
                                "SELECT table_name FROM information_schema.columns "
                                "WHERE table_schema = 'public' AND column_name = 'org_id'"
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
                for table in tables:
                    # Table names come from the catalog; the IDs are bound.
                    await connection.execute(
                        text(f'DELETE FROM "{table}" WHERE org_id = ANY(:ids)'),  # noqa: S608
                        {"ids": org_ids},
                    )
                await connection.execute(
                    text("DELETE FROM organizations WHERE id = ANY(:ids)"), {"ids": org_ids}
                )
        finally:
            await engine.dispose()


@asynccontextmanager
async def throwaway() -> AsyncIterator[Database]:
    """Start a migrated Postgres container, yield it, and remove the container."""
    from testcontainers.core.container import DockerContainer
    from testcontainers.core.wait_strategies import LogMessageWaitStrategy

    superuser, owner, app, relay, audit, retention = (secrets.token_hex(16) for _ in range(6))
    container = (
        DockerContainer(IMAGE)
        .with_env("POSTGRES_PASSWORD", superuser)
        .with_env("POSTGRES_DB", DATABASE)
        .with_env("HAWKXDR_OWNER_PASSWORD", owner)
        .with_env("HAWKXDR_APP_PASSWORD", app)
        .with_env("HAWKXDR_RELAY_PASSWORD", relay)
        .with_env("HAWKXDR_AUDIT_PASSWORD", audit)
        .with_env("HAWKXDR_RETENTION_PASSWORD", retention)
        .with_volume_mapping(str(INIT_SCRIPT), "/docker-entrypoint-initdb.d/init-roles.sh", "ro")
        .with_exposed_ports(5432)
        .waiting_for(LogMessageWaitStrategy("database system is ready to accept connections"))
    )
    try:
        await asyncio.to_thread(container.start)
    except Exception:
        raise DatabaseError("could not start the Postgres container; is Docker running?") from None
    engine = None
    try:
        host = container.get_container_host_ip()
        port = int(container.get_exposed_port(5432))
        owner_url = _url(host, port, "hawkxdr_owner", owner)
        deadline = time.monotonic() + READY_SECONDS
        # The temporary init server logs the same line, so a login is the real readiness check.
        while not await _can_log_in(owner_url):
            if time.monotonic() > deadline:
                raise DatabaseError("the Postgres container did not become ready")
            await asyncio.sleep(0.3)
        await asyncio.to_thread(_alembic, owner_url)
        engine = create_engine(
            DatabaseSettings(database_url=SecretStr(_url(host, port, "hawkxdr_app", app)))
        )
        yield Database(create_session_factory(engine))
    finally:
        if engine is not None:
            await engine.dispose()
        await asyncio.to_thread(container.stop)


@asynccontextmanager
async def compose(
    app_url_env: str, admin_url_env: str, environ: Mapping[str, str] | None = None
) -> AsyncIterator[Database]:
    """Use an existing database named by two environment variables (runtime and superuser URL)."""
    env = os.environ if environ is None else environ
    app_url, admin_url = env.get(app_url_env, ""), env.get(admin_url_env, "")
    if not app_url or not admin_url:
        raise DatabaseError(
            f"set {app_url_env} and {admin_url_env} (names only are read from flags)"
        )
    for url in (app_url, admin_url):
        if make_url(url).drivername != "postgresql+asyncpg":
            raise DatabaseError("database URLs must use the postgresql+asyncpg driver")
    engine = create_engine(DatabaseSettings(database_url=SecretStr(app_url)))
    try:
        yield Database(create_session_factory(engine), cleanup_url=admin_url)
    finally:
        await engine.dispose()
