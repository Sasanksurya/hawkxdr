"""Async engine construction."""

from uuid import uuid4

from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from hawkxdr.core import tracing
from hawkxdr.core.settings import DatabaseSettings

SessionFactory = async_sessionmaker[AsyncSession]


def _statement_name() -> str:
    return f"__asyncpg_{uuid4().hex}__"


def create_engine(settings: DatabaseSettings) -> AsyncEngine:
    """Create a pooled engine that also works behind PgBouncer in transaction mode.

    Prepared statement caches are disabled and names are unique, because
    consecutive transactions may run on different server connections.
    """
    engine = create_async_engine(
        settings.database_url.get_secret_value(),
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
        pool_pre_ping=True,
        hide_parameters=True,
        connect_args={
            "statement_cache_size": 0,
            "prepared_statement_cache_size": 0,
            "prepared_statement_name_func": _statement_name,
        },
    )
    tracing.instrument_engine(engine.sync_engine)
    return engine


def create_session_factory(engine: AsyncEngine) -> SessionFactory:
    """Create a session factory whose objects stay readable after commit."""
    return async_sessionmaker(engine, expire_on_commit=False)
