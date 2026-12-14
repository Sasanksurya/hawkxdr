"""Tell "a dependency is down" apart from "this message cannot be handled".

Only the second counts towards the attempt limit.
"""

import asyncio

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.event_bus import BusUnavailableError

# SQLSTATE prefixes that blame the server, whatever the statement was: connection
# failure, disk full, too many connections, shutting down, I/O error, read-only
# (a standby during failover).
_SERVER_STATES = ("08", "53100", "53300", "57P", "58030", "25006")


class DatabaseUnavailableError(Exception):
    """The database did not answer when a message ran out of time."""


def _is_server_error(error: BaseException) -> bool:
    if isinstance(error, (BusUnavailableError, DatabaseUnavailableError)):
        return True
    if not isinstance(error, DBAPIError):
        return False
    state = getattr(error.orig, "sqlstate", None)
    return error.connection_invalidated or str(state).startswith(_SERVER_STATES)


async def database_answers(sessions: SessionFactory, timeout_seconds: float) -> bool:
    """Run a trivial query. Any failure means no."""
    try:
        async with asyncio.timeout(timeout_seconds), sessions() as session:
            await session.execute(text("SELECT 1"))
    except Exception:
        return False
    return True


async def is_outage(error: Exception, sessions: SessionFactory, timeout_seconds: float) -> bool:
    """Whether processing failed because Postgres or Redis is unavailable.

    Errors are not judged by their Python type alone: a handler can raise a timeout
    or connection error of its own, so the database is asked.
    """
    return _is_server_error(error) or not await database_answers(sessions, timeout_seconds)
