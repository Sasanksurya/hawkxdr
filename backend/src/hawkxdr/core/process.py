"""Lifecycle helpers for long-running background processes."""

import asyncio
import contextlib
import signal
from pathlib import Path


def stop_on_signals() -> asyncio.Event:
    """Return an event that SIGINT or SIGTERM sets."""
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(signum, stop.set)
    return stop


async def pause(stop: asyncio.Event, seconds: float) -> None:
    """Sleep for ``seconds``, or less if ``stop`` is set."""
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(stop.wait(), seconds)


def heartbeat(path: Path) -> None:
    """Record that the main loop is alive. The healthcheck reads the file's age."""
    with contextlib.suppress(OSError):
        path.touch()
