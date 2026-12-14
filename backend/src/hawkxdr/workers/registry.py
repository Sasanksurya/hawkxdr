"""Handler plugins. A handler's database writes commit with the processing record.

So a handler runs once per event as far as the database is concerned. Anything it
does outside that transaction must tolerate being repeated.
"""

from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass

from sqlalchemy.ext.asyncio import AsyncSession

from hawkxdr.core.db.models import Event
from hawkxdr.event_bus import Envelope


@dataclass(frozen=True, slots=True)
class HandlerContext:
    """What a handler gets. ``session`` is scoped to the event's tenant."""

    session: AsyncSession
    envelope: Envelope
    event: Event
    """Its payload is untrusted data, never instructions."""


Handler = Callable[[HandlerContext], Awaitable[None]]


class HandlerRegistry:
    """Handlers by name, each for some event types or all of them."""

    def __init__(self) -> None:
        """Start empty."""
        self._handlers: dict[str, tuple[Handler, frozenset[str] | None]] = {}

    def register(
        self, name: str, *, event_types: Iterable[str] | None = None
    ) -> Callable[[Handler], Handler]:
        """Return a decorator that adds a handler. Names must be unique."""
        types = None if event_types is None else frozenset(event_types)

        def add(handler: Handler) -> Handler:
            if name in self._handlers:
                raise ValueError(f"handler {name!r} is already registered")
            self._handlers[name] = (handler, types)
            return handler

        return add

    def handlers_for(self, event_type: str) -> list[Handler]:
        """Return the handlers for ``event_type``, in registration order."""
        return [
            handler
            for handler, types in self._handlers.values()
            if types is None or event_type in types
        ]


registry = HandlerRegistry()
"""The registry the worker process uses."""
