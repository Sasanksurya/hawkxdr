"""What a message processor answers, so the worker knows what to do with the message."""

from collections.abc import Callable, Coroutine
from dataclasses import dataclass
from typing import Any

from hawkxdr.event_bus import Delivery, Envelope


@dataclass(frozen=True, slots=True)
class Processed:
    """Done. ``new`` is false if the message had already been processed."""

    new: bool = True


@dataclass(frozen=True, slots=True)
class RetryLater:
    """Not done yet, and nothing is wrong: deliver it again after ``delay_seconds``."""

    delay_seconds: float


@dataclass(frozen=True, slots=True)
class GiveUp:
    """Done as far as it can be. Set the message aside, with a reason free of tenant data."""

    reason: str


Outcome = Processed | RetryLater | GiveUp
Processor = Callable[[Envelope, Delivery], Coroutine[Any, Any, Outcome]]
"""Handles one message. May raise :class:`PermanentError`, or any error to be retried."""
