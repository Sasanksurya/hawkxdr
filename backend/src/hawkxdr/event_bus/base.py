"""What the rest of the platform may know about the event bus.

Delivery is at least once: every consumer must tolerate a repeated message.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from hawkxdr.event_bus.envelope import Envelope


class BusUnavailableError(Exception):
    """The bus did not complete the operation, which may be retried."""


@dataclass(frozen=True, slots=True)
class Delivery:
    """A message handed to one consumer, pending until acked, retried or dead-lettered."""

    source: str
    """Opaque: where the bus must acknowledge it."""
    entry_id: str
    body: bytes
    """Not yet validated."""
    attempt: int
    """1 for the first delivery. Counts failures and takeovers from crashed consumers."""


@dataclass(frozen=True, slots=True)
class DeadLetter:
    """A message set aside for an operator."""

    id: str
    body: bytes
    reason: str
    attempts: int
    failed_at: str


class EventBus(Protocol):
    """A durable bus with one consumer group, fixed at construction."""

    async def ensure_group(self) -> None:
        """Create the consumer group if missing. It starts at the oldest message."""
        ...

    async def publish(self, envelopes: Sequence[Envelope]) -> None:
        """Append messages. On failure, any subset may have been published."""
        ...

    async def consume(self, consumer: str, count: int, block_seconds: float) -> list[Delivery]:
        """Return up to ``count`` new or due messages, waiting up to ``block_seconds``."""
        ...

    async def reclaim(self, consumer: str, min_idle_seconds: float, count: int) -> list[Delivery]:
        """Take over messages that another consumer has left pending too long."""
        ...

    async def hold(self, consumer: str, deliveries: Sequence[Delivery]) -> None:
        """Keep messages with ``consumer``, without counting another delivery."""
        ...

    async def ack(self, delivery: Delivery) -> None:
        """Mark a message as done."""
        ...

    async def retry(self, delivery: Delivery, delay_seconds: float) -> None:
        """Redeliver after ``delay_seconds``, and acknowledge the original atomically."""
        ...

    async def dead_letter(self, delivery: Delivery, reason: str) -> None:
        """Set a message aside, and acknowledge the original atomically."""
        ...

    async def reject(self, body: bytes, reason: str) -> None:
        """Set aside a message that could not be published at all."""
        ...

    async def leave(self, consumer: str) -> None:
        """Forget a consumer that has nothing pending."""
        ...

    async def backlog(self) -> int:
        """Messages not yet done: undelivered, pending or waiting to retry."""
        ...

    async def dead_letter_count(self) -> int:
        """Messages set aside and not yet replayed or purged, over every consumer group."""
        ...

    async def list_dead_letters(self, limit: int) -> list[DeadLetter]:
        """Return the oldest dead letters."""
        ...

    async def replay_dead_letter(self, dead_letter_id: str) -> bool:
        """Deliver a dead letter again with a fresh attempt count. False if unknown."""
        ...

    async def purge_dead_letters(self) -> int:
        """Delete every dead letter and return how many there were."""
        ...

    async def close(self) -> None:
        """Release connections."""
        ...
