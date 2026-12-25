"""The event bus on Redis Streams.

Keys, for stream ``S`` and group ``G``:

* ``S`` -- published messages.
* ``S:G:retry`` -- sorted set of failed messages, scored by when they are due.
* ``S:G:redeliver`` -- stream of due retries and replays, read only by ``G``, so a
  later second group is not sent this group's retries.
* ``S:dlq`` -- dead letters. Never trimmed.

Trimming: ``XADD MAXLEN`` would discard unconsumed messages that are already marked
published, so entries are instead removed with ``XTRIM MINID ~``, never past the
oldest entry some group still has to process. Retrying and dead-lettering use
transactions or scripts, so a message is always in exactly one place.
"""

import json
import time
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any, cast

from redis.asyncio import Redis
from redis.exceptions import RedisError, ResponseError

from hawkxdr.event_bus.base import BusUnavailableError, DeadLetter, Delivery
from hawkxdr.event_bus.envelope import Envelope

# Due retries moved to the redeliver stream per read.
_RELEASE_BATCH = 100

# KEYS[1]: stream. ARGV[1]: length above which consumed entries are removed.
_TRIM = """
if redis.call('XLEN', KEYS[1]) <= tonumber(ARGV[1]) then return 0 end
local function parts(id)
    local ms, seq = string.match(id, '(%d+)-(%d+)')
    return tonumber(ms), tonumber(seq)
end
local floor
for _, group in ipairs(redis.call('XINFO', 'GROUPS', KEYS[1])) do
    local info = {}
    for i = 1, #group, 2 do info[group[i]] = group[i + 1] end
    local needed = info['last-delivered-id']
    if info['pending'] > 0 then
        needed = redis.call('XPENDING', KEYS[1], info['name'])[2]
    end
    if not floor then
        floor = needed
    else
        local ms, seq = parts(needed)
        local low_ms, low_seq = parts(floor)
        if ms < low_ms or (ms == low_ms and seq < low_seq) then floor = needed end
    end
end
if not floor then return 0 end
return redis.call('XTRIM', KEYS[1], 'MINID', '~', floor)
"""

# KEYS: retry set, redeliver stream. ARGV: now, batch size.
_RELEASE_DUE = """
local due = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', ARGV[1], 'LIMIT', 0, ARGV[2])
for _, member in ipairs(due) do
    local item = cjson.decode(member)
    redis.call('XADD', KEYS[2], '*', 'body', item[3], 'attempt', item[2])
    redis.call('ZREM', KEYS[1], member)
end
return #due
"""

# KEYS: dead-letter stream, redeliver stream. ARGV: dead-letter ID.
_REPLAY = """
local found = redis.call('XRANGE', KEYS[1], ARGV[1], ARGV[1])
if #found == 0 then return 0 end
local fields = found[1][2]
for i = 1, #fields, 2 do
    if fields[i] == 'body' then
        redis.call('XADD', KEYS[2], '*', 'body', fields[i + 1], 'attempt', 1)
    end
end
redis.call('XDEL', KEYS[1], ARGV[1])
return 1
"""

# KEYS: stream. ARGV: group, consumer.
_LEAVE = """
if #redis.call('XPENDING', KEYS[1], ARGV[1], '-', '+', 1, ARGV[2]) > 0 then return 0 end
return redis.call('XGROUP', 'DELCONSUMER', KEYS[1], ARGV[1], ARGV[2])
"""


@contextmanager
def _translated() -> Iterator[None]:
    """Report client failures as ``BusUnavailableError``."""
    try:
        yield
    except (RedisError, OSError, TimeoutError) as error:
        raise BusUnavailableError(f"{type(error).__name__}: {error}") from error


def _text(value: bytes | str) -> str:
    return value.decode() if isinstance(value, bytes) else value


class RedisStreamBus:
    """``EventBus`` on Redis Streams. The client must not decode responses."""

    def __init__(
        self,
        redis: Redis,
        *,
        stream: str,
        group: str,
        maxlen: int,
        new_messages_only: bool = False,
    ) -> None:
        """Use ``stream`` and the consumer group ``group``.

        A group that does not exist yet starts at the oldest message, or, with
        ``new_messages_only``, at the end of the stream. A group that exists is unchanged.
        """
        self._start = "$" if new_messages_only else "0"
        self._redis = redis
        self._group = group
        self._maxlen = maxlen
        self._stream = stream
        self._redeliver = f"{stream}:{group}:redeliver"
        self._retries = f"{stream}:{group}:retry"
        self._dead = f"{stream}:dlq"

    async def _eval(self, script: str, keys: Sequence[str], *args: str | int | float) -> Any:
        call = self._redis.eval(script, len(keys), *keys, *(str(arg) for arg in args))
        return await call

    async def ensure_group(self) -> None:
        """Create the group on both streams it reads."""
        with _translated():
            for stream, start in ((self._stream, self._start), (self._redeliver, "0")):
                try:
                    await self._redis.xgroup_create(stream, self._group, id=start, mkstream=True)
                except ResponseError as error:
                    if not str(error).startswith("BUSYGROUP"):
                        raise

    async def publish(self, envelopes: Sequence[Envelope]) -> None:
        """Append messages in one round trip, then trim consumed history."""
        if not envelopes:
            return
        with _translated():
            async with self._redis.pipeline(transaction=False) as pipeline:
                for envelope in envelopes:
                    body = envelope.model_dump_json(exclude_none=True)
                    pipeline.xadd(self._stream, {"body": body, "attempt": 1})
                await pipeline.execute()
            await self._eval(_TRIM, [self._stream], self._maxlen)

    async def consume(self, consumer: str, count: int, block_seconds: float) -> list[Delivery]:
        """Release due retries, then read them ahead of new messages."""
        with _translated():
            try:
                if await self._eval(
                    _RELEASE_DUE, [self._retries, self._redeliver], time.time(), _RELEASE_BATCH
                ):
                    await self._eval(_TRIM, [self._redeliver], self._maxlen)
                found = await self._read(self._redeliver, consumer, count, None)
                if len(found) < count:
                    block = None if found else max(1, int(block_seconds * 1000))
                    found += await self._read(self._stream, consumer, count - len(found), block)
            except ResponseError as error:
                # Redis lost the group, for example after being wiped.
                if not str(error).startswith("NOGROUP"):
                    raise
                await self.ensure_group()
                return []
        return found

    async def _read(
        self, stream: str, consumer: str, count: int, block: int | None
    ) -> list[Delivery]:
        reply = await self._redis.xreadgroup(
            self._group, consumer, {stream: ">"}, count=count, block=block
        )
        return [
            self._delivery(stream, entry_id, fields, 1)
            for _, entries in _streams(reply)
            for entry_id, fields in entries
        ]

    @staticmethod
    def _delivery(
        source: str, entry_id: bytes, fields: dict[bytes, bytes], times_delivered: int
    ) -> Delivery:
        attempt = fields.get(b"attempt", b"1")
        return Delivery(
            source=source,
            entry_id=_text(entry_id),
            body=fields.get(b"body", b""),
            attempt=(int(attempt) if attempt.isdigit() else 1) + times_delivered - 1,
        )

    async def reclaim(self, consumer: str, min_idle_seconds: float, count: int) -> list[Delivery]:
        """Claim idle pending entries with ``XAUTOCLAIM``."""
        found: list[Delivery] = []
        idle = int(min_idle_seconds * 1000)
        with _translated():
            for stream in (self._redeliver, self._stream):
                cursor = "0-0"
                while len(found) < count:
                    reply: Any = await self._redis.xautoclaim(
                        stream,
                        self._group,
                        consumer,
                        min_idle_time=idle,
                        start_id=cursor,
                        count=count - len(found),
                    )
                    cursor = _text(reply[0])
                    for entry_id, fields in reply[1]:
                        pending = await self._redis.xpending_range(
                            stream, self._group, min=entry_id, max=entry_id, count=1
                        )
                        times = int(cast("int", pending[0]["times_delivered"])) if pending else 1
                        found.append(self._delivery(stream, entry_id, fields, times))
                    if cursor == "0-0":
                        break
        return found

    async def hold(self, consumer: str, deliveries: Sequence[Delivery]) -> None:
        """Reset the idle time of pending entries. ``JUSTID`` keeps their delivery count."""
        with _translated():
            for delivery in deliveries:
                await self._redis.xclaim(
                    delivery.source,
                    self._group,
                    consumer,
                    min_idle_time=0,
                    message_ids=[delivery.entry_id],
                    justid=True,
                )

    async def ack(self, delivery: Delivery) -> None:
        """Acknowledge the entry."""
        with _translated():
            await self._redis.xack(delivery.source, self._group, delivery.entry_id)

    async def retry(self, delivery: Delivery, delay_seconds: float) -> None:
        """Park the message in the retry set and acknowledge it, in one transaction."""
        # The source and entry ID keep members unique.
        member = json.dumps(
            [
                f"{delivery.source}/{delivery.entry_id}",
                delivery.attempt + 1,
                delivery.body.decode(),
            ]
        )
        with _translated():
            async with self._redis.pipeline(transaction=True) as pipeline:
                pipeline.zadd(self._retries, {member: time.time() + delay_seconds})
                pipeline.xack(delivery.source, self._group, delivery.entry_id)
                await pipeline.execute()

    def _dead_fields(self, body: bytes, reason: str, attempts: int) -> dict[Any, Any]:
        return {
            "body": body,
            "reason": reason,
            "attempts": attempts,
            "failed_at": datetime.now(UTC).isoformat(),
        }

    async def dead_letter(self, delivery: Delivery, reason: str) -> None:
        """Move the message to the dead-letter stream in one transaction."""
        with _translated():
            async with self._redis.pipeline(transaction=True) as pipeline:
                pipeline.xadd(
                    self._dead, self._dead_fields(delivery.body, reason, delivery.attempt)
                )
                pipeline.xack(delivery.source, self._group, delivery.entry_id)
                await pipeline.execute()

    async def reject(self, body: bytes, reason: str) -> None:
        """Add straight to the dead-letter stream."""
        with _translated():
            await self._redis.xadd(self._dead, self._dead_fields(body, reason, 0))

    async def leave(self, consumer: str) -> None:
        """Delete the consumer unless it still owns messages, which would be lost."""
        with _translated():
            for stream in (self._stream, self._redeliver):
                await self._eval(_LEAVE, [stream], self._group, consumer)

    async def backlog(self) -> int:
        """Sum the group's lag and pending entries, plus waiting retries."""
        with _translated():
            total = int(await self._redis.zcard(self._retries))
            for stream in (self._stream, self._redeliver):
                total += await self._unfinished(stream)
        return total

    async def _unfinished(self, stream: str) -> int:
        try:
            groups = await self._redis.xinfo_groups(stream)
        except ResponseError as error:
            if "no such key" not in str(error).lower():
                raise
            return 0
        for group in groups:
            if _text(group["name"]) == self._group and group.get("lag") is not None:
                return int(group["lag"]) + int(group["pending"])
        # No group yet, or Redis cannot tell the lag: assume nothing is consumed.
        return int(await self._redis.xlen(stream))

    async def dead_letter_count(self) -> int:
        """Read the length of the dead-letter stream."""
        with _translated():
            return int(await self._redis.xlen(self._dead))

    async def list_dead_letters(self, limit: int) -> list[DeadLetter]:
        """Read the dead-letter stream from the oldest entry."""
        with _translated():
            entries = cast(
                "list[tuple[bytes, dict[bytes, bytes]]]",
                await self._redis.xrange(self._dead, count=limit),
            )
        return [
            DeadLetter(
                id=_text(entry_id),
                body=fields.get(b"body", b""),
                reason=fields.get(b"reason", b"").decode(errors="replace"),
                attempts=int(fields.get(b"attempts", b"0")),
                failed_at=_text(fields.get(b"failed_at", b"")),
            )
            for entry_id, fields in entries
        ]

    async def replay_dead_letter(self, dead_letter_id: str) -> bool:
        """Move one dead letter to the redeliver stream atomically."""
        await self.ensure_group()
        with _translated():
            try:
                return bool(
                    await self._eval(_REPLAY, [self._dead, self._redeliver], dead_letter_id)
                )
            except ResponseError as error:
                if "Invalid stream ID" not in str(error):
                    raise
                return False

    async def purge_dead_letters(self) -> int:
        """Delete the dead-letter stream."""
        with _translated():
            async with self._redis.pipeline(transaction=True) as pipeline:
                pipeline.xlen(self._dead)
                pipeline.delete(self._dead)
                count, _ = await pipeline.execute()
        return int(count)

    async def close(self) -> None:
        """Close the Redis client."""
        await self._redis.aclose()


def _streams(reply: Any) -> list[tuple[Any, list[tuple[bytes, dict[bytes, bytes]]]]]:
    """Normalise an ``XREADGROUP`` reply, which differs between RESP2 and RESP3."""
    if not reply:
        return []
    if isinstance(reply, dict):
        return [(name, entries) for name, entries in reply.items()]
    return [(name, entries) for name, entries in reply]
