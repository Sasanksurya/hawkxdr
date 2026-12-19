"""Keyset paging for the list endpoints: newest first, ties broken by ID, 100 rows at most."""

import base64
import binascii
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import ColumnElement, and_, or_

MAX_PAGE_SIZE = 100
DEFAULT_PAGE_SIZE = 50
_MAX_CURSOR_CHARS = 200
_CURSOR = re.compile(r"[A-Za-z0-9_-]+")


class CursorInvalid(ValueError):
    """The cursor is not one this server wrote."""


@dataclass(frozen=True, slots=True)
class Cursor:
    """The sort key of the last row of a page."""

    at: datetime
    id: UUID

    def encode(self) -> str:
        """Return the cursor as an opaque URL-safe string."""
        raw = f"{self.at.isoformat()}|{self.id}".encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    @classmethod
    def decode(cls, text: str) -> "Cursor":
        """Parse what :meth:`encode` wrote, or raise :class:`CursorInvalid`."""
        if len(text) > _MAX_CURSOR_CHARS or _CURSOR.fullmatch(text) is None:
            raise CursorInvalid
        try:
            raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)).decode("ascii")
            at_text, id_text = raw.split("|")
            cursor = cls(datetime.fromisoformat(at_text), UUID(id_text))
        except (binascii.Error, UnicodeDecodeError, ValueError):
            raise CursorInvalid from None
        if cursor.at.tzinfo is None:
            raise CursorInvalid
        return cursor


def after(at_column: Any, id_column: Any, cursor: Cursor) -> ColumnElement[bool]:
    """Return the condition for the rows that follow ``cursor`` in ``(at DESC, id ASC)``."""
    return or_(at_column < cursor.at, and_(at_column == cursor.at, id_column > cursor.id))


def split_page[T](
    rows: list[T], limit: int, key: Callable[[T], Cursor]
) -> tuple[list[T], str | None]:
    """Cut ``limit + 1`` fetched rows to a page and the cursor of the next one, if any."""
    if len(rows) <= limit:
        return rows, None
    page = rows[:limit]
    return page, key(page[-1]).encode()
