"""Ask the inline guard whether content may pass.

A check never fails silently. When the server cannot be asked (network error,
timeout, 5xx, 408, 429 or an unreadable answer), the result comes from the client
fail mode, ``client_failure`` says why, and a warning is logged. A refusal that
means the caller is misconfigured (any other 4xx) raises ``HawkXDRError``.
Content is never logged, and never put in an error.
"""

import asyncio
import json
import logging
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal, NotRequired, TypedDict, get_args

import httpx

from hawkxdr_sdk.transport import HawkXDRError, SignedTransport

GUARD_PATH = "/v1/guard/check"
DEFAULT_TIMEOUT_SECONDS = 0.5

GuardAction = Literal["allow", "block", "alert"]
GuardStage = Literal["input", "output", "tool_call"]
ClientFailMode = Literal["closed", "open"]

log = logging.getLogger("hawkxdr_sdk")


class Tool(TypedDict):
    """The tool a ``tool_call`` check is about."""

    name: str
    arguments: NotRequired[dict[str, Any]]


@dataclass(frozen=True, slots=True)
class GuardMatch:
    """One rule that matched."""

    rule_id: str
    severity: str
    reason: str
    tags: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class GuardResult:
    """What to do with the content. Proceed only when ``allowed``."""

    action: GuardAction
    matches: tuple[GuardMatch, ...] = ()
    decision_id: str | None = None
    """``None`` when the client fail mode decided, so nothing may have been recorded."""
    engine_error: bool = False
    """The server's policy engine did not answer, and its fail mode decided."""
    bypassed: bool = False
    """The tenant's kill switch is on."""
    would_have_action: GuardAction | None = None
    """Set in a dry run: what ``action`` would have been."""
    client_failure: str | None = None
    """Why the server gave no decision, such as ``timeout`` or ``http_503``."""

    @property
    def allowed(self) -> bool:
        """Whether the content may pass: ``allow`` or ``alert``."""
        return self.action in ("allow", "alert")


def _action(value: object) -> GuardAction:
    for action in get_args(GuardAction):
        if value == action:
            return action  # type: ignore[no-any-return]
    raise ValueError("unknown action")


def _parse(answer: Any) -> GuardResult:
    would_have = answer.get("would_have_action")
    return GuardResult(
        action=_action(answer["action"]),
        matches=tuple(
            GuardMatch(
                rule_id=match["rule_id"],
                severity=match["severity"],
                reason=match["reason"],
                tags=tuple(match["tags"]),
            )
            for match in answer["matches"]
        ),
        decision_id=str(answer["decision_id"]),
        engine_error=bool(answer["engine_error"]),
        bypassed=bool(answer.get("bypassed", False)),
        would_have_action=None if would_have is None else _action(would_have),
    )


class GuardClient:
    """Guard checks for one application. Reached as ``HawkXDRClient.guard``."""

    def __init__(
        self,
        transport: SignedTransport,
        *,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        fail_mode: ClientFailMode = "closed",
    ) -> None:
        """Check through ``transport``, answering by ``fail_mode`` when it fails."""
        # A mistyped mode must not turn into "open".
        if fail_mode not in get_args(ClientFailMode):
            raise ValueError("fail_mode must be 'closed' or 'open'")
        self._transport = transport
        self._timeout = timeout_seconds
        self._fail_mode: ClientFailMode = fail_mode

    async def check(
        self,
        stage: GuardStage,
        content: str,
        tool: Tool | None = None,
        session_id: str | None = None,
        actor_id: str | None = None,
        metadata: Mapping[str, str | int | float | bool | None] | None = None,
    ) -> GuardResult:
        """Decide whether ``content`` may pass. The API key needs ``guard:check``.

        Raises ``HawkXDRError`` when the server refuses the request itself.
        """
        payload: dict[str, Any] = {"stage": stage, "content": content}
        optional = {
            "tool": tool,
            "session_id": session_id,
            "actor_id": actor_id,
            "metadata": None if metadata is None else dict(metadata),
        }
        payload.update({name: value for name, value in optional.items() if value is not None})
        body = json.dumps(payload, separators=(",", ":")).encode()

        try:
            # Bounds the whole call; httpx's timeouts apply to each step of it.
            async with asyncio.timeout(self._timeout):
                response = await self._transport.post(
                    GUARD_PATH, body, timeout_seconds=self._timeout
                )
        except (TimeoutError, httpx.TimeoutException):
            return self._failed("timeout")
        except (httpx.HTTPError, OSError):
            return self._failed("network")

        status = response.status_code
        if status == httpx.codes.OK:
            try:
                return _parse(response.json())
            except (ValueError, KeyError, TypeError, AttributeError):
                return self._failed("bad_response")
        if 400 <= status < 500 and status not in (408, 429):
            raise HawkXDRError(status)
        return self._failed(f"http_{status}")

    def _failed(self, reason: str) -> GuardResult:
        action: GuardAction = "allow" if self._fail_mode == "open" else "block"
        log.warning("guard check got no decision (%s); client fail mode: %s", reason, action)
        return GuardResult(action=action, client_failure=reason)
