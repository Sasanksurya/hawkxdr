"""The policy engine as an OPA server reached over HTTP."""

import asyncio
from collections.abc import Mapping

import httpx
from pydantic import BaseModel, JsonValue, ValidationError

from hawkxdr.guard.base import Decision, PolicyEngineError

DECISION_PATH = "v1/data/hawkxdr/guard/decision"


class _Response(BaseModel):
    # OPA answers 200 with no "result" when the policy is not loaded.
    result: Decision


class OpaPolicyEngine:
    """Asks one OPA server, over a pool of connections shared by all requests."""

    def __init__(self, url: str, timeout_seconds: float) -> None:
        """Connect lazily to ``url``."""
        self._timeout = timeout_seconds
        # trust_env=False: a proxy variable must never route content somewhere else.
        self._client = httpx.AsyncClient(base_url=url, timeout=timeout_seconds, trust_env=False)

    async def evaluate(self, document: Mapping[str, JsonValue]) -> Decision:
        """Evaluate within the timeout, or raise ``PolicyEngineError``."""
        try:
            # Bounds the whole call; httpx's timeouts apply to each step of it.
            async with asyncio.timeout(self._timeout):
                response = await self._client.post(
                    DECISION_PATH,
                    # Without this, a failing builtin silently switches its rule off.
                    params={"strict-builtin-errors": "true"},
                    json={"input": dict(document)},
                )
            response.raise_for_status()
            return _Response.model_validate_json(response.content).result
        except (httpx.HTTPError, TimeoutError, OSError, ValidationError) as error:
            # Only the class name: the original may carry parts of the request.
            raise PolicyEngineError(type(error).__name__) from None

    async def close(self) -> None:
        """Close the pool."""
        await self._client.aclose()
