"""Signed POST requests, shared by event sending and guard checks."""

import httpx

from hawkxdr_sdk.signer import Signer


class HawkXDRError(Exception):
    """The server did not accept the request."""

    def __init__(self, status_code: int, body: str = "") -> None:
        """Keep the status so callers can decide whether to retry."""
        detail = f": {body}" if body else ""
        super().__init__(f"HawkXDR returned {status_code}{detail}")
        self.status_code = status_code


class SignedTransport:
    """One connection pool and signer for one application."""

    def __init__(self, http: httpx.AsyncClient, signer: Signer) -> None:
        """Send through ``http``, signing with ``signer``."""
        self._http = http
        self._signer = signer

    async def post(
        self, path: str, body: bytes, *, timeout_seconds: float | None = None
    ) -> httpx.Response:
        """Sign ``body`` afresh and POST it, with the pool's timeout unless one is given."""
        request = self._http.build_request(
            "POST",
            path,
            content=body,
            headers={"Content-Type": "application/json"},
            timeout=httpx.USE_CLIENT_DEFAULT if timeout_seconds is None else timeout_seconds,
        )
        request.headers.update(self._signer.headers(request.method, request.url.path, body))
        return await self._http.send(request)
