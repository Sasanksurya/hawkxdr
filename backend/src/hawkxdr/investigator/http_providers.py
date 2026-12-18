"""Model providers over HTTP: Groq (a fixed HTTPS host) and Ollama (a URL from a setting).

A provider only writes words: it is never given a tool or a connection to anything. Every call:

* sends ``temperature`` 0 and ``max_tokens`` equal to the configured maximum that the budget
  reserved;
* has a total timeout, a connect timeout and a cap on the size of the answer, which is read
  as a stream and refused when it is longer;
* follows no redirect and ignores proxy settings in the environment, because both would move
  the connection (and the key) somewhere the operator did not choose;
* retries a 429 or 5xx answer a bounded number of times, obeying a capped ``Retry-After``.

A failure is a :class:`ProviderError` whose message is one code from a closed set. It never holds
a URL, a header, a response body or the key. The key is read once, at start, from the variable
whose NAME is configured, and lives only in a header of the request.
"""

import asyncio
import os
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx

from hawkxdr.core.backoff import backoff_delay
from hawkxdr.core.settings import InvestigatorSettings
from hawkxdr.investigator.providers import (
    FakeProvider,
    ModelProvider,
    ModelReply,
    ModelRequest,
    estimate_tokens,
)

GROQ_HOST = "api.groq.com"
GROQ_URL = f"https://{GROQ_HOST}/openai/v1/chat/completions"
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_MAX_KEY_LENGTH = 512


class ProviderError(Exception):
    """A model call failed. The only content is ``code``: a short word, never a value."""

    def __init__(self, code: str) -> None:
        """Keep ``code``, which is one of a closed set of words."""
        super().__init__(code)
        self.code = code


class ConfigurationError(Exception):
    """The provider cannot be built. Names a variable or setting, never a value."""


class Secret:
    """A string that does not print itself."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        """Hold ``value``."""
        self._value = value

    def reveal(self) -> str:
        """Return the value, for the request header only."""
        return self._value

    def __repr__(self) -> str:
        """Never show the value."""
        return "Secret(***)"

    __str__ = __repr__


@dataclass(frozen=True, slots=True)
class HttpLimits:
    """Bounds of one HTTP call to a model."""

    connect_timeout: float
    total_timeout: float
    max_bytes: int
    retries: int
    retry_base: float
    retry_after_cap: float


def limits_from(settings: InvestigatorSettings) -> HttpLimits:
    """Return the HTTP bounds from settings. The total timeout is the model timeout."""
    return HttpLimits(
        settings.investigator_connect_timeout_seconds,
        settings.investigator_model_timeout_seconds,
        settings.investigator_response_max_bytes,
        settings.investigator_http_retries,
        settings.investigator_http_retry_base_seconds,
        settings.investigator_retry_after_cap_seconds,
    )


def _retry_after(headers: httpx.Headers, limits: HttpLimits, attempt: int) -> float:
    value = headers.get("retry-after", "")
    if value.isascii() and value.isdigit() and len(value) <= 6:
        return min(float(value), limits.retry_after_cap)
    return min(
        backoff_delay(attempt, limits.retry_base, limits.retry_after_cap), limits.retry_after_cap
    )


class JsonClient:
    """POST JSON and read a JSON answer, within the limits."""

    def __init__(
        self, limits: HttpLimits, transport: httpx.AsyncBaseTransport | None = None
    ) -> None:
        """Use ``transport`` only in tests."""
        self._limits = limits
        self._transport = transport

    async def post(self, url: str, headers: Mapping[str, str], body: dict[str, Any]) -> Any:
        """Return the parsed JSON answer, or raise :class:`ProviderError`."""
        limits = self._limits
        for attempt in range(1, limits.retries + 2):
            status, response_headers, data = await self._once(url, headers, body)
            if 300 <= status < 400:
                raise ProviderError("redirect_refused")
            if status == 429 or status >= 500:
                if attempt <= limits.retries:
                    await asyncio.sleep(_retry_after(response_headers, limits, attempt))
                    continue
                raise ProviderError("rate_limited" if status == 429 else "server_error")
            if status in (401, 403):
                raise ProviderError("auth_failed")
            if status >= 400:
                raise ProviderError("http_error")
            try:
                return httpx.Response(200, content=data).json()
            except ValueError:
                raise ProviderError("malformed_response") from None
        raise ProviderError("server_error")  # pragma: no cover - the loop always returns

    async def _once(
        self, url: str, headers: Mapping[str, str], body: dict[str, Any]
    ) -> tuple[int, httpx.Headers, bytes]:
        limits = self._limits
        timeout = httpx.Timeout(limits.total_timeout, connect=limits.connect_timeout)
        try:
            async with (
                httpx.AsyncClient(
                    trust_env=False,
                    follow_redirects=False,
                    timeout=timeout,
                    transport=self._transport,
                ) as client,
                client.stream("POST", url, headers=dict(headers), json=body) as response,
            ):
                declared = response.headers.get("content-length", "")
                if declared.isdigit() and int(declared) > limits.max_bytes:
                    raise ProviderError("response_too_large")
                chunks: list[bytes] = []
                size = 0
                async for chunk in response.aiter_bytes():
                    size += len(chunk)
                    if size > limits.max_bytes:
                        raise ProviderError("response_too_large")
                    chunks.append(chunk)
                return response.status_code, response.headers, b"".join(chunks)
        except httpx.TimeoutException:
            raise ProviderError("timeout") from None
        except httpx.HTTPError:
            # The class says enough; the message may hold the URL.
            raise ProviderError("connection") from None


def _count(value: object, fallback: int) -> int:
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return fallback


def _text(value: object) -> str:
    if not isinstance(value, str):
        raise ProviderError("malformed_response")
    return value


def _messages(request: ModelRequest) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": request.system},
        {"role": "user", "content": request.user},
    ]


class GroqProvider:
    """Groq's OpenAI-compatible chat completions, with JSON output."""

    name = "groq"

    def __init__(
        self,
        api_key: Secret,
        model: str,
        client: JsonClient,
        max_output_tokens: int,
        endpoint: str = GROQ_URL,
    ) -> None:
        """Build a provider. ``endpoint`` is the fixed Groq URL except in tests."""
        self.version = model[:100]
        self._key = api_key
        self._model = model
        self._client = client
        self._max_output = max_output_tokens
        self._endpoint = endpoint

    def __repr__(self) -> str:
        """Name and model only."""
        return f"GroqProvider({self._model})"

    async def complete(self, request: ModelRequest) -> ModelReply:
        """Ask the model once (plus the bounded retries of a 429 or 5xx answer)."""
        body = {
            "model": self._model,
            "messages": _messages(request),
            "temperature": 0,
            "max_tokens": self._max_output,
            "response_format": {"type": "json_object"},
            "stream": False,
        }
        headers = {
            "Authorization": f"Bearer {self._key.reveal()}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        answer = await self._client.post(self._endpoint, headers, body)
        try:
            text = _text(answer["choices"][0]["message"]["content"])
            usage = answer.get("usage") or {}
            used_in = usage.get("prompt_tokens")
            used_out = usage.get("completion_tokens")
        except (KeyError, IndexError, TypeError, AttributeError):
            raise ProviderError("malformed_response") from None
        return ModelReply(
            text,
            _count(used_in, estimate_tokens(request.system) + estimate_tokens(request.user)),
            _count(used_out, estimate_tokens(text)),
        )


class OllamaProvider:
    """A local Ollama server's chat endpoint, with JSON output."""

    name = "ollama"

    def __init__(
        self, base_url: str, model: str, client: JsonClient, max_output_tokens: int
    ) -> None:
        """Build a provider for an already checked ``base_url``."""
        self.version = model[:100]
        self._endpoint = base_url.rstrip("/") + "/api/chat"
        self._model = model
        self._client = client
        self._max_output = max_output_tokens

    def __repr__(self) -> str:
        """Name and model only."""
        return f"OllamaProvider({self._model})"

    async def complete(self, request: ModelRequest) -> ModelReply:
        """Ask the model once (plus the bounded retries of a 429 or 5xx answer)."""
        body = {
            "model": self._model,
            "messages": _messages(request),
            "stream": False,
            "format": "json",
            "options": {"temperature": 0, "num_predict": self._max_output},
        }
        answer = await self._client.post(
            self._endpoint, {"Content-Type": "application/json", "Accept": "application/json"}, body
        )
        try:
            text = _text(answer["message"]["content"])
            used_in = answer.get("prompt_eval_count")
            used_out = answer.get("eval_count")
        except (KeyError, TypeError, AttributeError):
            raise ProviderError("malformed_response") from None
        return ModelReply(
            text,
            _count(used_in, estimate_tokens(request.system) + estimate_tokens(request.user)),
            _count(used_out, estimate_tokens(text)),
        )


def checked_ollama_url(url: str, *, allow_insecure: bool) -> str:
    """Return ``url`` if Ollama may be reached there, or raise :class:`ConfigurationError`.

    https is always allowed. Plain http only with the explicit dev setting, and only to
    localhost. No credentials, query or fragment in the URL.
    """
    try:
        parts = urlsplit(url)
        host, _ = parts.hostname, parts.port
    except ValueError:
        raise ConfigurationError("INVESTIGATOR_OLLAMA_URL is not a valid URL") from None
    if parts.username or parts.password or parts.query or parts.fragment or not host:
        raise ConfigurationError("INVESTIGATOR_OLLAMA_URL must be a plain URL")
    if parts.scheme == "https":
        return url
    if parts.scheme == "http" and allow_insecure and host in _LOCAL_HOSTS:
        return url
    raise ConfigurationError(
        "INVESTIGATOR_OLLAMA_URL must be https, or http to localhost with "
        "INVESTIGATOR_ALLOW_INSECURE_OLLAMA on"
    )


def _read_key(name: str, environ: Mapping[str, str]) -> Secret:
    value = environ.get(name, "").strip()
    if not value:
        raise ConfigurationError(f"the variable {name} is empty or not set")
    if len(value) > _MAX_KEY_LENGTH or not value.isascii() or not value.isprintable():
        raise ConfigurationError(f"the variable {name} does not hold a valid key")
    return Secret(value)


def build_provider(
    settings: InvestigatorSettings, environ: Mapping[str, str] | None = None
) -> ModelProvider:
    """Build the configured provider. Raises :class:`ConfigurationError` naming what is wrong."""
    if settings.investigator_provider == "fake":
        return FakeProvider()
    client = JsonClient(limits_from(settings))
    max_output = settings.investigator_max_output_tokens
    if settings.investigator_provider == "groq":
        key = _read_key(
            settings.investigator_groq_api_key_env, os.environ if environ is None else environ
        )
        return GroqProvider(key, settings.investigator_groq_model, client, max_output)
    url = checked_ollama_url(
        settings.investigator_ollama_url or "",
        allow_insecure=settings.investigator_allow_insecure_ollama,
    )
    return OllamaProvider(url, settings.investigator_ollama_model, client, max_output)
