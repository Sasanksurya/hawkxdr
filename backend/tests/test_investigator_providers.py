"""Model providers against a local fake HTTP server that mimics Groq and Ollama answers."""

import json
import logging
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
import structlog

from hawkxdr.core.settings import InvestigatorSettings
from hawkxdr.investigator.http_providers import (
    GROQ_URL,
    ConfigurationError,
    GroqProvider,
    HttpLimits,
    JsonClient,
    OllamaProvider,
    ProviderError,
    Secret,
    build_provider,
    checked_ollama_url,
)
from hawkxdr.investigator.providers import ModelRequest

KEY = "gsk_TESTKEY-0123456789-never-print"
REQUEST = ModelRequest("system text", "user text")


@dataclass
class Scripted:
    """A canned answer: status, headers and body."""

    status: int = 200
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b"{}"


@dataclass
class Fake:
    """The server's script and what it saw."""

    script: list[Scripted] = field(default_factory=list)
    seen: list[dict[str, Any]] = field(default_factory=list)
    url: str = ""


def _handler(fake: Fake) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("content-length", "0"))
            raw = self.rfile.read(length)
            fake.seen.append(
                {"path": self.path, "headers": dict(self.headers), "body": json.loads(raw)}
            )
            answer = fake.script.pop(0) if fake.script else Scripted(500)
            self.send_response(answer.status)
            for name, value in answer.headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(answer.body)))
            self.end_headers()
            self.wfile.write(answer.body)

        def do_GET(self) -> None:  # a followed redirect would land here
            fake.seen.append({"path": self.path, "headers": {}, "body": None})
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *_args: object) -> None:
            return None

    return Handler


@pytest.fixture
def fake() -> Iterator[Fake]:
    state = Fake()
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler(state))
    state.url = f"http://127.0.0.1:{server.server_address[1]}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield state
    server.shutdown()
    server.server_close()


def limits(**changes: Any) -> HttpLimits:
    base = {
        "connect_timeout": 2.0,
        "total_timeout": 5.0,
        "max_bytes": 4096,
        "retries": 2,
        "retry_base": 0.01,
        "retry_after_cap": 0.05,
    }
    return HttpLimits(**(base | changes))


def groq(fake: Fake, **changes: Any) -> GroqProvider:
    return GroqProvider(
        Secret(KEY), "test-model", JsonClient(limits(**changes)), 512, endpoint=fake.url + "/chat"
    )


def ollama(fake: Fake, **changes: Any) -> OllamaProvider:
    return OllamaProvider(fake.url, "local-model", JsonClient(limits(**changes)), 512)


def groq_answer(text: str = '{"ok": true}') -> bytes:
    return json.dumps(
        {
            "choices": [{"message": {"role": "assistant", "content": text}}],
            "usage": {"prompt_tokens": 11, "completion_tokens": 7},
        }
    ).encode()


def ollama_answer(text: str = '{"ok": true}') -> bytes:
    return json.dumps(
        {
            "message": {"role": "assistant", "content": text},
            "prompt_eval_count": 13,
            "eval_count": 5,
        }
    ).encode()


async def test_groq_success_sends_the_fixed_request_shape(fake: Fake) -> None:
    fake.script = [Scripted(body=groq_answer())]
    reply = await groq(fake).complete(REQUEST)
    assert (reply.text, reply.input_tokens, reply.output_tokens) == ('{"ok": true}', 11, 7)
    sent = fake.seen[0]
    assert sent["headers"]["Authorization"] == f"Bearer {KEY}"
    body = sent["body"]
    assert body["temperature"] == 0
    assert body["max_tokens"] == 512
    assert body["response_format"] == {"type": "json_object"}
    assert body["model"] == "test-model"
    assert body["stream"] is False
    assert body["messages"] == [
        {"role": "system", "content": "system text"},
        {"role": "user", "content": "user text"},
    ]


async def test_ollama_success_sends_the_fixed_request_shape(fake: Fake) -> None:
    fake.script = [Scripted(body=ollama_answer())]
    reply = await ollama(fake).complete(REQUEST)
    assert (reply.text, reply.input_tokens, reply.output_tokens) == ('{"ok": true}', 13, 5)
    sent = fake.seen[0]
    assert sent["path"] == "/api/chat"
    assert "Authorization" not in sent["headers"]
    body = sent["body"]
    assert body["format"] == "json"
    assert body["stream"] is False
    assert body["options"] == {"temperature": 0, "num_predict": 512}


async def test_missing_usage_falls_back_to_an_estimate(fake: Fake) -> None:
    body = json.dumps({"choices": [{"message": {"content": "abcd" * 10}}]}).encode()
    fake.script = [Scripted(body=body)]
    reply = await groq(fake).complete(REQUEST)
    assert reply.output_tokens == 10
    assert reply.input_tokens > 0


async def test_429_with_retry_after_is_retried_and_the_wait_is_capped(fake: Fake) -> None:
    fake.script = [
        Scripted(429, {"Retry-After": "3600"}),
        Scripted(429, {"Retry-After": "3600"}),
        Scripted(body=groq_answer()),
    ]
    started = time.monotonic()
    reply = await groq(fake).complete(REQUEST)
    assert reply.text == '{"ok": true}'
    assert len(fake.seen) == 3
    assert time.monotonic() - started < 2  # two waits of at most the 0.05 s cap


async def test_a_429_that_does_not_stop_ends_in_a_coded_error(fake: Fake) -> None:
    fake.script = [Scripted(429, {"Retry-After": "0"})] * 3
    with pytest.raises(ProviderError) as caught:
        await groq(fake).complete(REQUEST)
    assert caught.value.code == "rate_limited"
    assert len(fake.seen) == 3  # one call and two retries, no more


async def test_5xx_is_retried_then_fails(fake: Fake) -> None:
    fake.script = [Scripted(503), Scripted(502), Scripted(500)]
    with pytest.raises(ProviderError) as caught:
        await ollama(fake).complete(REQUEST)
    assert caught.value.code == "server_error"
    assert len(fake.seen) == 3


async def test_5xx_then_success(fake: Fake) -> None:
    fake.script = [Scripted(503), Scripted(body=ollama_answer())]
    assert (await ollama(fake).complete(REQUEST)).text == '{"ok": true}'


@pytest.mark.parametrize("status", [400, 404, 422])
async def test_other_client_errors_are_not_retried(fake: Fake, status: int) -> None:
    fake.script = [Scripted(status, body=b'{"error": "echoes the request"}')]
    with pytest.raises(ProviderError) as caught:
        await groq(fake).complete(REQUEST)
    assert caught.value.code == "http_error"
    assert len(fake.seen) == 1


async def test_a_refused_key_is_a_coded_error(fake: Fake) -> None:
    fake.script = [Scripted(401)]
    with pytest.raises(ProviderError) as caught:
        await groq(fake).complete(REQUEST)
    assert caught.value.code == "auth_failed"


@pytest.mark.parametrize(
    "body",
    [
        b"not json",
        b"[1, 2]",
        b'{"choices": []}',
        b'{"choices": [{"message": {"content": 5}}]}',
        b'{"choices": [{"message": {}}]}',
    ],
)
async def test_malformed_answers_are_coded_errors(fake: Fake, body: bytes) -> None:
    fake.script = [Scripted(body=body)]
    with pytest.raises(ProviderError) as caught:
        await groq(fake).complete(REQUEST)
    assert caught.value.code == "malformed_response"


async def test_an_oversized_answer_is_refused(fake: Fake) -> None:
    fake.script = [Scripted(body=groq_answer("x" * 10_000))]
    with pytest.raises(ProviderError) as caught:
        await groq(fake).complete(REQUEST)
    assert caught.value.code == "response_too_large"


async def test_a_redirect_is_not_followed(fake: Fake) -> None:
    fake.script = [Scripted(302, {"Location": fake.url + "/elsewhere"})]
    with pytest.raises(ProviderError) as caught:
        await groq(fake).complete(REQUEST)
    assert caught.value.code == "redirect_refused"
    assert [item["path"] for item in fake.seen] == ["/chat"]


async def test_proxy_settings_in_the_environment_are_ignored(
    fake: Fake, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")  # nothing listens there
    fake.script = [Scripted(body=groq_answer())]
    assert (await groq(fake).complete(REQUEST)).text == '{"ok": true}'


async def test_a_dead_server_is_a_coded_error() -> None:
    provider = OllamaProvider("http://127.0.0.1:9", "m", JsonClient(limits(retries=0)), 64)
    with pytest.raises(ProviderError) as caught:
        await provider.complete(REQUEST)
    assert caught.value.code == "connection"


# --- the key ---------------------------------------------------------------------------------


async def test_the_key_never_appears_in_errors_logs_or_reprs(
    fake: Fake, caplog: pytest.LogCaptureFixture, capsys: pytest.CaptureFixture[str]
) -> None:
    caplog.set_level(logging.DEBUG)
    provider = groq(fake)
    fake.script = [Scripted(500, body=KEY.encode())]
    with structlog.testing.capture_logs() as events, pytest.raises(ProviderError) as caught:
        await groq(fake, retries=0).complete(REQUEST)
    seen = " ".join(
        [
            str(caught.value),
            repr(caught.value),
            repr(provider),
            repr(Secret(KEY)),
            str(Secret(KEY)),
            caplog.text,
            capsys.readouterr().out,
            capsys.readouterr().err,
            json.dumps(events, default=str),
        ]
    )
    assert KEY not in seen
    assert "TESTKEY" not in seen


# --- configuration ---------------------------------------------------------------------------


def settings(**values: Any) -> InvestigatorSettings:
    return InvestigatorSettings(**values)


def test_the_default_groq_model_is_one_that_exists_on_groq(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("INVESTIGATOR_GROQ_MODEL", raising=False)
    assert InvestigatorSettings().investigator_groq_model == "openai/gpt-oss-120b"


def test_the_groq_provider_uses_the_fixed_host_and_a_named_variable() -> None:
    provider = build_provider(
        settings(investigator_provider="groq", investigator_groq_api_key_env="MY_GROQ"),
        {"MY_GROQ": KEY},
    )
    assert isinstance(provider, GroqProvider)
    assert provider._endpoint == GROQ_URL == "https://api.groq.com/openai/v1/chat/completions"
    assert provider.name == "groq"


@pytest.mark.parametrize("value", ["", "   ", "bad\nkey", "k" * 600, "klé"])
def test_a_missing_or_invalid_key_stops_the_start_naming_only_the_variable(value: str) -> None:
    with pytest.raises(ConfigurationError) as caught:
        build_provider(settings(investigator_provider="groq"), {"GROQ_API_KEY": value})
    assert "GROQ_API_KEY" in str(caught.value)
    assert value.strip() == "" or value not in str(caught.value)


def test_the_variable_name_must_be_a_name() -> None:
    with pytest.raises(ValueError, match="investigator_groq_api_key_env"):
        settings(investigator_groq_api_key_env="not a name; rm -rf")


def test_the_fake_provider_is_the_default_and_needs_nothing() -> None:
    assert build_provider(settings(), {}).name == "fake"


@pytest.mark.parametrize(
    ("url", "insecure", "ok"),
    [
        ("https://ollama.example.com", False, True),
        ("http://localhost:11434", True, True),
        ("http://127.0.0.1:11434", True, True),
        ("http://[::1]:11434", True, True),
        ("http://localhost:11434", False, False),
        ("http://ollama.example.com", True, False),
        ("http://10.0.0.5:11434", True, False),
        ("http://localhost.evil.com", True, False),
        ("http://user:pw@localhost:11434", True, False),
        ("https://ollama.example.com/?x=1", False, False),
        ("ftp://localhost", True, False),
        ("not a url", True, False),
    ],
)
def test_ollama_url_rules(url: str, insecure: bool, ok: bool) -> None:
    if ok:
        assert checked_ollama_url(url, allow_insecure=insecure) == url
    else:
        with pytest.raises(ConfigurationError) as caught:
            checked_ollama_url(url, allow_insecure=insecure)
        assert "pw" not in str(caught.value)


def test_the_ollama_provider_needs_its_url() -> None:
    with pytest.raises(ValueError, match="INVESTIGATOR_OLLAMA_URL"):
        settings(investigator_provider="ollama")
    provider = build_provider(
        settings(
            investigator_provider="ollama",
            investigator_ollama_url="http://localhost:11434",
            investigator_allow_insecure_ollama=True,
        ),
        {},
    )
    assert provider.name == "ollama"
