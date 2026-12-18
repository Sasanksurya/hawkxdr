"""The sender against a real local HTTP server: pinning, redirects, limits and retries."""

import logging
import threading
import time
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from uuid import uuid4

import pytest

from hawkxdr.alerts.sender import Attempt, Sender
from hawkxdr.alerts.ssrf import DestinationRefused, Transport, TransportError
from tests.alerts_support import Received, receiver

SECRET_PATH = "/hook/secret-path-4f2a"


def transport(**changes: object) -> Transport:
    values: dict[str, object] = {
        "allow_insecure": True,
        "connect_timeout": 1.0,
        "total_timeout": 2.0,
        "max_response_bytes": 64,
        **changes,
    }
    return Transport(**values)  # type: ignore[arg-type]


async def post(sender: Sender, url: str, **options: Any) -> Attempt:
    values: dict[str, Any] = {
        "destination_id": uuid4(),
        "destination_kind": "webhook",
        "incident_kind": "opened",
        "url": url,
        "signing_key": "whsec_k",
        "delivery_id": uuid4(),
        "body": b"{}",
        "attempt": 1,
        **options,
    }
    return await sender.send(**values)


async def test_a_good_destination_is_sent_signed_with_a_delivery_id() -> None:
    with receiver() as server:
        delivery_id = uuid4()
        result = await post(
            Sender(transport()), server.url, delivery_id=delivery_id, body=b'{"a":1}'
        )
        [request] = server.requests
    assert result.result == "sent"
    assert request.path == SECRET_PATH
    assert request.headers["x-hawkxdr-delivery-id"] == str(delivery_id)
    assert request.headers["x-hawkxdr-signature"].startswith("t=")
    assert request.headers["x-hawkxdr-timestamp"].isdigit()
    assert request.body == b'{"a":1}'


async def test_a_redirect_is_not_followed_and_is_not_retried() -> None:
    with receiver() as target, receiver() as server:
        server.script = lambda _n, _r: (302, {"Location": target.url})
        result = await post(Sender(transport()), server.url)
        assert target.requests == []
    assert (result.result, result.status_code) == ("permanent", 302)


async def test_the_connection_goes_to_the_address_that_was_checked() -> None:
    seen: list[tuple[str, int]] = []

    async def resolver(host: str, port: int) -> list[str]:
        seen.append((host, port))
        return ["127.0.0.1"]

    with receiver() as server:
        url = f"http://rebind.example:{server.port}{SECRET_PATH}"
        result = await post(Sender(transport(resolver=resolver)), url)
        [request] = server.requests
    assert result.result == "sent"
    assert seen == [("rebind.example", server.port)]
    # The name is only the Host header: nothing resolved it a second time.
    assert request.headers["host"] == f"rebind.example:{server.port}"


async def test_a_name_that_resolves_to_a_blocked_address_is_not_connected_to() -> None:
    async def resolver(_host: str, _port: int) -> list[str]:
        return ["169.254.169.254"]

    with receiver() as server:
        url = f"http://meta.example:{server.port}/x"
        result = await post(Sender(transport(resolver=resolver)), url)
        assert server.requests == []
    assert (result.result, result.error) == (
        "permanent",
        "address_not_allowed",
    )


async def test_a_private_address_is_refused_in_production_mode() -> None:
    with receiver() as server:
        result = await post(Sender(transport(allow_insecure=False)), server.url)
        assert server.requests == []
    assert result.result == "permanent"
    assert result.error == "https_required"


async def test_proxy_settings_in_the_environment_are_ignored(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with receiver() as proxy, receiver() as server:
        for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY"):
            monkeypatch.setenv(name, f"http://127.0.0.1:{proxy.port}")
        await post(Sender(transport()), server.url)
        assert proxy.requests == []
        assert len(server.requests) == 1


def slow_ok(_n: int, _r: Received) -> tuple[int, dict[str, str]]:
    time.sleep(1.0)
    return 200, {}


async def test_a_slow_receiver_times_out_and_is_retryable() -> None:
    with receiver() as server:
        server.script = slow_ok
        started = time.monotonic()
        result = await post(Sender(transport(total_timeout=0.3)), server.url)
    assert time.monotonic() - started < 0.9
    assert (result.result, result.error) == ("retry", "timeout")


async def test_a_closed_port_is_a_retryable_connect_error() -> None:
    result = await post(Sender(transport()), "http://127.0.0.1:1/x")
    assert (result.result, result.error) == ("retry", "connect_error")


@pytest.fixture
def huge_receiver() -> Iterator[int]:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.send_response(200)
            self.send_header("Content-Length", str(50_000_000))
            self.end_headers()
            try:
                for _ in range(50):
                    self.wfile.write(b"x" * 1_000_000)
            except OSError:
                return

        def log_message(self, format: str, *args: object) -> None:
            return None

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


async def test_a_huge_response_is_cut_off_and_still_counts_as_sent(huge_receiver: int) -> None:
    started = time.monotonic()
    result = await post(Sender(transport()), f"http://127.0.0.1:{huge_receiver}/x")
    assert result.result == "sent"
    assert time.monotonic() - started < 1.5


@pytest.mark.parametrize(
    ("status", "headers", "result"),
    [(500, {}, "retry"), (503, {"Retry-After": "7"}, "retry"), (429, {"Retry-After": "3"}, "retry"),
     (408, {}, "retry"), (400, {}, "permanent"), (404, {}, "permanent"), (403, {}, "permanent")],
)  # fmt: skip
async def test_statuses_decide_whether_to_retry(
    status: int, headers: dict[str, str], result: str
) -> None:
    with receiver() as server:
        server.script = lambda _n, _r: (status, headers)
        attempt = await post(Sender(transport()), server.url)
    assert attempt.result == result
    assert attempt.status_code == status
    if "Retry-After" in headers:
        assert attempt.retry_after_seconds == float(headers["Retry-After"])


async def test_refusals_and_failures_never_quote_the_url_or_the_key(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    url = f"http://127.0.0.1:1{SECRET_PATH}"
    result = await post(Sender(transport()), url, signing_key="whsec_never-log-this-key")
    with pytest.raises(DestinationRefused) as refused:
        transport(allow_insecure=False).check(url, "webhook")
    with pytest.raises(TransportError) as failed:
        await transport().post(url, "webhook", b"{}", {})
    everything = caplog.text + repr(result) + repr(refused.value) + repr(failed.value)
    for secret in (SECRET_PATH, "secret-path-4f2a", "never-log-this-key"):
        assert secret not in everything
