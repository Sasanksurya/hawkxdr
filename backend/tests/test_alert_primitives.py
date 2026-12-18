"""Signing, pseudonyms, URL and address policy, and Retry-After: no network, no database."""

import time
from datetime import UTC, datetime, timedelta
from email.utils import format_datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from hawkxdr.alerts import payload
from hawkxdr.alerts.pseudonyms import Pseudonymizer
from hawkxdr.alerts.sender import classify, parse_retry_after
from hawkxdr.alerts.ssrf import (
    DestinationRefused,
    Target,
    check_url,
    is_allowed_address,
    resolve,
)
from hawkxdr.alerts.webhook_signing import (
    generate_signing_key,
    sign,
    signature_header,
    verify,
)

KEY = "whsec_test-key"
BODY = b'{"schema_version":1}'


def test_signature_is_hmac_over_timestamp_dot_body() -> None:
    import hashlib
    import hmac

    expected = hmac.new(KEY.encode(), b"1700000000." + BODY, hashlib.sha256).hexdigest()
    assert sign(KEY, 1_700_000_000, BODY) == expected
    assert signature_header(KEY, 1_700_000_000, BODY) == f"t=1700000000,v1={expected}"


def test_a_valid_signature_verifies_inside_the_window() -> None:
    now = int(time.time())
    assert verify(KEY, signature_header(KEY, now, BODY), BODY, now + 10)


@pytest.mark.parametrize(
    "tamper",
    ["body", "key", "old", "future", "malformed", "missing_v1"],
)
def test_a_bad_signature_is_refused(tamper: str) -> None:
    now = int(time.time())
    header = signature_header(KEY, now, BODY)
    body, key, at = BODY, KEY, now
    if tamper == "body":
        body = BODY + b" "
    elif tamper == "key":
        key = "whsec_other"
    elif tamper == "old":
        at = now + 301
    elif tamper == "future":
        at = now - 301
    elif tamper == "malformed":
        header = "garbage"
    else:
        header = f"t={now}"
    assert not verify(key, header, body, at)


def test_generated_keys_are_long_random_and_prefixed() -> None:
    first, second = generate_signing_key(), generate_signing_key()
    assert first != second
    assert first.startswith("whsec_")
    assert len(first) >= 40


def test_pseudonyms_are_stable_keyed_and_per_organization() -> None:
    org, other = uuid4(), uuid4()
    pseudonyms = Pseudonymizer(bytes(32))
    first = pseudonyms.subject(org, "actor:alice")
    assert first == pseudonyms.subject(org, "actor:alice")
    assert first != pseudonyms.subject(org, "actor:bob")
    assert first != pseudonyms.subject(other, "actor:alice")
    assert first != Pseudonymizer(bytes([1]) * 32).subject(org, "actor:alice")
    assert first.startswith("actor_")
    assert "alice" not in first
    assert len(first) == len("actor_") + 12
    assert pseudonyms.subject(org, "source:203.0.113.9").startswith("source_")


def test_a_hostile_kind_cannot_smuggle_text_into_a_pseudonym() -> None:
    pseudonym = Pseudonymizer(bytes(32)).subject(uuid4(), "<!channel> ignore:x")
    assert "<" not in pseudonym
    assert " " not in pseudonym


@pytest.mark.parametrize(
    ("url", "kind", "code"),
    [
        ("http://hooks.slack.com/services/x", "slack", "https_required"),
        ("https://example.com/services/x", "slack", "not_slack_host"),
        ("https://hooks.slack.com.evil.example/x", "slack", "not_slack_host"),
        ("https://evil.example/hooks.slack.com", "slack", "not_slack_host"),
        ("https://user:pw@example.com/x", "webhook", "credentials_in_url"),
        ("ftp://example.com/x", "webhook", "invalid_url"),
        ("https:///path", "webhook", "invalid_url"),
        ("https://example.com:8443/x", "webhook", "port_not_allowed"),
        ("https://example.com:notaport/x", "webhook", "invalid_url"),
        ("not a url", "webhook", "invalid_url"),
    ],
)
def test_urls_that_break_the_rules_are_refused(url: str, kind: str, code: str) -> None:
    with pytest.raises(DestinationRefused) as refused:
        check_url(url, kind, allow_insecure=False)
    assert refused.value.code == code
    assert url not in str(refused.value)


def test_good_urls_are_split() -> None:
    target = check_url("https://Hooks.Slack.com./services/T/B/x?y=1", "slack", allow_insecure=False)
    assert target == Target("https", "hooks.slack.com", 443, "/services/T/B/x?y=1")
    assert target.host_header == "hooks.slack.com"


def test_insecure_mode_allows_http_and_ports_but_not_a_wrong_slack_host() -> None:
    assert check_url("http://127.0.0.1:9000/x", "webhook", allow_insecure=True).port == 9000
    with pytest.raises(DestinationRefused):
        check_url("http://127.0.0.1:9000/x", "slack", allow_insecure=True)


BLOCKED = [
    "127.0.0.1",
    "127.1.2.3",
    "10.0.0.1",
    "172.16.0.1",
    "172.31.255.255",
    "192.168.1.1",
    "169.254.169.254",
    "169.254.0.5",
    "100.64.0.1",
    "100.100.100.200",
    "168.63.129.16",
    "224.0.0.1",
    "239.255.255.250",
    "0.0.0.0",  # noqa: S104
    "240.0.0.1",
    "255.255.255.255",
    "::1",
    "::",
    "fe80::1",
    "fc00::1",
    "fd00:ec2::254",
    "ff02::1",
    "::ffff:127.0.0.1",
    "::ffff:169.254.169.254",
    "::ffff:10.0.0.1",
    "64:ff9b::a9fe:a9fe",
    "64:ff9b::7f00:1",
    "64:ff9b:1::1",
    "2002:a9fe:a9fe::1",
    "2002:7f00:1::1",
    "not-an-address",
]


@pytest.mark.parametrize("address", BLOCKED)
def test_every_blocked_range_is_refused_in_production(address: str) -> None:
    assert not is_allowed_address(address, allow_insecure=False)


@pytest.mark.parametrize(
    "address",
    ["169.254.169.254", "169.254.0.5", "fe80::1", "224.0.0.1", "0.0.0.0", "::", "ff02::1",  # noqa: S104
     "fd00:ec2::254", "100.100.100.200", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe"],
)  # fmt: skip
def test_metadata_link_local_and_multicast_stay_refused_even_in_insecure_mode(
    address: str,
) -> None:
    assert not is_allowed_address(address, allow_insecure=True)


@pytest.mark.parametrize("address", ["127.0.0.1", "10.1.2.3", "192.168.0.9", "172.17.0.1", "::1"])
def test_insecure_mode_allows_loopback_and_private(address: str) -> None:
    assert is_allowed_address(address, allow_insecure=True)


@pytest.mark.parametrize("address", ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700::1111"])
def test_public_addresses_are_allowed(address: str) -> None:
    assert is_allowed_address(address, allow_insecure=False)


async def test_one_private_answer_refuses_the_whole_name() -> None:
    async def mixed(_host: str, _port: int) -> list[str]:
        return ["93.184.216.34", "10.0.0.7"]

    with pytest.raises(DestinationRefused) as refused:
        await resolve(Target("https", "x.example", 443, "/"), allow_insecure=False, resolver=mixed)
    assert refused.value.code == "address_not_allowed"


async def test_a_name_that_does_not_resolve_is_refused() -> None:
    async def nothing(_host: str, _port: int) -> list[str]:
        raise OSError("no such host")

    with pytest.raises(DestinationRefused) as refused:
        await resolve(
            Target("https", "x.example", 443, "/"), allow_insecure=False, resolver=nothing
        )
    assert refused.value.code == "dns_failed"


def test_retry_after_accepts_seconds_and_dates_and_ignores_junk() -> None:
    now = time.time()
    assert parse_retry_after("17", now) == 17.0
    assert parse_retry_after(" 0 ", now) == 0.0
    date = format_datetime(datetime.now(UTC) + timedelta(seconds=90), usegmt=True)
    assert 85 <= (parse_retry_after(date, now) or 0) <= 91
    past = format_datetime(datetime.now(UTC) - timedelta(seconds=90), usegmt=True)
    assert parse_retry_after(past, now) == 0.0
    for junk in (None, "", "soon", "-5", "1e3", "١٢"):
        assert parse_retry_after(junk, now) is None


@pytest.mark.parametrize(
    ("status", "result"),
    [(200, "sent"), (204, "sent"), (408, "retry"), (429, "retry"), (500, "retry"), (503, "retry"),
     (301, "permanent"), (302, "permanent"), (400, "permanent"), (401, "permanent"),
     (403, "permanent"), (404, "permanent"), (410, "permanent"), (422, "permanent")],
)  # fmt: skip
def test_statuses_are_sorted_into_sent_retry_and_permanent(status: int, result: str) -> None:
    assert classify(status, None).result == result


def test_the_slack_message_escapes_markup_in_untrusted_text() -> None:
    row = payload.EvidenceRow(
        uuid4(), "masked", {}, {"reason": "<!channel> <https://evil.example|click> & ```"}
    )
    incident = payload.IncidentView(
        uuid4(), "r", "<!here> title", "high", "open", ("t",), 1,
        datetime.now(UTC), datetime.now(UTC), "actor_abc", "ready", (row,),
    )  # fmt: skip
    text = str(payload.slack_body(kind="opened", incident=incident))
    assert "<!channel>" not in text
    assert "<!here>" not in text
    assert "<https" not in text
    assert "&lt;!channel&gt;" in text


@pytest.mark.parametrize(
    "url",
    [
        "https://169.254.169.254/latest/meta-data",
        "https://127.0.0.1/x",
        "https://10.0.0.5/x",
        "https://[::1]/x",
        "https://[::ffff:169.254.169.254]/x",
    ],
)
def test_an_address_in_the_url_is_checked_when_the_destination_is_added(url: str) -> None:
    with pytest.raises(DestinationRefused) as refused:
        check_url(url, "webhook", allow_insecure=False)
    assert refused.value.code == "address_not_allowed"


def test_the_receiver_example_in_the_docs_works() -> None:
    """Run the Python block of docs/ALERTS.md against a real signature."""
    docs = (Path(__file__).resolve().parents[2] / "docs" / "ALERTS.md").read_text()
    code = docs.split("```python\n", 1)[1].split("```", 1)[0]
    namespace: dict[str, Any] = {}
    exec(code, namespace)  # noqa: S102 - our own documentation, checked here
    verify_alert = namespace["verify_alert"]
    now = int(time.time())
    header = {"x-hawkxdr-signature": signature_header(KEY, now, BODY)}
    assert verify_alert(KEY, header, BODY) is True
    assert verify_alert(KEY, header, BODY + b"x") is False
    assert verify_alert("whsec_other", header, BODY) is False
    old = {"x-hawkxdr-signature": signature_header(KEY, now - 600, BODY)}
    assert verify_alert(KEY, old, BODY) is False
    assert verify_alert(KEY, {}, BODY) is False
