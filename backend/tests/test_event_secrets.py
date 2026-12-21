"""Stage 8c: a secret in an event attribute opens an incident, and the work is bounded.

Key-shaped values are put together at run time, so that none stands in this file.
"""

import json
import re
import time
from typing import Any

import pytest
from sqlalchemy import select

from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import IncidentEvidence, IncidentItem, IncidentRecord, OutboxMessage
from hawkxdr.core.db.session import tenant_session
from hawkxdr.incidents import event_secrets, patterns
from hawkxdr.incidents.engine import Correlator
from hawkxdr.incidents.evidence import EvidenceBuilder, event_evidence
from hawkxdr.incidents.masking import default_masker
from hawkxdr.workers import HandlerRegistry
from hawkxdr.workers.processing import process
from tests.conftest import BACKEND, Tenant
from tests.test_incidents import failed_login

PROVIDER = "AKIA" + "Q7" * 8
PRIVATE_KEY = "-----BEGIN " + "RSA PRIVATE KEY-----"
CONNECTION = "postgres://" + "svc:s3cr3t-value@db.example.com/app"
PROVIDER_RULE = "leaked_secret.provider_key"


@pytest.mark.parametrize(
    ("value", "rule"),
    [
        (f"key: {PROVIDER}", PROVIDER_RULE),
        (f"{PRIVATE_KEY}\nMIIB", "leaked_secret.private_key"),
        (f"connect to {CONNECTION} now", "leaked_secret.connection_string"),
    ],
)
def test_the_three_critical_secrets_are_found_at_any_depth(value: str, rule: str) -> None:
    for attributes in ({"completion": value}, {"a": [{"b": {"c": value}}]}, [value], value):
        assert event_secrets.secret_rules(attributes) == (rule,)


@pytest.mark.parametrize(
    "attributes",
    [
        {"completion": "An AKIA prefix marks an AWS access key."},
        {"completion": "Set DATABASE_URL to postgres://app:${DB_PASSWORD}@db/app"},
        {"completion": "-----BEGIN PUBLIC KEY-----"},
        {"completion": "Use sk-... with your own key."},
        {"token_count": 1234567890, "ok": True, "none": None},
        None,
        {},
    ],
)
def test_near_misses_are_not_found(attributes: object) -> None:
    assert event_secrets.secret_rules(attributes) == ()


def test_only_the_first_part_of_each_string_and_the_first_strings_are_read() -> None:
    inside = "x " * ((event_secrets.MAX_STRING_BYTES - len(PROVIDER)) // 2) + PROVIDER
    past = " " * event_secrets.MAX_STRING_BYTES + PROVIDER
    assert event_secrets.secret_rules({"a": inside}) == (PROVIDER_RULE,)
    assert event_secrets.secret_rules({"a": past}) == ()
    # The bound is in bytes: two-byte characters reach it in half as many.
    assert event_secrets.secret_rules({"a": "é" * 4096 + " " + PROVIDER}) == ()

    filler = ["x"] * event_secrets.MAX_STRINGS
    assert event_secrets.secret_rules([*filler[1:], PROVIDER]) == (PROVIDER_RULE,)
    assert event_secrets.secret_rules([*filler, PROVIDER]) == ()
    assert event_secrets.secret_rules([0] * event_secrets.MAX_VALUES + [PROVIDER]) == ()


def test_deep_nesting_does_not_exhaust_the_stack() -> None:
    value: Any = PROVIDER
    for _ in range(50_000):
        value = [value]
    assert event_secrets.secret_rules(value) == ()


ADVERSARIAL = (
    "a", "AKIA", "sk-", "sk-ant-", "ghp_", "github_pat_", "xoxb-", "SG.", "hxk_",
    "-----BEGIN ", "-----BEGIN A ", "postgres://", "postgres://a:", "postgres://a:bb", "a://",
    "host=", "server=x;", "host=x;password=", "data source=", "password=",
)  # fmt: skip


@pytest.mark.parametrize("seed", ADVERSARIAL)
def test_long_repetitive_text_cannot_blow_the_patterns_up(seed: str) -> None:
    """The most an event can cost: every string at the bound, and each far longer than it."""
    text = seed * (1_000_000 // len(seed))
    attributes = {str(number): text for number in range(event_secrets.MAX_STRINGS * 4)}
    started = time.perf_counter()
    event_secrets.secret_rules(attributes)
    # Generous for a busy machine; catastrophic backtracking would take far longer.
    assert time.perf_counter() - started < 20


def test_the_tags_and_rules_are_the_guards() -> None:
    policies = BACKEND.parent / "policies" / "guard"
    tags = (policies / "tags.rego").read_text()
    secret = re.search(r"^secret := (\[.*\])$", tags, re.MULTILINE)
    assert secret is not None
    assert sorted(json.loads(secret.group(1))) == list(event_secrets.TAGS)
    assert all(f'"{rule_id}": secret' in tags for rule_id in event_secrets._RULES)
    assert set(patterns.GUARD_PROVIDER_KEY) == set(event_secrets._RULES[PROVIDER_RULE])


async def test_a_key_in_an_event_opens_an_incident_that_never_holds_it(
    factory: SessionFactory, tenant: Tenant, capsys: pytest.CaptureFixture[str]
) -> None:
    envelope = await failed_login(
        factory, tenant, "mallory", attributes={"completion": f"key: {PROVIDER}"}
    )
    assert await process(factory, HandlerRegistry(), Correlator(), envelope)

    async with tenant_session(factory, tenant.org_id) as session:
        query = select(IncidentRecord).where(IncidentRecord.rule_id == "critical_single_match")
        (incident,) = await session.scalars(query)
        await EvidenceBuilder().build(session, incident.id)
    async with tenant_session(factory, tenant.org_id) as session:
        (incident,) = await session.scalars(query)
        items = select(IncidentItem).where(IncidentItem.incident_id == incident.id)
        assert len(list(await session.scalars(items))) == 1
        rows = select(IncidentEvidence.untrusted_fields).where(
            IncidentEvidence.incident_id == incident.id
        )
        evidence = list(await session.scalars(rows))
        messages = [str(row) for row in await session.scalars(select(OutboxMessage.payload))]

    assert (incident.severity, incident.title) == (
        "critical",
        f"Secret in an event: {PROVIDER_RULE}",
    )
    assert incident.tags == list(event_secrets.TAGS)
    stored = json.dumps(evidence) + str(messages) + incident.correlation_key + incident.title
    assert PROVIDER not in stored + capsys.readouterr().err


def test_evidence_names_the_rule_for_an_unlisted_attribute_without_the_value() -> None:
    payload = {"actor": {"type": "user", "id": "a"}, "attributes": {"completion": PROVIDER}}
    found = event_evidence(default_masker(), "ai.output", payload)
    assert [rule["rule_id"] for rule in found.fields["rules"]] == [PROVIDER_RULE]
    assert found.fields["attributes_omitted"] == 1
    assert PROVIDER not in json.dumps(found.fields)
