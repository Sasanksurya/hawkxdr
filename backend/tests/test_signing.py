"""Signing secrets: encryption, lifecycle, the CLI and the shared wire format."""

import asyncio
import hashlib
import hmac
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import select
from typer.testing import CliRunner

from hawkxdr.core.crypto import DecryptionError, SecretBox
from hawkxdr.core.db.engine import SessionFactory, create_engine, create_session_factory
from hawkxdr.core.db.models import AppSigningSecret
from hawkxdr.core.db.session import tenant_session
from hawkxdr.core.settings import CryptoSettings, DatabaseSettings
from hawkxdr.core.signing import expected_signature
from hawkxdr.tenants import service, signing
from hawkxdr.tenants.cli import app
from hawkxdr_sdk import Signer
from tests.conftest import MASTER_KEY, Postgres, Tenant

runner = CliRunner()


def test_secret_encryption_round_trips_and_is_bound_to_its_context() -> None:
    box = SecretBox(bytes(32), 1)
    blob = box.encrypt(b"secret", "row-a")
    assert b"secret" not in blob
    assert blob != box.encrypt(b"secret", "row-a")  # fresh nonce each time
    assert box.decrypt(blob, "row-a", 1) == b"secret"


@pytest.mark.parametrize(
    ("key", "version", "context", "stored_version"),
    [
        (bytes([1]) * 32, 1, "row-a", 1),
        (bytes(32), 1, "row-b", 1),
        (bytes(32), 2, "row-a", 1),
        (bytes(32), 2, "row-a", 2),
    ],
    ids=["wrong-key", "moved-row", "unknown-version", "relabelled-version"],
)
def test_cannot_decrypt(key: bytes, version: int, context: str, stored_version: int) -> None:
    blob = SecretBox(bytes(32), 1).encrypt(b"secret", "row-a")
    with pytest.raises(DecryptionError):
        SecretBox(key, version).decrypt(blob, context, stored_version)


@pytest.mark.parametrize("value", ["", "zz" * 32, "ab" * 16])
def test_master_key_must_be_256_bit_hex(value: str) -> None:
    with pytest.raises(ValidationError) as error:
        CryptoSettings(hawkxdr_master_key=value)
    assert not value or value not in str(error.value)


def test_sdk_and_server_agree_on_the_wire_format() -> None:
    body = b'{"events":[]}'
    headers = Signer("key", "hsk_1", "topsecret").headers(
        "post", "/v1/events", body, timestamp=1_700_000_000, nonce="n" * 16
    )
    canonical = f"v1\nPOST\n/v1/events\n1700000000\n{'n' * 16}\n{hashlib.sha256(body).hexdigest()}"
    fixed = hmac.new(b"topsecret", canonical.encode(), hashlib.sha256).hexdigest()
    server = expected_signature(
        "topsecret",
        method="POST",
        path="/v1/events",
        timestamp="1700000000",
        nonce="n" * 16,
        body=body,
    )
    assert headers["X-HawkXDR-Signature"] == fixed == server
    assert headers["Authorization"] == "Bearer key"


def test_signer_repr_hides_credentials() -> None:
    shown = repr(Signer("api-key-value", "hsk_1", "secret-value"))
    assert "api-key-value" not in shown
    assert "secret-value" not in shown


async def test_secret_is_stored_encrypted(
    factory: SessionFactory, box: SecretBox, tenant: Tenant
) -> None:
    async with tenant_session(factory, tenant.org_id) as session:
        row = (await session.scalars(select(AppSigningSecret))).one()
    assert tenant.secret.raw.encode() not in row.encrypted_secret
    assert row.master_key_version == 1
    loaded = await signing.load_signing_secret(
        factory, box, tenant.org_id, tenant.app_id, tenant.secret.key_id
    )
    assert loaded == tenant.secret.raw


async def test_cannot_issue_or_rotate_across_tenants(
    factory: SessionFactory, box: SecretBox, tenant: Tenant, other_tenant: Tenant
) -> None:
    with pytest.raises(service.TenantError, match="application not found"):
        await signing.issue_signing_secret(factory, box, tenant.org_id, other_tenant.app_id)
    with pytest.raises(service.TenantError, match="not found"):
        await signing.rotate_signing_secret(factory, box, tenant.org_id, other_tenant.secret.key_id)
    with pytest.raises(service.TenantError, match="not found"):
        await signing.revoke_signing_secret(factory, tenant.org_id, other_tenant.secret.key_id)


def _invoke(*args: str) -> dict[str, str]:
    result = runner.invoke(app, list(args))
    assert result.exit_code == 0, result.output
    return dict(line.split(": ", 1) for line in result.stdout.splitlines() if ": " in line)


def _load(url: str, org: str, app_id: str, key_id: str) -> str | None:
    async def load() -> str | None:
        engine = create_engine(DatabaseSettings(database_url=url))
        try:
            return await signing.load_signing_secret(
                create_session_factory(engine),
                SecretBox(bytes.fromhex(MASTER_KEY), 1),
                UUID(org),
                UUID(app_id),
                key_id,
            )
        finally:
            await engine.dispose()

    return asyncio.run(load())


def test_cli_secret_lifecycle(monkeypatch: pytest.MonkeyPatch, postgres: Postgres) -> None:
    url = postgres.app_url
    monkeypatch.setenv("DATABASE_URL", url)
    monkeypatch.setenv("HAWKXDR_MASTER_KEY", MASTER_KEY)
    org = _invoke("create-org", f"org-{uuid4().hex}")["org_id"]
    application = _invoke("create-app", "--org-id", org, "web")["app_id"]
    first = _invoke("issue-signing-secret", "--org-id", org, "--app-id", application)
    second = _invoke("rotate-signing-secret", "--org-id", org, "--key-id", first["key_id"])
    assert _load(url, org, application, first["key_id"]) == first["signing_secret"]
    assert _load(url, org, application, second["key_id"]) == second["signing_secret"]

    _invoke("revoke-signing-secret", "--org-id", org, "--key-id", first["key_id"])
    assert _load(url, org, application, first["key_id"]) is None
    assert _load(url, org, application, second["key_id"]) == second["signing_secret"]

    refused = runner.invoke(
        app, ["rotate-signing-secret", "--org-id", org, "--key-id", first["key_id"]]
    )
    assert refused.exit_code == 1


def test_cli_names_a_missing_master_key(
    monkeypatch: pytest.MonkeyPatch, postgres: Postgres
) -> None:
    monkeypatch.setenv("DATABASE_URL", postgres.app_url)
    monkeypatch.delenv("HAWKXDR_MASTER_KEY", raising=False)
    result = runner.invoke(
        app, ["issue-signing-secret", "--org-id", str(uuid4()), "--app-id", str(uuid4())]
    )
    assert result.exit_code == 2
    assert "HAWKXDR_MASTER_KEY" in result.output


async def test_credentials_are_read_under_the_api_keys_tenant(
    factory: SessionFactory, box: SecretBox, tenant: Tenant, other_tenant: Tenant
) -> None:
    own = await signing.load_credentials(factory, tenant.key.raw, tenant.secret.key_id)
    assert own is not None
    assert own.signing_secret is not None
    assert own.identity.app_id == tenant.app_id
    assert signing.open_secret(box, own.signing_secret) == tenant.secret.raw

    foreign = await signing.load_credentials(factory, tenant.key.raw, other_tenant.secret.key_id)
    assert foreign is not None
    assert foreign.signing_secret is None
    last = "0" if tenant.key.raw[-1] != "0" else "1"
    wrong = tenant.key.raw[:-1] + last
    assert await signing.load_credentials(factory, wrong, tenant.secret.key_id) is None
