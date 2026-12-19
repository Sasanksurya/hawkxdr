"""API key issuing, verification, expiry, revocation and rotation."""

from datetime import timedelta
from typing import Any
from uuid import uuid4

import pytest
from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import AsyncEngine

from hawkxdr.core.db.engine import SessionFactory
from hawkxdr.core.db.models import ApiKey
from hawkxdr.core.db.session import tenant_session
from hawkxdr.tenants import service
from hawkxdr.tenants.keys import generate_api_key, hash_api_key, parse_api_key
from tests.conftest import Tenant


async def _load(factory: SessionFactory, tenant: Tenant, key: service.IssuedKey) -> ApiKey:
    async with tenant_session(factory, tenant.org_id) as session:
        return await session.get_one(ApiKey, key.key_id)


async def _expire(factory: SessionFactory, tenant: Tenant) -> None:
    async with tenant_session(factory, tenant.org_id) as session:
        await session.execute(text("UPDATE api_keys SET expires_at = now() - interval '1 second'"))


def test_generated_key_round_trips() -> None:
    org_id = uuid4()
    first, second = generate_api_key(org_id), generate_api_key(org_id)
    parsed = parse_api_key(first.raw)
    assert parsed is not None
    assert (parsed.org_id, parsed.prefix) == (org_id, first.prefix)
    assert first.key_hash == hash_api_key(first.raw)
    assert first.raw != second.raw
    assert first.raw not in repr(first)


@pytest.mark.parametrize("raw", ["", "hxk_", "nonsense", "hxk_zz_aa_bb"])
async def test_malformed_keys_are_rejected(factory: SessionFactory, raw: str) -> None:
    assert await service.verify_api_key(factory, raw) is None


async def test_valid_key_is_accepted_and_only_its_hash_stored(
    factory: SessionFactory, tenant: Tenant
) -> None:
    verified = await service.verify_api_key(factory, tenant.key.raw)
    assert verified == service.VerifiedKey(
        key_id=tenant.key.key_id,
        org_id=tenant.org_id,
        app_id=tenant.app_id,
        scopes=("events:write",),
    )
    stored = await _load(factory, tenant, tenant.key)
    assert stored.key_hash == hash_api_key(tenant.key.raw)
    assert tenant.key.raw not in vars(stored).values()
    assert stored.last_used_at is not None
    assert tenant.key.raw not in repr(tenant.key)


async def test_wrong_secret_is_rejected(factory: SessionFactory, tenant: Tenant) -> None:
    last = "0" if tenant.key.raw[-1] != "0" else "1"
    assert await service.verify_api_key(factory, tenant.key.raw[:-1] + last) is None


async def test_forged_org_id_is_rejected(
    factory: SessionFactory, tenant: Tenant, other_tenant: Tenant
) -> None:
    forged = tenant.key.raw.replace(tenant.org_id.hex, other_tenant.org_id.hex)
    assert await service.verify_api_key(factory, forged) is None


async def test_revoked_key_is_rejected(factory: SessionFactory, tenant: Tenant) -> None:
    await service.revoke_api_key(factory, tenant.org_id, tenant.key.key_id, "t")
    first = (await _load(factory, tenant, tenant.key)).revoked_at
    await service.revoke_api_key(factory, tenant.org_id, tenant.key.key_id, "t")
    assert (await _load(factory, tenant, tenant.key)).revoked_at == first
    assert await service.verify_api_key(factory, tenant.key.raw) is None


async def test_expired_key_is_rejected_and_not_rotatable(
    factory: SessionFactory, tenant: Tenant
) -> None:
    await _expire(factory, tenant)
    assert await service.verify_api_key(factory, tenant.key.raw) is None
    with pytest.raises(service.TenantError, match="active API key"):
        await service.rotate_api_key(factory, tenant.org_id, tenant.key.key_id)


async def test_rotation_keeps_old_key_until_revoked(
    factory: SessionFactory, tenant: Tenant
) -> None:
    new = await service.rotate_api_key(factory, tenant.org_id, tenant.key.key_id)
    for raw in (tenant.key.raw, new.raw):
        assert await service.verify_api_key(factory, raw) is not None

    old_row = await _load(factory, tenant, tenant.key)
    new_row = await _load(factory, tenant, new)
    assert (new_row.name, new_row.scopes) == (old_row.name, old_row.scopes)
    assert new_row.expires_at is not None
    assert new_row.expires_at - new_row.created_at == timedelta(days=30)

    await service.revoke_api_key(factory, tenant.org_id, tenant.key.key_id, "t")
    assert await service.verify_api_key(factory, tenant.key.raw) is None
    assert await service.verify_api_key(factory, new.raw) is not None
    with pytest.raises(service.TenantError):
        await service.rotate_api_key(factory, tenant.org_id, tenant.key.key_id)


async def test_cannot_manage_another_tenants_keys(
    factory: SessionFactory, tenant: Tenant, other_tenant: Tenant
) -> None:
    with pytest.raises(service.TenantError):
        await service.revoke_api_key(factory, tenant.org_id, other_tenant.key.key_id, "t")
    with pytest.raises(service.TenantError):
        await service.rotate_api_key(factory, tenant.org_id, other_tenant.key.key_id)
    with pytest.raises(service.TenantError):
        await service.issue_api_key(factory, tenant.org_id, other_tenant.app_id, "x")
    assert await service.verify_api_key(factory, other_tenant.key.raw) is not None


async def test_refused_operations(factory: SessionFactory, tenant: Tenant) -> None:
    with pytest.raises(service.TenantError, match="name"):
        await service.create_organization(factory, "  ")
    with pytest.raises(service.TenantError, match="already exists"):
        await service.create_application(factory, tenant.org_id, "app")
    with pytest.raises(service.TenantError, match="organization not found"):
        await service.create_application(factory, uuid4(), "app")
    with pytest.raises(service.TenantError, match="lifetime"):
        await service.issue_api_key(
            factory, tenant.org_id, tenant.app_id, "x", lifetime=timedelta(0)
        )


async def test_a_fresh_last_used_time_is_not_written_again(
    engine: AsyncEngine, factory: SessionFactory, tenant: Tenant
) -> None:
    statements: list[str] = []

    def note(connection: Any, cursor: Any, statement: str, *_: Any) -> None:
        statements.append(statement)

    event.listen(engine.sync_engine, "before_cursor_execute", note)
    for _ in range(3):
        assert await service.verify_api_key(factory, tenant.key.raw) is not None

    assert sum(statement.startswith("UPDATE api_keys") for statement in statements) == 1
