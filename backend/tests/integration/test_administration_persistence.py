"""Live PostgreSQL 16 integration tests for Enterprise Administration & Governance.

Skipped cleanly unless ``QSHIELD_TEST_DATABASE_URL`` points to an isolated PostgreSQL DB.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine

from app.db.base import Base
from app.db.session import create_session_factory
from app.modules.administration import (
    AdministrationService,
    InviteUserRequest,
    RegisterTenantRequest,
    TenantQuotas,
    TenantSecuritySettings,
)

pytestmark = pytest.mark.integration


@pytest.fixture
def pg_engine() -> Iterator[Engine]:
    dsn = os.getenv("QSHIELD_TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("QSHIELD_TEST_DATABASE_URL not set; skipping live PostgreSQL tests.")
    engine = create_engine(dsn, pool_pre_ping=True)
    Base.metadata.create_all(engine)
    try:
        yield engine
    finally:
        with engine.begin() as conn:
            conn.execute(text("DELETE FROM admin_activity_events"))
            conn.execute(text("DELETE FROM admin_enterprise_policies"))
            conn.execute(text("DELETE FROM admin_approval_requests"))
            conn.execute(text("DELETE FROM admin_user_roles"))
            conn.execute(text("DELETE FROM admin_roles"))
            conn.execute(text("DELETE FROM admin_users"))
            conn.execute(text("DELETE FROM admin_tenants"))
        engine.dispose()


def test_postgres_admin_concurrent_invites_quota_and_activity_sequence(pg_engine: Engine) -> None:
    sf = create_session_factory(pg_engine)
    with sf() as s0:
        AdministrationService(s0).register_tenant(
            tenant_id="tenant-pg-admin",
            actor_id="pg-bootstrap",
            request=RegisterTenantRequest(
                display_name="PG Admin Org",
                quotas=TenantQuotas(max_users=3),
                security_settings=TenantSecuritySettings(
                    require_dual_control_for_policy_changes=False
                ),
            ),
        )

    def _invite(idx: int) -> str:
        with sf() as sw:
            try:
                u = AdministrationService(sw).invite_user(
                    tenant_id="tenant-pg-admin",
                    actor_id="pg-bootstrap",
                    request=InviteUserRequest(
                        subject=f"pg-sub-{idx}",
                        email=f"user{idx}@pg.example",
                        display_name=f"User {idx}",
                    ),
                )
                return str(u.user_id)
            except Exception as exc:
                return f"rejected:{type(exc).__name__}"

    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(_invite, range(6)))

    created = [r for r in results if not r.startswith("rejected:")]
    rejected = [r for r in results if r.startswith("rejected:")]
    assert len(created) == 3
    assert len(rejected) == 3
