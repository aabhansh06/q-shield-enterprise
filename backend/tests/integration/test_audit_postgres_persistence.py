"""Live PostgreSQL 16 integration test for concurrent hash-chained audit_events.

Skipped cleanly unless ``QSHIELD_TEST_DATABASE_URL`` points to an isolated PostgreSQL 16 DB.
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
from app.domain.types import CorrelationContext, ModuleName
from app.modules.audit import AuditEventInput, SqlAlchemyAuditService

pytestmark = pytest.mark.integration


@pytest.fixture
def pg_audit_engine() -> Iterator[Engine]:
    dsn = os.getenv("QSHIELD_TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("QSHIELD_TEST_DATABASE_URL not set; skipping live PostgreSQL audit test.")
    engine = create_engine(dsn, pool_pre_ping=True)
    Base.metadata.create_all(engine, tables=[Base.metadata.tables["audit_events"]])
    try:
        yield engine
    finally:
        with engine.begin() as conn:
            conn.execute(text("DELETE FROM audit_events WHERE tenant_id = 'tenant-pg-audit'"))
        engine.dispose()


def test_postgres_concurrent_audit_hash_chain_serialization(pg_audit_engine: Engine) -> None:
    sf = create_session_factory(pg_audit_engine)

    def _append_worker(idx: int) -> str:
        with sf() as session:
            svc = SqlAlchemyAuditService(session)
            rec = svc.record_event(
                AuditEventInput(
                    source_module=ModuleName.CRYPTO_ENGINE,
                    action="pg_concurrent_audit_event",
                    resource_type="test_resource",
                    resource_id=f"res-{idx}",
                    outcome="succeeded",
                    metadata={"tenant_id": "tenant-pg-audit", "worker": idx},
                ),
                context=CorrelationContext(
                    request_id=f"req-pg-audit-{idx}",
                    actor_id=f"worker-{idx}",
                    tenant_id="tenant-pg-audit",
                ),
            )
            session.commit()
            return rec.integrity_hash_sha256

    with ThreadPoolExecutor(max_workers=6) as pool:
        hashes = list(pool.map(_append_worker, range(12)))
    assert len(set(hashes)) == 12

    with sf() as verify_session:
        res = SqlAlchemyAuditService(verify_session).verify_chain(tenant_id="tenant-pg-audit")
        assert res.verified is True
        assert res.checked_events == 12
        assert res.first_sequence == 1
        assert res.last_sequence == 12
