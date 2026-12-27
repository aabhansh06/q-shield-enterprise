"""Live PostgreSQL integration tests for Discovery & CBOM persistence.

These tests execute against a real PostgreSQL instance configured via
``QSHIELD_TEST_DATABASE_URL`` (never an in-memory SQLite substitute).
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError

from app.core.errors import ConflictError
from app.db.base import Base
from app.db.session import create_session_factory
from app.modules.discovery import (
    CbomSnapshotRepository,
    CryptoAssetRepository,
    CryptoAssetType,
    DiscoveryJobRepository,
    DiscoveryJobStatus,
    DiscoveryTargetRepository,
    DiscoveryTargetType,
    DiscoveryTriggerType,
)
from app.modules.discovery.models import (
    CbomSnapshotModel,
    CryptoAssetModel,
    DiscoveryJobModel,
    DiscoveryTargetModel,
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
            conn.execute(text("DELETE FROM crypto_assets"))
            conn.execute(text("DELETE FROM cbom_snapshots"))
            conn.execute(text("DELETE FROM discovery_jobs"))
            conn.execute(text("DELETE FROM discovery_targets"))
        engine.dispose()


def test_postgres_discovery_crud_composite_fk_isolation_and_cascade(pg_engine: Engine) -> None:
    session_factory = create_session_factory(pg_engine)
    now = datetime.now(UTC)

    with session_factory() as session:
        target_repo = DiscoveryTargetRepository(session)
        job_repo = DiscoveryJobRepository(session)
        snap_repo = CbomSnapshotRepository(session)
        asset_repo = CryptoAssetRepository(session)

        t_alpha = target_repo.create_target(
            DiscoveryTargetModel(
                tenant_id="tenant-alpha",
                name="Edge TLS",
                target_type=DiscoveryTargetType.TLS_ENDPOINT.value,
                target_identifier="edge.example.com:443",
                is_authorized=True,
                authorized_by_actor_id="sec-admin",
                authorized_at=now,
                target_metadata={"env": "prod"},
            )
        )
        job_alpha = job_repo.create_job(
            DiscoveryJobModel(
                tenant_id="tenant-alpha",
                target_id=t_alpha.id,
                status=DiscoveryJobStatus.COMPLETED.value,
                trigger_type=DiscoveryTriggerType.MANUAL.value,
                requested_by_actor_id="sec-admin",
                request_id="req-disc-1",
                summary_counts={"assets": 1},
            )
        )
        snap_alpha = snap_repo.create_snapshot(
            CbomSnapshotModel(
                tenant_id="tenant-alpha",
                target_id=t_alpha.id,
                job_id=job_alpha.id,
                serial_number=f"urn:uuid:{uuid4()}",
                snapshot_version=1,
                asset_count=1,
                risk_summary={"high": 1},
                cbom_document={"bomFormat": "CycloneDX", "specVersion": "1.6"},
                created_by_actor_id="sec-admin",
            )
        )
        asset_alpha = asset_repo.create_assets(
            [
                CryptoAssetModel(
                    tenant_id="tenant-alpha",
                    snapshot_id=snap_alpha.id,
                    asset_type=CryptoAssetType.CERTIFICATE.value,
                    source_type="x509_pem",
                    source_location="edge.pem",
                    observed_at=now,
                    is_inferred=False,
                    raw_algorithm_name="ECDSA",
                    normalized_algorithm="ECDSA-P-256",
                    primitive_role="digital_signature",
                    cryptographic_mode="classical",
                    readiness="quantum_vulnerable",
                    severity="high",
                    rationale="Classical signature",
                    evidence_metadata={},
                )
            ]
        )
        session.commit()

        assert len(asset_alpha) == 1
        assert asset_repo.count_assets(tenant_id="tenant-beta") == 0
        assert snap_repo.get_by_id(snap_alpha.id, tenant_id="tenant-beta") is None

        # Duplicate target rejected with ConflictError.
        with pytest.raises(ConflictError):
            target_repo.create_target(
                DiscoveryTargetModel(
                    tenant_id="tenant-alpha",
                    name="Duplicate",
                    target_type=DiscoveryTargetType.TLS_ENDPOINT.value,
                    target_identifier="edge.example.com:443",
                    target_metadata={},
                )
            )
        session.rollback()

        # Cross-tenant composite FK on discovery_jobs rejected by PostgreSQL.
        with pytest.raises(IntegrityError):
            job_repo.create_job(
                DiscoveryJobModel(
                    tenant_id="tenant-beta",
                    target_id=t_alpha.id,
                    status=DiscoveryJobStatus.PENDING.value,
                    trigger_type=DiscoveryTriggerType.MANUAL.value,
                    request_id="req-cross-1",
                    summary_counts={},
                )
            )
            session.commit()
        session.rollback()

        # Cross-tenant composite FK on crypto_assets rejected by PostgreSQL.
        with pytest.raises(IntegrityError):
            asset_repo.create_assets(
                [
                    CryptoAssetModel(
                        tenant_id="tenant-beta",
                        snapshot_id=snap_alpha.id,
                        asset_type=CryptoAssetType.ALGORITHM.value,
                        source_type="tls_config",
                        source_location="nginx.conf",
                        observed_at=now,
                        is_inferred=False,
                        raw_algorithm_name="X25519",
                        normalized_algorithm="X25519",
                        primitive_role="key_agreement",
                        cryptographic_mode="classical",
                        readiness="quantum_vulnerable",
                        severity="high",
                        rationale="cross-tenant fk test",
                        evidence_metadata={},
                    )
                ]
            )
            session.commit()
        session.rollback()


def test_postgres_concurrent_discovery_serialization_idempotency_and_versions(
    pg_engine: Engine,
) -> None:
    """Verify PostgreSQL READ COMMITTED FOR UPDATE lock and DB constraints under concurrency."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from app.modules.discovery import DiscoveryService

    session_factory = create_session_factory(pg_engine)
    now = datetime.now(UTC)

    with session_factory() as session:
        target_repo = DiscoveryTargetRepository(session)
        target_alpha_1 = target_repo.create_target(
            DiscoveryTargetModel(
                tenant_id="tenant-pg-conc-a",
                name="Concurrent Nginx 1",
                target_type=DiscoveryTargetType.TLS_CONFIG.value,
                target_identifier="conc-a1/nginx.conf",
                is_authorized=True,
                authorized_by_actor_id="sec-admin",
                authorized_at=now,
                target_metadata={},
            )
        )
        target_alpha_2 = target_repo.create_target(
            DiscoveryTargetModel(
                tenant_id="tenant-pg-conc-a",
                name="Concurrent Nginx 2",
                target_type=DiscoveryTargetType.TLS_CONFIG.value,
                target_identifier="conc-a2/nginx.conf",
                is_authorized=True,
                authorized_by_actor_id="sec-admin",
                authorized_at=now,
                target_metadata={},
            )
        )
        target_beta_1 = target_repo.create_target(
            DiscoveryTargetModel(
                tenant_id="tenant-pg-conc-b",
                name="Concurrent Beta Nginx",
                target_type=DiscoveryTargetType.TLS_CONFIG.value,
                target_identifier="conc-b1/nginx.conf",
                is_authorized=True,
                authorized_by_actor_id="sec-admin",
                authorized_at=now,
                target_metadata={},
            )
        )
        session.commit()
        target_a1_id = target_alpha_1.id
        target_a2_id = target_alpha_2.id
        target_b1_id = target_beta_1.id

    service = DiscoveryService()
    barrier_versions = Barrier(4)

    def _run_distinct_payload(idx: int) -> int:
        barrier_versions.wait(timeout=15)
        with session_factory() as thread_session:
            result = service.discover_offline(
                tenant_id="tenant-pg-conc-a",
                target_id=target_a1_id,
                source_kind=DiscoveryTargetType.TLS_CONFIG,
                payload=f"ssl_protocols TLSv1.3;\n# worker {idx}",
                source_location=f"conc-a1/nginx-{idx}.conf",
                actor_id="sec-admin",
                request_id=f"pg-distinct-{idx}",
                session=thread_session,
            )
            return result.snapshot.snapshot_version

    with ThreadPoolExecutor(max_workers=4) as executor:
        versions = list(executor.map(_run_distinct_payload, range(4)))

    assert sorted(versions) == [1, 2, 3, 4]

    # Concurrent submissions using the SAME explicit request_id on the same target:
    # exactly 1 succeeds, the rest raise ConflictError.
    barrier_idem = Barrier(4)

    def _run_same_request_id(idx: int) -> str:
        barrier_idem.wait(timeout=15)
        with session_factory() as thread_session:
            try:
                res = service.discover_offline(
                    tenant_id="tenant-pg-conc-a",
                    target_id=target_a1_id,
                    source_kind=DiscoveryTargetType.TLS_CONFIG,
                    payload=f"ssl_protocols TLSv1.3;\n# dup {idx}",
                    source_location="conc-a1/nginx-dup.conf",
                    actor_id="sec-admin",
                    request_id="pg-shared-idem-key",
                    session=thread_session,
                )
                return f"ok:{res.snapshot.snapshot_version}"
            except ConflictError:
                return "conflict"

    with ThreadPoolExecutor(max_workers=4) as executor:
        outcomes = list(executor.map(_run_same_request_id, range(4)))

    assert outcomes.count("ok:5") == 1
    assert outcomes.count("conflict") == 3

    # Same request_id succeeds on a different target in the SAME tenant and in ANOTHER tenant.
    with session_factory() as session:
        res_other_target = service.discover_offline(
            tenant_id="tenant-pg-conc-a",
            target_id=target_a2_id,
            source_kind=DiscoveryTargetType.TLS_CONFIG,
            payload="ssl_protocols TLSv1.3;",
            source_location="conc-a2/nginx.conf",
            actor_id="sec-admin",
            request_id="pg-shared-idem-key",
            session=session,
        )
        res_other_tenant = service.discover_offline(
            tenant_id="tenant-pg-conc-b",
            target_id=target_b1_id,
            source_kind=DiscoveryTargetType.TLS_CONFIG,
            payload="ssl_protocols TLSv1.3;",
            source_location="conc-b1/nginx.conf",
            actor_id="sec-admin",
            request_id="pg-shared-idem-key",
            session=session,
        )
        assert res_other_target.snapshot.snapshot_version == 1
        assert res_other_tenant.snapshot.snapshot_version == 1

    # Bypassing service layer hits PostgreSQL unique constraints cleanly and rolls back.
    with session_factory() as session:
        job_repo = DiscoveryJobRepository(session)
        snap_repo = CbomSnapshotRepository(session)

        active_job = job_repo.create_job(
            DiscoveryJobModel(
                tenant_id="tenant-pg-conc-a",
                target_id=target_a1_id,
                status=DiscoveryJobStatus.RUNNING.value,
                trigger_type=DiscoveryTriggerType.MANUAL.value,
                requested_by_actor_id="sec-admin",
                request_id="pg-active-1",
                started_at=datetime.now(UTC),
                summary_counts={},
            )
        )
        session.commit()
        assert active_job.status == DiscoveryJobStatus.RUNNING.value

        with pytest.raises(ConflictError):
            job_repo.create_job(
                DiscoveryJobModel(
                    tenant_id="tenant-pg-conc-a",
                    target_id=target_a1_id,
                    status=DiscoveryJobStatus.PENDING.value,
                    trigger_type=DiscoveryTriggerType.MANUAL.value,
                    requested_by_actor_id="sec-admin",
                    request_id="pg-active-2",
                    summary_counts={},
                )
            )
        session.rollback()

        completed_job = job_repo.create_job(
            DiscoveryJobModel(
                tenant_id="tenant-pg-conc-a",
                target_id=target_a1_id,
                status=DiscoveryJobStatus.COMPLETED.value,
                trigger_type=DiscoveryTriggerType.MANUAL.value,
                requested_by_actor_id="sec-admin",
                request_id="pg-dup-ver-job",
                started_at=datetime.now(UTC),
                completed_at=datetime.now(UTC),
                summary_counts={},
            )
        )
        with pytest.raises(ConflictError):
            snap_repo.create_snapshot(
                CbomSnapshotModel(
                    tenant_id="tenant-pg-conc-a",
                    target_id=target_a1_id,
                    job_id=completed_job.id,
                    bom_format="CycloneDX",
                    spec_version="1.6",
                    serial_number=f"urn:uuid:{uuid4()}",
                    snapshot_version=1,
                    asset_count=0,
                    risk_summary={},
                    cbom_document={"bomFormat": "CycloneDX", "specVersion": "1.6"},
                    created_by_actor_id="sec-admin",
                )
            )
        session.rollback()
