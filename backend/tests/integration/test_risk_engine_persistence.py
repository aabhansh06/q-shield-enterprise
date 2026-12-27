"""Live PostgreSQL 16 integration tests for HNDL Risk Engine persistence.

Executed only when ``QSHIELD_TEST_DATABASE_URL`` points to an isolated PostgreSQL
instance; never substitutes SQLite for PostgreSQL verification.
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
from app.domain.types import CryptographicMode, PrimitiveRole, QuantumReadinessStatus, RiskSeverity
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
from app.modules.risk_engine import (
    DEFAULT_HNDL_BASELINE_POLICY,
    HndlRiskPolicyRepository,
    HndlRiskService,
)
from app.modules.risk_engine.models import HndlRiskAssessmentModel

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
            conn.execute(text("DELETE FROM hndl_asset_risk_findings"))
            conn.execute(text("DELETE FROM hndl_risk_assessments"))
            conn.execute(text("DELETE FROM hndl_risk_policies"))
            conn.execute(text("DELETE FROM crypto_assets"))
            conn.execute(text("DELETE FROM cbom_snapshots"))
            conn.execute(text("DELETE FROM discovery_jobs"))
            conn.execute(text("DELETE FROM discovery_targets"))
        engine.dispose()


def test_postgres_hndl_policy_partial_unique_and_composite_fk_isolation(pg_engine: Engine) -> None:
    session_factory = create_session_factory(pg_engine)
    now = datetime.now(UTC)

    with session_factory() as session:
        t_alpha = DiscoveryTargetRepository(session).create_target(
            DiscoveryTargetModel(
                tenant_id="tenant-alpha",
                name="Edge PG",
                target_type=DiscoveryTargetType.TLS_CONFIG.value,
                target_identifier="edge.pg.internal",
                is_authorized=True,
                authorized_by_actor_id="pg-admin",
                authorized_at=now,
                target_metadata={},
            )
        )
        j_alpha = DiscoveryJobRepository(session).create_job(
            DiscoveryJobModel(
                tenant_id="tenant-alpha",
                target_id=t_alpha.id,
                status=DiscoveryJobStatus.COMPLETED.value,
                trigger_type=DiscoveryTriggerType.MANUAL.value,
                request_id=f"pg-job-{uuid4()}",
                summary_counts={"assets": 1},
            )
        )
        s_alpha = CbomSnapshotRepository(session).create_snapshot(
            CbomSnapshotModel(
                tenant_id="tenant-alpha",
                target_id=t_alpha.id,
                job_id=j_alpha.id,
                serial_number=f"urn:uuid:{uuid4()}",
                snapshot_version=1,
                asset_count=1,
                document_format="cyclonedx+json",
                document_version="1.6",
                cbom_document={"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1},
                risk_summary={},
            )
        )
        CryptoAssetRepository(session).create_assets(
            [
                CryptoAssetModel(
                    tenant_id="tenant-alpha",
                    snapshot_id=s_alpha.id,
                    asset_type=CryptoAssetType.ALGORITHM.value,
                    source_type="tls_config",
                    source_location="edge/nginx.conf",
                    observed_at=now,
                    is_inferred=False,
                    raw_algorithm_name="X25519",
                    normalized_algorithm="X25519",
                    primitive_role=PrimitiveRole.KEY_AGREEMENT.value,
                    cryptographic_mode=CryptographicMode.CLASSICAL.value,
                    parameter_set="X25519",
                    readiness=QuantumReadinessStatus.QUANTUM_VULNERABLE.value,
                    severity=RiskSeverity.HIGH.value,
                    rationale="X25519 baseline",
                    evidence_metadata={},
                )
            ]
        )

        service = HndlRiskService(session)
        v1 = service.create_policy_version(
            tenant_id="tenant-alpha",
            policy=DEFAULT_HNDL_BASELINE_POLICY.model_copy(update={"policy_version": "1.0.0"}),
            actor_id="pg-admin",
        )
        v2 = service.create_policy_version(
            tenant_id="tenant-alpha",
            policy=DEFAULT_HNDL_BASELINE_POLICY.model_copy(update={"policy_version": "2.0.0"}),
            actor_id="pg-admin",
        )
        assert (
            service.get_policy(policy_id=v1.policy_id, tenant_id="tenant-alpha").is_active is False
        )
        assert (
            service.get_policy(policy_id=v2.policy_id, tenant_id="tenant-alpha").is_active is True
        )

        with pytest.raises(ConflictError):
            HndlRiskPolicyRepository(session).create_policy_version(
                tenant_id="tenant-alpha",
                policy_name=v2.policy_name,
                policy_version="2.0.0",
                methodology_version=v2.methodology_version,
                policy_config=DEFAULT_HNDL_BASELINE_POLICY.model_dump(mode="json"),
            )

        bad_fk = HndlRiskAssessmentModel(
            tenant_id="tenant-beta",
            snapshot_id=s_alpha.id,
            target_asset_id=None,
            assessment_scope="snapshot",
            policy_id=None,
            policy_name="default",
            policy_version="1.0.0",
            methodology_version="hndl-risk-v1.0.0",
            policy_snapshot=DEFAULT_HNDL_BASELINE_POLICY.model_dump(mode="json"),
            status="completed",
            request_id=f"pg-bad-fk-{uuid4()}",
            total_assets_in_scope=1,
            assessed_asset_count=1,
            failed_asset_count=0,
            summary_dimensions={},
            risk_summary={},
            methodology_metadata={},
            standards_references=[],
        )
        session.add(bad_fk)
        with pytest.raises(IntegrityError):
            session.flush()
        session.rollback()
