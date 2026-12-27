"""Live PostgreSQL 16 integration tests for PQC Migration Planning & Crypto Agility.

Skipped cleanly unless ``QSHIELD_TEST_DATABASE_URL`` points to an isolated PostgreSQL DB.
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
from app.modules.migration_engine import (
    DEFAULT_MIGRATION_POLICY,
    CreateMigrationPlanRequest,
    MigrationPlanningService,
    MigrationPlanStatus,
    MigrationStage,
)
from app.modules.migration_engine.models import MigrationPlanModel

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
            conn.execute(text("DELETE FROM migration_blockers"))
            conn.execute(text("DELETE FROM migration_dependencies"))
            conn.execute(text("DELETE FROM migration_decisions"))
            conn.execute(text("DELETE FROM migration_plan_versions"))
            conn.execute(text("DELETE FROM migration_plans"))
            conn.execute(text("DELETE FROM crypto_agility_profiles"))
            conn.execute(text("DELETE FROM migration_policies"))
            conn.execute(text("DELETE FROM crypto_assets"))
            conn.execute(text("DELETE FROM cbom_snapshots"))
            conn.execute(text("DELETE FROM discovery_jobs"))
            conn.execute(text("DELETE FROM discovery_targets"))
        engine.dispose()


def test_postgres_migration_plan_versioning_and_composite_fk_isolation(pg_engine: Engine) -> None:
    session_factory = create_session_factory(pg_engine)
    now = datetime.now(UTC)

    with session_factory() as session:
        t_alpha = DiscoveryTargetRepository(session).create_target(
            DiscoveryTargetModel(
                tenant_id="tenant-alpha",
                name="Edge PG Mig",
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
                request_id=f"pg-mig-job-{uuid4()}",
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
                    rationale="X25519",
                    evidence_metadata={},
                )
            ]
        )
        session.commit()

        svc = MigrationPlanningService(session)
        pol = svc.create_policy_version(
            tenant_id="tenant-alpha",
            policy=DEFAULT_MIGRATION_POLICY.model_copy(update={"policy_version": "1.0.0"}),
            actor_id="pg-admin",
        )
        plan = svc.create_plan(
            tenant_id="tenant-alpha",
            request=CreateMigrationPlanRequest(
                plan_name="PG Plan",
                snapshot_id=s_alpha.id,
                policy_id=pol.policy_id,
                request_id=f"pg-plan-{uuid4()}",
            ),
            actor_id="pg-admin",
        )
        assert plan.current_version == 1

        bad_fk = MigrationPlanModel(
            tenant_id="tenant-beta",
            plan_name="Cross Tenant FK",
            snapshot_id=s_alpha.id,
            current_version=1,
            current_version_id=uuid4(),
            current_stage=MigrationStage.DISCOVERY_VALIDATION.value,
            status=MigrationPlanStatus.DRAFT.value,
            reassessment_required=False,
            total_assets_in_scope=1,
            blocker_count=0,
            decision_counts={},
            roadmap_summary={},
            standards_references=[],
            request_id=f"pg-bad-mig-fk-{uuid4()}",
        )
        session.add(bad_fk)
        with pytest.raises(IntegrityError):
            session.flush()
        session.rollback()
