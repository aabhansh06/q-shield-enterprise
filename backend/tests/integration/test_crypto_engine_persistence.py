"""Live PostgreSQL integration tests for Crypto Engine persistence.

These tests execute against a real PostgreSQL instance configured via
``QSHIELD_TEST_DATABASE_URL`` (never an in-memory SQLite substitute).
"""

from __future__ import annotations

import os
import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DataError, IntegrityError

from app.core.errors import ConflictError, NotFoundError, ValidationDomainError
from app.db.base import Base
from app.db.session import create_session_factory
from app.domain.types import CorrelationContext, QuantumReadinessStatus
from app.modules.crypto_engine import (
    ALGORITHM_CATALOG,
    AlgorithmAssessmentRequest,
    AssessmentPolicy,
    CryptoEngineService,
)
from app.modules.crypto_engine.models import (
    CryptoAssessmentPolicyModel,
    CryptoAssessmentRecordModel,
)
from app.modules.crypto_engine.repository import (
    AssessmentPolicyRepository,
    CryptoAlgorithmRepository,
    CryptoAssessmentRepository,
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
            conn.execute(text("DELETE FROM crypto_assessment_records"))
            conn.execute(text("DELETE FROM crypto_assessment_policies"))
            conn.execute(text("DELETE FROM crypto_algorithm_catalog"))
        engine.dispose()


def test_postgres_crud_policy_versioning_and_tenant_isolation(pg_engine: Engine) -> None:
    session_factory = create_session_factory(pg_engine)
    svc = CryptoEngineService()

    with session_factory() as session:
        # 1. Idempotent catalog upsert.
        algo_repo = CryptoAlgorithmRepository(session)
        first_sync = algo_repo.upsert_catalog(ALGORITHM_CATALOG)
        second_sync = algo_repo.upsert_catalog(ALGORITHM_CATALOG)
        session.commit()
        assert len(first_sync) == len(ALGORITHM_CATALOG)
        assert len(second_sync) == len(ALGORITHM_CATALOG)

        # 2. Policy versioning + duplicate rejection.
        v1 = svc.save_policy_version(
            session,
            tenant_id="tenant-alpha",
            policy=AssessmentPolicy(policy_name="corp-pqc", policy_version="1.0.0"),
            actor_id="sec-admin",
            activate=True,
        )
        v2 = svc.save_policy_version(
            session,
            tenant_id="tenant-alpha",
            policy=AssessmentPolicy(policy_name="corp-pqc", policy_version="2.0.0"),
            actor_id="sec-admin",
            activate=True,
        )
        versions = svc.list_policy_versions(
            session, tenant_id="tenant-alpha", policy_name="corp-pqc"
        )
        assert [v.policy_version for v in versions] == ["2.0.0", "1.0.0"]
        assert versions[0].is_active is True
        assert versions[1].is_active is False

        with pytest.raises(ConflictError):
            svc.save_policy_version(
                session,
                tenant_id="tenant-alpha",
                policy=AssessmentPolicy(policy_name="corp-pqc", policy_version="2.0.0"),
                actor_id="sec-admin",
            )

        # 3. Assessment persistence & ECDSA independent metadata round-trip.
        persisted = svc.assess_and_persist(
            session,
            AlgorithmAssessmentRequest(
                algorithm_name="ECDSA-P-256",
                oid_or_iana_id="1.2.840.10045.4.3.3",
                usage_context="certificate_signature",
                provider_name="OpenSSL",
                provider_version="3.5.0",
            ),
            tenant_id="tenant-alpha",
            policy_id=v2.policy_id,
            context=CorrelationContext(request_id="pg-req-1", actor_id="analyst-1"),
            evidence_metadata={"asset": "edge-gateway-cert"},
        )
        assert v1.policy_id != v2.policy_id

        fetched = svc.get_assessment(session, persisted.assessment_id, tenant_id="tenant-alpha")
        assert fetched.result.curve_name == "P-256"
        assert fetched.result.signature_scheme == "ecdsa-with-SHA384"
        assert fetched.result.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE

        # 4. Cross-tenant isolation.
        with pytest.raises(NotFoundError):
            svc.get_assessment(session, persisted.assessment_id, tenant_id="tenant-beta")
        assert svc.list_assessments(session, tenant_id="tenant-beta") == []

        # 5. Foreign key & secret rejection.
        with pytest.raises(ValidationDomainError):
            svc.assess_and_persist(
                session,
                AlgorithmAssessmentRequest(
                    algorithm_name="ML-KEM-768",
                    usage_context="key_establishment",
                ),
                tenant_id="tenant-alpha",
                context=CorrelationContext(request_id="pg-req-2"),
                evidence_metadata={"private_key": "must-fail"},
            )


def test_postgres_foreign_key_constraint_enforced(pg_engine: Engine) -> None:
    session_factory = create_session_factory(pg_engine)
    with session_factory() as session:
        bad_row = CryptoAssessmentRecordModel(
            tenant_id="tenant-alpha",
            policy_id=uuid4(),
            request_id="req-fk",
            input_algorithm_name="ML-KEM-768",
            input_usage_context="key_establishment",
            normalized_algorithm="ML-KEM-768",
            primitive_role="kem",
            cryptographic_mode="post_quantum",
            readiness="quantum_safe",
            severity="info",
            rationale="fk test",
            evidence_metadata={},
        )
        repo = CryptoAssessmentRepository(session)
        with pytest.raises(IntegrityError):
            repo.create_assessment(bad_row)
            session.commit()
        session.rollback()
        assert AssessmentPolicyRepository(session).list_policy_versions("tenant-alpha") == []


def test_postgres_partial_unique_index_and_concurrent_policy_versioning(
    pg_engine: Engine,
) -> None:
    session_factory = create_session_factory(pg_engine)
    svc = CryptoEngineService()

    # 1. Partial unique index rejects two active rows for same (tenant_id, policy_name)
    #    even if repository logic is bypassed.
    with session_factory() as session:
        session.add(
            CryptoAssessmentPolicyModel(
                tenant_id="tenant-alpha",
                policy_name="pqc-policy",
                policy_version="1.0.0",
                is_active=True,
                policy_config=AssessmentPolicy(
                    policy_name="pqc-policy", policy_version="1.0.0"
                ).model_dump(mode="json"),
            )
        )
        session.commit()

        session.add(
            CryptoAssessmentPolicyModel(
                tenant_id="tenant-alpha",
                policy_name="pqc-policy",
                policy_version="1.0.1",
                is_active=True,
                policy_config=AssessmentPolicy(
                    policy_name="pqc-policy", policy_version="1.0.1"
                ).model_dump(mode="json"),
            )
        )
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()

        # Multiple inactive historical versions and active rows in other tenants are allowed.
        v_inactive = svc.save_policy_version(
            session,
            tenant_id="tenant-alpha",
            policy=AssessmentPolicy(policy_name="pqc-policy", policy_version="0.9.0"),
            activate=False,
        )
        v_other_tenant = svc.save_policy_version(
            session,
            tenant_id="tenant-beta",
            policy=AssessmentPolicy(policy_name="pqc-policy", policy_version="1.0.0"),
            activate=True,
        )
        assert v_inactive.is_active is False
        assert v_other_tenant.is_active is True

    # 2. Concurrent active policy-version creation preserves history with exactly 1 active row.
    barrier = threading.Barrier(2)

    def _create_concurrent_version(version: str) -> str:
        with session_factory() as thread_session:
            thread_svc = CryptoEngineService()
            barrier.wait(timeout=10)
            saved = thread_svc.save_policy_version(
                thread_session,
                tenant_id="tenant-alpha",
                policy=AssessmentPolicy(policy_name="pqc-policy", policy_version=version),
                activate=True,
            )
            return saved.policy_version

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [
            pool.submit(_create_concurrent_version, "2.0.0"),
            pool.submit(_create_concurrent_version, "3.0.0"),
        ]
        created_versions = [f.result(timeout=15) for f in futures]
    assert set(created_versions) == {"2.0.0", "3.0.0"}

    with session_factory() as session:
        history = svc.list_policy_versions(
            session, tenant_id="tenant-alpha", policy_name="pqc-policy"
        )
        active_rows = [row for row in history if row.is_active]
        assert len(active_rows) == 1
        assert {row.policy_version for row in history} == {"0.9.0", "1.0.0", "2.0.0", "3.0.0"}


def test_postgres_composite_fk_blocks_cross_tenant_policy_reference_and_enforces_bounds(
    pg_engine: Engine,
) -> None:
    session_factory = create_session_factory(pg_engine)
    svc = CryptoEngineService()

    with session_factory() as session:
        alpha_policy = svc.save_policy_version(
            session,
            tenant_id="tenant-alpha",
            policy=AssessmentPolicy(policy_name="corp-pqc", policy_version="1.0.0"),
            activate=True,
        )

        # Direct repository insert bypassing service validation must fail at DB FK level.
        cross_tenant_row = CryptoAssessmentRecordModel(
            tenant_id="tenant-beta",
            policy_id=alpha_policy.policy_id,
            request_id="req-cross-tenant",
            input_algorithm_name="ML-KEM-768",
            input_usage_context="key_establishment",
            normalized_algorithm="ML-KEM-768",
            primitive_role="kem",
            cryptographic_mode="post_quantum",
            parameter_set="ML-KEM-768",
            readiness="quantum_safe",
            severity="info",
            rationale="cross-tenant FK check",
            evidence_metadata={},
        )
        repo = CryptoAssessmentRepository(session)
        with pytest.raises(IntegrityError):
            repo.create_assessment(cross_tenant_row)
            session.commit()
        session.rollback()

        # Null policy_id remains allowed under MATCH SIMPLE composite FK.
        null_policy_assessment = svc.assess_and_persist(
            session,
            AlgorithmAssessmentRequest(
                algorithm_name="ML-KEM-768",
                usage_context="key_establishment",
            ),
            tenant_id="tenant-beta",
            policy_id=None,
            context=CorrelationContext(request_id="req-null-policy"),
        )
        assert null_policy_assessment.policy_id is None

        # Raw SQL column length / non-empty check constraints enforced at PostgreSQL level.
        with pytest.raises((DataError, IntegrityError)):
            session.execute(
                text(
                    "INSERT INTO crypto_assessment_records "
                    "(id, tenant_id, request_id, input_algorithm_name, input_usage_context, "
                    "normalized_algorithm, primitive_role, cryptographic_mode, parameter_set, "
                    "readiness, severity, rationale, evidence_metadata) "
                    "VALUES (:id, 'tenant-beta', 'req-len', 'ML-KEM-768', 'key_establishment', "
                    "'ML-KEM-768', 'kem', 'post_quantum', :param_set, 'quantum_safe', 'info', "
                    "'too long', '{}'::jsonb)"
                ),
                {"id": str(uuid4()), "param_set": "P" * 65},
            )
            session.commit()
        session.rollback()
