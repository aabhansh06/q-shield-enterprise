"""Unit, security, and Alembic offline DDL tests for Crypto Engine persistence."""

import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from sqlalchemy import CheckConstraint, ForeignKeyConstraint, String, UniqueConstraint
from sqlalchemy.dialects.postgresql.base import PGDialect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.schema import CreateIndex, CreateTable

from app.core.errors import ConflictError, NotFoundError, ValidationDomainError
from app.db.base import Base
from app.domain.types import CorrelationContext, QuantumReadinessStatus
from app.modules.crypto_engine import (
    ALGORITHM_CATALOG,
    EC_CURVE_CATALOG,
    AlgorithmAssessmentRequest,
    AssessmentPolicy,
    CryptoEngineService,
)
from app.modules.crypto_engine.models import (
    CryptoAlgorithmModel,
    CryptoAssessmentPolicyModel,
    CryptoAssessmentRecordModel,
)
from app.modules.crypto_engine.repository import (
    AssessmentPolicyRepository,
    CryptoAlgorithmRepository,
    CryptoAssessmentRepository,
    sanitize_evidence_metadata,
)

pytestmark = pytest.mark.unit


def test_models_define_expected_tables_constraints_and_fk_boundaries() -> None:
    assert "crypto_algorithm_catalog" in Base.metadata.tables
    assert "crypto_assessment_policies" in Base.metadata.tables
    assert "crypto_assessment_records" in Base.metadata.tables

    policy_table = Base.metadata.tables["crypto_assessment_policies"]
    assert any(
        isinstance(c, UniqueConstraint)
        and {col.name for col in c.columns} == {"tenant_id", "policy_name", "policy_version"}
        for c in policy_table.constraints
    )
    assert any(
        isinstance(c, UniqueConstraint)
        and c.name == "uq_crypto_assessment_policies_tenant_id_id"
        and [col.name for col in c.columns] == ["tenant_id", "id"]
        for c in policy_table.constraints
    )

    active_idx = next(
        (
            idx
            for idx in policy_table.indexes
            if idx.name == "uq_crypto_assessment_policies_active_tenant_name"
        ),
        None,
    )
    assert active_idx is not None
    assert active_idx.unique is True
    assert [col.name for col in active_idx.columns] == ["tenant_id", "policy_name"]
    pg_dialect = PGDialect()  # type: ignore[no-untyped-call]
    active_idx_ddl = str(CreateIndex(active_idx).compile(dialect=pg_dialect))
    assert "CREATE UNIQUE INDEX uq_crypto_assessment_policies_active_tenant_name" in active_idx_ddl
    assert "WHERE is_active IS TRUE" in active_idx_ddl

    algo_table = Base.metadata.tables["crypto_algorithm_catalog"]
    assert any(isinstance(c, CheckConstraint) for c in algo_table.constraints)
    assert isinstance(algo_table.c.parameter_set.type, String)
    assert algo_table.c.parameter_set.type.length == 64
    assert isinstance(algo_table.c.tls_named_group_id.type, String)
    assert algo_table.c.tls_named_group_id.type.length == 32

    record_table = Base.metadata.tables["crypto_assessment_records"]
    assert isinstance(record_table.c.parameter_set.type, String)
    assert record_table.c.parameter_set.type.length == 64
    assert isinstance(record_table.c.tls_named_group_id.type, String)
    assert record_table.c.tls_named_group_id.type.length == 32
    fk_targets = {fk.target_fullname for fk in record_table.foreign_keys}
    assert "crypto_assessment_policies.id" in fk_targets
    assert "crypto_assessment_policies.tenant_id" in fk_targets
    assert "crypto_algorithm_catalog.id" in fk_targets

    fk_constraints = [c for c in record_table.constraints if isinstance(c, ForeignKeyConstraint)]
    assert len(fk_constraints) == 2
    tenant_policy_fk = next(
        (c for c in fk_constraints if c.name == "fk_crypto_assessment_records_tenant_policy"),
        None,
    )
    assert tenant_policy_fk is not None
    assert [col.name for col in tenant_policy_fk.columns] == ["tenant_id", "policy_id"]
    assert [el.target_fullname for el in tenant_policy_fk.elements] == [
        "crypto_assessment_policies.tenant_id",
        "crypto_assessment_policies.id",
    ]
    assert tenant_policy_fk.ondelete == "RESTRICT"

    record_ddl = str(CreateTable(record_table).compile(dialect=pg_dialect))
    assert (
        "FOREIGN KEY(tenant_id, policy_id) REFERENCES crypto_assessment_policies (tenant_id, id)"
        in record_ddl
    )
    assert "tenant_id" in record_table.c
    assert record_table.c.tenant_id.nullable is False


def test_catalog_standards_metadata_fits_model_and_contract_column_limits() -> None:
    for spec in ALGORITHM_CATALOG:
        assert 1 <= len(spec.parameter_set) <= 64
        if spec.tls_named_group_id is not None:
            assert 1 <= len(spec.tls_named_group_id) <= 32
    for curve in EC_CURVE_CATALOG:
        assert 1 <= len(curve.curve_name) <= 64
        assert 1 <= len(curve.tls_named_group_id) <= 32


def test_sanitize_evidence_metadata_blocks_private_keys_and_secrets() -> None:
    with pytest.raises(ValidationDomainError):
        sanitize_evidence_metadata({"private_key": "secret"})

    with pytest.raises(ValidationDomainError):
        sanitize_evidence_metadata(
            {"artifact": "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADAN...\n-----END PRIVATE KEY-----"}
        )

    with pytest.raises(ValidationDomainError):
        sanitize_evidence_metadata({"nested": {"api_key": "ak_live_12345"}})

    # Embedded credentials inside benign keys must be blocked.
    with pytest.raises(ValidationDomainError, match="bearer"):
        sanitize_evidence_metadata({"note": "Authorization header was Bearer eyJabc.def.ghi"})

    with pytest.raises(ValidationDomainError, match="URL credentials"):
        sanitize_evidence_metadata({"source_url": "https://svc:pass123@git.example.com/repo"})

    with pytest.raises(ValidationDomainError, match="secret key-value"):
        sanitize_evidence_metadata({"debug_note": "token=tok_live_987654"})

    # Excessive nesting (>16), collection sizes (>256), and oversized strings (>8192) fail closed.
    deep: dict[str, object] = {}
    cur = deep
    for _ in range(18):
        nxt: dict[str, object] = {}
        cur["sub"] = nxt
        cur = nxt
    with pytest.raises(ValidationDomainError, match="nesting depth"):
        sanitize_evidence_metadata(deep)

    with pytest.raises(ValidationDomainError, match="item count"):
        sanitize_evidence_metadata({"tags": list(range(257))})

    with pytest.raises(ValidationDomainError, match="entry count"):
        sanitize_evidence_metadata({f"k{i}": i for i in range(257)})

    with pytest.raises(ValidationDomainError, match="maximum length"):
        sanitize_evidence_metadata({"blob": "x" * 8193})

    # Legitimate non-sensitive evidence (including HTTPS URLs without credentials) stays accepted.
    cleaned = sanitize_evidence_metadata(
        {
            "source": "cbom-snapshot-1",
            "endpoint": "https://api.example.com:443/v1/status",
            "tags": ["tls", "fips-203"],
            "count": 3,
            "nested": {
                "provider": "OpenSSL 3.5.0",
                "cipher_suite": "TLS_AES_256_GCM_SHA384",
                "notes": "tokenization=disabled",
            },
        }
    )
    assert cleaned == {
        "source": "cbom-snapshot-1",
        "endpoint": "https://api.example.com:443/v1/status",
        "tags": ["tls", "fips-203"],
        "count": 3,
        "nested": {
            "provider": "OpenSSL 3.5.0",
            "cipher_suite": "TLS_AES_256_GCM_SHA384",
            "notes": "tokenization=disabled",
        },
    }


def test_policy_repository_pagination_count_and_tenant_isolation() -> None:
    mock_session = MagicMock(spec=Session)
    mock_session.scalars.return_value.all.return_value = []
    mock_session.scalar.return_value = 4
    repo = AssessmentPolicyRepository(mock_session)

    assert repo.list_policy_versions("tenant-a", policy_name="corp-pqc", limit=20, offset=40) == []
    list_stmt = mock_session.scalars.call_args.args[0]
    list_compiled = str(
        list_stmt.compile(
            dialect=PGDialect(),  # type: ignore[no-untyped-call]
            compile_kwargs={"literal_binds": True},
        )
    )
    assert "crypto_assessment_policies.tenant_id = 'tenant-a'" in list_compiled
    assert "crypto_assessment_policies.policy_name = 'corp-pqc'" in list_compiled
    assert "LIMIT 20" in list_compiled
    assert "OFFSET 40" in list_compiled

    assert repo.count_policy_versions("tenant-a", policy_name="corp-pqc") == 4
    count_stmt = mock_session.scalar.call_args.args[0]
    count_compiled = str(
        count_stmt.compile(
            dialect=PGDialect(),  # type: ignore[no-untyped-call]
            compile_kwargs={"literal_binds": True},
        )
    )
    assert "count(*)" in count_compiled.lower()
    assert "crypto_assessment_policies.tenant_id = 'tenant-a'" in count_compiled
    assert "crypto_assessment_policies.policy_name = 'corp-pqc'" in count_compiled

    with pytest.raises(ValidationDomainError):
        repo.list_policy_versions("tenant-a", limit=0)
    with pytest.raises(ValidationDomainError):
        repo.list_policy_versions("tenant-a", limit=201)
    with pytest.raises(ValidationDomainError):
        repo.list_policy_versions("tenant-a", offset=-1)


def test_assessment_repository_enforces_tenant_isolation_in_queries() -> None:
    mock_session = MagicMock(spec=Session)
    mock_session.scalars.return_value.first.return_value = None
    repo = CryptoAssessmentRepository(mock_session)

    target_id = uuid4()
    assert repo.get_by_id(target_id, tenant_id="tenant-a") is None

    stmt = mock_session.scalars.call_args.args[0]
    compiled = str(
        stmt.compile(
            dialect=PGDialect(),  # type: ignore[no-untyped-call]
            compile_kwargs={"literal_binds": True},
        )
    )
    assert "crypto_assessment_records.tenant_id = 'tenant-a'" in compiled
    assert str(target_id) in compiled

    mock_session.scalar.return_value = 3
    assert (
        repo.count_assessments(tenant_id="tenant-a", readiness=QuantumReadinessStatus.HYBRID) == 3
    )
    count_stmt = mock_session.scalar.call_args.args[0]
    count_compiled = str(
        count_stmt.compile(
            dialect=PGDialect(),  # type: ignore[no-untyped-call]
            compile_kwargs={"literal_binds": True},
        )
    )
    assert "count(*)" in count_compiled.lower()
    assert "crypto_assessment_records.tenant_id = 'tenant-a'" in count_compiled
    assert "crypto_assessment_records.readiness = 'hybrid'" in count_compiled

    with pytest.raises(ValidationDomainError):
        repo.get_by_id(target_id, tenant_id="   ")


def test_policy_repository_handles_duplicate_version_conflict_and_tenant_scope() -> None:
    mock_session = MagicMock(spec=Session)
    mock_session.scalars.return_value.all.return_value = []
    mock_session.flush.side_effect = IntegrityError("INSERT", {}, Exception("duplicate key"))
    repo = AssessmentPolicyRepository(mock_session)

    with pytest.raises(ConflictError, match="already exists"):
        repo.create_policy_version(
            tenant_id="tenant-a",
            policy=AssessmentPolicy(),
            actor_id="architect-1",
        )
    mock_session.begin_nested.return_value.rollback.assert_called_once()


def test_policy_repository_distinguishes_active_policy_concurrency_conflict() -> None:
    mock_session = MagicMock(spec=Session)
    mock_session.get_bind.return_value.dialect.name = "postgresql"
    mock_session.flush.side_effect = IntegrityError(
        "INSERT",
        {},
        Exception(
            "duplicate key value violates unique constraint "
            '"uq_crypto_assessment_policies_active_tenant_name"'
        ),
    )
    repo = AssessmentPolicyRepository(mock_session)

    with pytest.raises(ConflictError, match="An active policy already exists"):
        repo.create_policy_version(
            tenant_id="tenant-a",
            policy=AssessmentPolicy(policy_name="corp-pqc", policy_version="2.0.0"),
            actor_id="architect-1",
            activate=True,
        )

    # Advisory xact lock acquired on PostgreSQL and savepoint rolled back on failure.
    advisory_calls = [
        call
        for call in mock_session.execute.call_args_list
        if "pg_advisory_xact_lock" in str(call.args[0])
    ]
    assert len(advisory_calls) == 1
    mock_session.begin_nested.return_value.rollback.assert_called_once()
    mock_session.commit.assert_not_called()


def test_service_rolls_back_transaction_on_policy_uniqueness_conflict() -> None:
    mock_session = MagicMock(spec=Session)
    mock_session.flush.side_effect = IntegrityError("INSERT", {}, Exception("duplicate key"))

    svc = CryptoEngineService()
    with pytest.raises(ConflictError):
        svc.save_policy_version(
            mock_session,
            tenant_id="tenant-a",
            policy=AssessmentPolicy(policy_name="corp-pqc", policy_version="1.0.0"),
            actor_id="architect-1",
        )
    mock_session.rollback.assert_called_once()
    mock_session.commit.assert_not_called()


def test_policy_repository_preserves_history_and_supports_inactive_versions() -> None:
    mock_session = MagicMock(spec=Session)
    repo = AssessmentPolicyRepository(mock_session)

    inactive_row = repo.create_policy_version(
        tenant_id="tenant-a",
        policy=AssessmentPolicy(policy_name="corp-pqc", policy_version="1.1.0"),
        actor_id="architect-1",
        activate=False,
    )
    assert isinstance(inactive_row, CryptoAssessmentPolicyModel)
    assert inactive_row.is_active is False
    mock_session.execute.assert_not_called()
    mock_session.begin_nested.return_value.commit.assert_called_once()


def test_repository_validates_column_boundaries_before_persistence() -> None:
    mock_session = MagicMock(spec=Session)
    repo = CryptoAssessmentRepository(mock_session)

    with pytest.raises(ValidationDomainError, match="parameter_set"):
        repo.create_assessment(
            CryptoAssessmentRecordModel(
                tenant_id="tenant-a",
                request_id="req-1",
                input_algorithm_name="ML-KEM-768",
                input_usage_context="key_establishment",
                normalized_algorithm="ML-KEM-768",
                primitive_role="kem",
                cryptographic_mode="post_quantum",
                parameter_set="P" * 65,
                readiness="quantum_safe",
                severity="info",
                rationale="boundary test",
                evidence_metadata={},
            )
        )

    with pytest.raises(ValidationDomainError, match="tls_named_group_id"):
        repo.create_assessment(
            CryptoAssessmentRecordModel(
                tenant_id="tenant-a",
                request_id="req-2",
                input_algorithm_name="X25519MLKEM768",
                input_usage_context="tls_key_exchange",
                normalized_algorithm="X25519MLKEM768",
                primitive_role="hybrid_key_agreement",
                cryptographic_mode="hybrid",
                tls_named_group_id="0" * 33,
                readiness="hybrid",
                severity="low",
                rationale="boundary test",
                evidence_metadata={},
            )
        )
    mock_session.add.assert_not_called()


def test_service_rolls_back_transaction_when_persistence_fails() -> None:
    mock_session = MagicMock(spec=Session)
    mock_session.scalars.return_value.first.return_value = None
    mock_session.flush.side_effect = RuntimeError("simulated db failure")

    svc = CryptoEngineService()
    with pytest.raises(RuntimeError, match="simulated db failure"):
        svc.assess_and_persist(
            mock_session,
            AlgorithmAssessmentRequest(
                algorithm_name="ML-KEM-768",
                usage_context="key_establishment",
            ),
            tenant_id="tenant-a",
            context=CorrelationContext(request_id="req-1", actor_id="user-1"),
        )
    mock_session.rollback.assert_called_once()
    mock_session.commit.assert_not_called()


def test_service_rejects_cross_tenant_policy_reference() -> None:
    mock_session = MagicMock(spec=Session)
    mock_session.scalars.return_value.first.return_value = None

    svc = CryptoEngineService()
    with pytest.raises(NotFoundError):
        svc.assess_and_persist(
            mock_session,
            AlgorithmAssessmentRequest(
                algorithm_name="ML-KEM-768",
                usage_context="key_establishment",
            ),
            tenant_id="tenant-b",
            policy_id=uuid4(),
            context=CorrelationContext(request_id="req-2", actor_id="user-2"),
        )
    mock_session.rollback.assert_called_once()
    mock_session.commit.assert_not_called()


def test_algorithm_repository_upsert_avoids_duplicates_for_existing_entries() -> None:
    existing = CryptoAlgorithmModel(
        algorithm_id="ML-KEM",
        parameter_set="ML-KEM-768",
        standard_reference="NIST FIPS 203",
        primitive_role="kem",
        cryptographic_mode="post_quantum",
        standardization_status="standardized",
        security_purpose="KEM",
        oid="2.16.840.1.101.3.4.4.2",
        signature_oids=[],
        aliases=[],
    )
    mock_session = MagicMock(spec=Session)
    mock_session.scalars.return_value.all.return_value = [existing]
    repo = CryptoAlgorithmRepository(mock_session)

    # Passing a single-item subset updates in place without adding a duplicate row.
    from app.modules.crypto_engine.registry import lookup_algorithm

    spec = lookup_algorithm("ML-KEM-768")
    assert spec is not None
    rows = repo.upsert_catalog([spec])
    assert len(rows) == 1
    mock_session.add.assert_not_called()


def test_service_persists_ecdsa_curve_and_signature_metadata_roundtrip() -> None:
    mock_session = MagicMock(spec=Session)
    mock_session.scalars.return_value.first.return_value = None

    def _assign_id(obj: CryptoAssessmentRecordModel) -> None:
        if obj.id is None:
            obj.id = uuid4()

    mock_session.add.side_effect = _assign_id

    svc = CryptoEngineService()
    persisted = svc.assess_and_persist(
        mock_session,
        AlgorithmAssessmentRequest(
            algorithm_name="ECDSA-P-384",
            oid_or_iana_id="1.2.840.10045.4.3.2",
            usage_context="certificate_signature",
            provider_name="OpenSSL",
            provider_version="3.5.0",
        ),
        tenant_id="tenant-a",
        context=CorrelationContext(request_id="req-ecdsa-1", actor_id="analyst-1"),
        evidence_metadata={"certificate_serial": "abc123"},
    )
    mock_session.commit.assert_called_once()
    assert persisted.tenant_id == "tenant-a"
    assert persisted.result.normalized_algorithm == "ECDSA-P-384"
    assert persisted.result.curve_name == "P-384"
    assert persisted.result.curve_oid == "1.3.132.0.34"
    assert persisted.result.tls_named_group_id == "0x0018"
    assert persisted.result.signature_scheme == "ecdsa-with-SHA256"
    assert persisted.result.signature_oid == "1.2.840.10045.4.3.2"
    assert persisted.result.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
    assert persisted.evidence_metadata == {"certificate_serial": "abc123"}


def test_alembic_offline_upgrade_and_downgrade_sql_generation() -> None:
    backend_dir = Path(__file__).resolve().parents[2]
    env = {
        "PATH": "",
        "SYSTEMROOT": "C:\\Windows",
        "QSHIELD_SECRET_KEY": "unit-test-secret-key-with-at-least-32-chars",
        "QSHIELD_DATABASE_URL": "postgresql+psycopg://user:pass@127.0.0.1:5432/qshield_test",
    }
    upgrade = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head", "--sql"],
        cwd=backend_dir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert upgrade.returncode == 0, upgrade.stderr
    assert "CREATE TABLE crypto_algorithm_catalog" in upgrade.stdout
    assert "CREATE TABLE crypto_assessment_policies" in upgrade.stdout
    assert "CREATE TABLE crypto_assessment_records" in upgrade.stdout
    assert "uq_crypto_assessment_policies_active_tenant_name" in upgrade.stdout
    assert "uq_crypto_assessment_policies_tenant_id_id" in upgrade.stdout
    assert "fk_crypto_assessment_records_tenant_policy" in upgrade.stdout
    assert "WHERE is_active IS TRUE" in upgrade.stdout

    downgrade = subprocess.run(
        [sys.executable, "-m", "alembic", "downgrade", "head:base", "--sql"],
        cwd=backend_dir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert downgrade.returncode == 0, downgrade.stderr
    assert "DROP INDEX uq_crypto_assessment_policies_active_tenant_name" in downgrade.stdout
    assert "DROP CONSTRAINT fk_crypto_assessment_records_tenant_policy" in downgrade.stdout
    assert "DROP TABLE crypto_assessment_records" in downgrade.stdout
    assert "DROP TABLE crypto_assessment_policies" in downgrade.stdout
    assert "DROP TABLE crypto_algorithm_catalog" in downgrade.stdout

    inc_upgrade = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "20261214_0001:20261215_0002", "--sql"],
        cwd=backend_dir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert inc_upgrade.returncode == 0, inc_upgrade.stderr
    assert "ALTER TABLE crypto_algorithm_catalog ALTER COLUMN parameter_set TYPE VARCHAR(64)" in (
        inc_upgrade.stdout
    )
    assert "WHERE is_active IS TRUE" in inc_upgrade.stdout

    inc_downgrade = subprocess.run(
        [sys.executable, "-m", "alembic", "downgrade", "20261215_0002:20261214_0001", "--sql"],
        cwd=backend_dir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert inc_downgrade.returncode == 0, inc_downgrade.stderr
    assert "ALTER TABLE crypto_algorithm_catalog ALTER COLUMN parameter_set TYPE VARCHAR(128)" in (
        inc_downgrade.stdout
    )
    assert "DROP INDEX uq_crypto_assessment_policies_active_tenant_name" in inc_downgrade.stdout
