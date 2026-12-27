"""Unit, schema, DDL, and Alembic offline checks for Discovery & CBOM persistence."""

from __future__ import annotations

import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from sqlalchemy import CheckConstraint, ForeignKeyConstraint, UniqueConstraint
from sqlalchemy.dialects.postgresql.base import PGDialect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, configure_mappers
from sqlalchemy.schema import CreateTable

from app.core.errors import ConflictError, NotFoundError, ValidationDomainError
from app.db.base import Base
from app.domain.types import CryptographicMode, QuantumReadinessStatus, RiskSeverity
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

pytestmark = pytest.mark.unit


def test_discovery_models_match_registry_ownership_constraints_and_composite_fks() -> None:
    expected_tables = {
        "discovery_targets",
        "discovery_jobs",
        "cbom_snapshots",
        "crypto_assets",
    }
    assert expected_tables.issubset(Base.metadata.tables.keys())
    assert "cbom_assets" not in Base.metadata.tables

    # Verify SQLAlchemy mapper relationships compile unambiguously.
    configure_mappers()

    # No private-key storage columns on any Discovery table.
    for table_name in expected_tables:
        table = Base.metadata.tables[table_name]
        for col in table.columns:
            assert "private_key" not in col.name
            assert "decapsulation_key" not in col.name
            assert "signing_key" not in col.name

    # No cross-module ORM FKs onto crypto_engine tables.
    for table_name in expected_tables:
        table = Base.metadata.tables[table_name]
        for fk in table.foreign_keys:
            assert not fk.target_fullname.startswith("crypto_")

    targets_tbl = Base.metadata.tables["discovery_targets"]
    assert any(
        isinstance(c, UniqueConstraint) and c.name == "uq_discovery_targets_tenant_id_id"
        for c in targets_tbl.constraints
    )
    assert any(
        isinstance(c, UniqueConstraint) and c.name == "uq_discovery_targets_tenant_type_identifier"
        for c in targets_tbl.constraints
    )

    jobs_tbl = Base.metadata.tables["discovery_jobs"]
    job_fks = [c for c in jobs_tbl.constraints if isinstance(c, ForeignKeyConstraint)]
    assert len(job_fks) == 1
    assert job_fks[0].name == "fk_discovery_jobs_tenant_target"
    assert [col.name for col in job_fks[0].columns] == ["tenant_id", "target_id"]
    assert job_fks[0].ondelete == "RESTRICT"

    snapshots_tbl = Base.metadata.tables["cbom_snapshots"]
    snap_fks = {c.name: c for c in snapshots_tbl.constraints if isinstance(c, ForeignKeyConstraint)}
    assert set(snap_fks.keys()) == {
        "fk_cbom_snapshots_tenant_target",
        "fk_cbom_snapshots_tenant_job",
    }
    assert snap_fks["fk_cbom_snapshots_tenant_target"].ondelete == "RESTRICT"
    assert snap_fks["fk_cbom_snapshots_tenant_job"].ondelete == "RESTRICT"

    assets_tbl = Base.metadata.tables["crypto_assets"]
    asset_fks = [c for c in assets_tbl.constraints if isinstance(c, ForeignKeyConstraint)]
    assert len(asset_fks) == 1
    assert asset_fks[0].name == "fk_crypto_assets_tenant_snapshot"
    assert [col.name for col in asset_fks[0].columns] == ["tenant_id", "snapshot_id"]
    assert asset_fks[0].ondelete == "CASCADE"

    asset_checks = {
        c.name for c in assets_tbl.constraints if isinstance(c, CheckConstraint) and c.name
    }
    assert "ck_crypto_assets_asset_type_allowed" in asset_checks
    assert "ck_crypto_assets_inference_consistent" in asset_checks
    assert "ck_crypto_assets_key_size_bits_positive" in asset_checks

    pg_dialect = PGDialect()  # type: ignore[no-untyped-call]
    assets_ddl = str(CreateTable(assets_tbl).compile(dialect=pg_dialect))
    assert (
        "FOREIGN KEY(tenant_id, snapshot_id) REFERENCES cbom_snapshots (tenant_id, id) "
        "ON DELETE CASCADE"
    ) in assets_ddl


def test_discovery_target_repository_tenant_isolation_conflict_and_pagination() -> None:
    mock_session = MagicMock(spec=Session)
    mock_session.scalars.return_value.all.return_value = []
    mock_session.scalar.return_value = 2
    repo = DiscoveryTargetRepository(mock_session)

    # Rejects private keys in target_metadata.
    with pytest.raises(ValidationDomainError):
        repo.create_target(
            DiscoveryTargetModel(
                tenant_id="tenant-a",
                name="Bad",
                target_type=DiscoveryTargetType.X509_ARTIFACT.value,
                target_identifier="bad.pem",
                target_metadata={"private_key": "must-fail"},
            )
        )

    # Savepoint rolls back and raises ConflictError on duplicate target.
    mock_session.flush.side_effect = IntegrityError("INSERT", {}, Exception("duplicate key"))
    with pytest.raises(ConflictError):
        repo.create_target(
            DiscoveryTargetModel(
                tenant_id="tenant-a",
                name="Edge",
                target_type=DiscoveryTargetType.TLS_ENDPOINT.value,
                target_identifier="edge.example.com:443",
                target_metadata={},
            )
        )
    mock_session.begin_nested.return_value.rollback.assert_called_once()

    # Tenant-scoped list & count queries compile with tenant_id, filters, and bounds.
    repo.list_targets(
        tenant_id="tenant-a",
        target_type=DiscoveryTargetType.TLS_ENDPOINT,
        is_authorized=True,
        limit=10,
        offset=20,
    )
    stmt_sql = str(
        mock_session.scalars.call_args.args[0].compile(
            dialect=PGDialect(),  # type: ignore[no-untyped-call]
            compile_kwargs={"literal_binds": True},
        )
    )
    assert "discovery_targets.tenant_id = 'tenant-a'" in stmt_sql
    assert "discovery_targets.target_type = 'tls_endpoint'" in stmt_sql
    assert "LIMIT 10" in stmt_sql
    assert "OFFSET 20" in stmt_sql

    assert repo.count_targets(tenant_id="tenant-a", is_authorized=True) == 2
    with pytest.raises(ValidationDomainError):
        repo.list_targets(tenant_id="tenant-a", limit=201)

    # Cross-tenant authorization update raises NotFoundError.
    mock_session.scalars.return_value.first.return_value = None
    with pytest.raises(NotFoundError):
        repo.set_authorization(uuid4(), tenant_id="tenant-b", is_authorized=True, actor_id="admin")


def test_discovery_job_and_snapshot_repositories_enforce_scope_and_sanitization() -> None:
    mock_session = MagicMock(spec=Session)
    job_repo = DiscoveryJobRepository(mock_session)

    with pytest.raises(ValidationDomainError):
        job_repo.create_job(
            DiscoveryJobModel(
                tenant_id="tenant-a",
                target_id=uuid4(),
                status=DiscoveryJobStatus.PENDING.value,
                trigger_type=DiscoveryTriggerType.MANUAL.value,
                request_id="req-1",
                summary_counts={"assets": -1},
            )
        )

    mock_session.scalars.return_value.first.return_value = None
    with pytest.raises(NotFoundError):
        job_repo.update_status(
            uuid4(),
            tenant_id="tenant-b",
            status=DiscoveryJobStatus.COMPLETED,
        )

    snap_repo = CbomSnapshotRepository(mock_session)
    with pytest.raises(ValidationDomainError):
        snap_repo.create_snapshot(
            CbomSnapshotModel(
                tenant_id="tenant-a",
                target_id=uuid4(),
                serial_number="urn:uuid:1234",
                snapshot_version=1,
                asset_count=1,
                risk_summary={},
                cbom_document={"secret_note": "Bearer eyJabc.def.ghi"},
            )
        )

    mock_session.flush.side_effect = IntegrityError("INSERT", {}, Exception("fk violation"))
    with pytest.raises(ConflictError):
        snap_repo.create_snapshot(
            CbomSnapshotModel(
                tenant_id="tenant-a",
                target_id=uuid4(),
                serial_number="urn:uuid:1234",
                snapshot_version=1,
                asset_count=0,
                risk_summary={"total": 0},
                cbom_document={"bomFormat": "CycloneDX", "specVersion": "1.6"},
            )
        )
    mock_session.begin_nested.return_value.rollback.assert_called_once()


def test_crypto_asset_repository_filters_pagination_and_rejects_private_key_assets() -> None:
    mock_session = MagicMock(spec=Session)
    mock_session.scalars.return_value.all.return_value = []
    mock_session.scalar.return_value = 5
    repo = CryptoAssetRepository(mock_session)

    with pytest.raises(ValidationDomainError, match="Unsupported asset_type"):
        repo.create_assets(
            [
                CryptoAssetModel(
                    tenant_id="tenant-a",
                    snapshot_id=uuid4(),
                    asset_type="private_key",
                    source_type="pem",
                    source_location="key.pem",
                    observed_at=datetime.now(UTC),
                    is_inferred=False,
                    raw_algorithm_name="RSA-2048",
                    normalized_algorithm="RSA-2048",
                    primitive_role="other",
                    cryptographic_mode="classical",
                    readiness="quantum_vulnerable",
                    severity="high",
                    rationale="disallowed asset type",
                    evidence_metadata={},
                )
            ]
        )

    with pytest.raises(ValidationDomainError, match="inference_basis"):
        repo.create_assets(
            [
                CryptoAssetModel(
                    tenant_id="tenant-a",
                    snapshot_id=uuid4(),
                    asset_type=CryptoAssetType.LIBRARY.value,
                    source_type="pyproject",
                    source_location="pyproject.toml",
                    observed_at=datetime.now(UTC),
                    is_inferred=True,
                    inference_basis=None,
                    raw_algorithm_name="cryptography",
                    normalized_algorithm="UNKNOWN",
                    primitive_role="other",
                    cryptographic_mode="unknown",
                    readiness="unknown",
                    severity="info",
                    rationale="missing inference basis",
                    evidence_metadata={},
                )
            ]
        )

    snap_id = uuid4()
    repo.list_assets(
        tenant_id="tenant-a",
        snapshot_id=snap_id,
        asset_type=CryptoAssetType.CERTIFICATE,
        readiness=QuantumReadinessStatus.QUANTUM_VULNERABLE,
        severity=RiskSeverity.HIGH,
        cryptographic_mode=CryptographicMode.CLASSICAL,
        limit=25,
        offset=50,
    )
    list_sql = str(
        mock_session.scalars.call_args.args[0].compile(
            dialect=PGDialect(),  # type: ignore[no-untyped-call]
            compile_kwargs={"literal_binds": True},
        )
    )
    assert "crypto_assets.tenant_id = 'tenant-a'" in list_sql
    assert "crypto_assets.asset_type = 'certificate'" in list_sql
    assert "crypto_assets.readiness = 'quantum_vulnerable'" in list_sql
    assert "crypto_assets.severity = 'high'" in list_sql
    assert "crypto_assets.cryptographic_mode = 'classical'" in list_sql
    assert "LIMIT 25" in list_sql
    assert "OFFSET 50" in list_sql

    assert repo.count_assets(tenant_id="tenant-a", snapshot_id=snap_id) == 5


def test_alembic_0003_offline_upgrade_and_downgrade_sql_generation() -> None:
    backend_dir = Path(__file__).resolve().parents[2]
    env = {
        "PATH": "",
        "SYSTEMROOT": "C:\\Windows",
        "QSHIELD_SECRET_KEY": "unit-test-secret-key-with-at-least-32-chars",
        "QSHIELD_DATABASE_URL": "postgresql+psycopg://user:pass@127.0.0.1:5432/qshield_test",
    }
    upgrade = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "20261215_0002:20261215_0003", "--sql"],
        cwd=backend_dir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert upgrade.returncode == 0, upgrade.stderr
    for table in ("discovery_targets", "discovery_jobs", "cbom_snapshots", "crypto_assets"):
        assert f"CREATE TABLE {table}" in upgrade.stdout
    assert "fk_crypto_assets_tenant_snapshot" in upgrade.stdout
    assert "ck_crypto_assets_asset_type_allowed" in upgrade.stdout

    downgrade = subprocess.run(
        [sys.executable, "-m", "alembic", "downgrade", "20261215_0003:20261215_0002", "--sql"],
        cwd=backend_dir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert downgrade.returncode == 0, downgrade.stderr
    for table in ("crypto_assets", "cbom_snapshots", "discovery_jobs", "discovery_targets"):
        assert f"DROP TABLE {table}" in downgrade.stdout


def test_discovery_concurrency_and_idempotency_constraints_and_pg_for_update() -> None:
    configure_mappers()

    jobs_tbl = Base.metadata.tables["discovery_jobs"]
    snapshots_tbl = Base.metadata.tables["cbom_snapshots"]

    job_constraints = {
        constraint.name: tuple(constraint.columns.keys())
        for constraint in jobs_tbl.constraints
        if isinstance(constraint, UniqueConstraint)
    }
    assert job_constraints["uq_discovery_jobs_tenant_target_request_id"] == (
        "tenant_id",
        "target_id",
        "request_id",
    )

    job_indexes = {str(idx.name): idx for idx in jobs_tbl.indexes if idx.name is not None}
    active_idx = job_indexes["uq_discovery_jobs_active_tenant_target"]
    assert active_idx.unique is True
    assert tuple(active_idx.columns.keys()) == ("tenant_id", "target_id")
    assert "status IN ('pending', 'running')" in str(
        active_idx.dialect_options["postgresql"]["where"]
    )

    snapshot_constraints = {
        constraint.name: tuple(constraint.columns.keys())
        for constraint in snapshots_tbl.constraints
        if isinstance(constraint, UniqueConstraint)
    }
    assert snapshot_constraints["uq_cbom_snapshots_tenant_target_version"] == (
        "tenant_id",
        "target_id",
        "snapshot_version",
    )

    pg_dialect = PGDialect()  # type: ignore[no-untyped-call]
    pg_jobs_ddl = str(CreateTable(jobs_tbl).compile(dialect=pg_dialect))
    pg_snapshots_ddl = str(CreateTable(snapshots_tbl).compile(dialect=pg_dialect))
    assert "uq_discovery_jobs_tenant_target_request_id" in pg_jobs_ddl
    assert "uq_cbom_snapshots_tenant_target_version" in pg_snapshots_ddl

    captured_sql: list[str] = []

    class _RecordingSession:
        def scalars(self, stmt: object) -> object:
            captured_sql.append(str(stmt.compile(dialect=pg_dialect)))  # type: ignore[attr-defined]
            result = MagicMock()
            result.first.return_value = None
            return result

    target_repo = DiscoveryTargetRepository(_RecordingSession())  # type: ignore[arg-type]
    assert target_repo.get_by_id_for_update(uuid4(), tenant_id="tenant-lock") is None
    assert len(captured_sql) == 1
    assert "FOR UPDATE" in captured_sql[0]


def test_alembic_0004_offline_upgrade_and_downgrade_sql_generation() -> None:
    backend_dir = Path(__file__).resolve().parents[2]
    env = {
        "PATH": "",
        "SYSTEMROOT": "C:\\Windows",
        "QSHIELD_SECRET_KEY": "unit-test-secret-key-with-at-least-32-chars",
        "QSHIELD_DATABASE_URL": "postgresql+psycopg://user:pass@127.0.0.1:5432/qshield_test",
    }
    upgrade = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "20261215_0003:20261216_0004", "--sql"],
        cwd=backend_dir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert upgrade.returncode == 0, upgrade.stderr
    assert "uq_discovery_jobs_tenant_target_request_id" in upgrade.stdout
    assert "uq_discovery_jobs_active_tenant_target" in upgrade.stdout
    assert "WHERE status IN ('pending', 'running')" in upgrade.stdout
    assert "uq_cbom_snapshots_tenant_target_version" in upgrade.stdout

    downgrade = subprocess.run(
        [sys.executable, "-m", "alembic", "downgrade", "20261216_0004:20261215_0003", "--sql"],
        cwd=backend_dir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert downgrade.returncode == 0, downgrade.stderr
    assert "DROP CONSTRAINT uq_cbom_snapshots_tenant_target_version" in downgrade.stdout
    assert "DROP INDEX uq_discovery_jobs_active_tenant_target" in downgrade.stdout
    assert "DROP CONSTRAINT uq_discovery_jobs_tenant_target_request_id" in downgrade.stdout


def test_alembic_0004_preconditions_fail_safely_without_deleting_duplicates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import importlib.util

    migration_path = (
        Path(__file__).resolve().parents[2]
        / "migrations"
        / "versions"
        / "20261216_0004_discovery_concurrency_idempotency.py"
    )
    spec = importlib.util.spec_from_file_location("mig_0004", migration_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    monkeypatch.setattr(module.context, "is_offline_mode", lambda: False)

    executed_sql: list[str] = []

    class _FakeBind:
        def execute(self, stmt: object) -> object:
            executed_sql.append(str(stmt))
            result = MagicMock()
            result.fetchall.return_value = [("tenant-a", uuid4(), 1)]
            return result

    monkeypatch.setattr(module.op, "get_bind", lambda: _FakeBind())

    with pytest.raises(RuntimeError, match="duplicate"):
        module._verify_migration_preconditions()

    assert executed_sql
    assert all("DELETE" not in sql.upper() and "UPDATE" not in sql.upper() for sql in executed_sql)
