"""Persistence, Alembic 20261217_0009, SHA-256 tamper detection, retention, and service tests."""

from __future__ import annotations

import json
from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.core.errors import ConflictError, NotFoundError, ValidationDomainError
from app.db.base import Base
from app.modules.audit.contracts import AuditEventInput, AuditEventRecord
from app.modules.discovery import DiscoveryService, DiscoveryTargetCreate, DiscoveryTargetType
from app.modules.reporting import (
    CreateExecutiveReportRequest,
    ReportFormat,
    ReportingService,
    ReportType,
)
from app.modules.reporting.models import ExecutiveReportModel
from app.modules.risk_engine import (
    AssetBusinessContextInput,
    AssetCriticalityTier,
    DataSensitivityTier,
    ExternalExposureLevel,
    HndlRiskAssessmentRequest,
    HndlRiskService,
)

_ALL_TABLES = (
    "discovery_targets",
    "discovery_jobs",
    "cbom_snapshots",
    "crypto_assets",
    "hndl_risk_policies",
    "hndl_risk_assessments",
    "hndl_asset_risk_findings",
    "migration_policies",
    "crypto_agility_profiles",
    "migration_plans",
    "migration_plan_versions",
    "migration_decisions",
    "migration_dependencies",
    "migration_blockers",
    "executive_reports",
)


class _RecordingAuditPort:
    def __init__(self) -> None:
        self.events: list[tuple[AuditEventInput, Any]] = []

    def record_event(self, event_input: AuditEventInput, *, context: Any) -> AuditEventRecord:
        self.events.append((event_input, context))
        return AuditEventRecord(
            event_id=uuid4(),
            recorded_at=datetime.now(UTC),
            source_module=event_input.source_module,
            action=event_input.action,
            outcome=event_input.outcome,
            integrity_hash_sha256="0" * 64,
        )


@pytest.fixture
def db_session() -> Generator[Session, None, None]:
    engine = create_engine("sqlite:///:memory:", future=True)

    @event.listens_for(engine, "connect")
    def _configure_sqlite(dbapi_connection: Any, _connection_record: Any) -> None:
        dbapi_connection.isolation_level = None
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()
        dbapi_connection.create_function(
            "btrim", 1, lambda s: s.strip() if isinstance(s, str) else s
        )
        dbapi_connection.create_function("char_length", 1, lambda s: len(s) if s is not None else 0)

    @event.listens_for(engine, "begin")
    def _do_sqlite_begin(conn: Any) -> None:
        conn.exec_driver_sql("BEGIN")

    Base.metadata.create_all(engine, tables=[Base.metadata.tables[name] for name in _ALL_TABLES])
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    session = session_factory()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _seed_tenant_data(db: Session, *, tenant_id: str) -> tuple[UUID, UUID]:
    discovery = DiscoveryService(db)
    target = discovery.register_target(
        tenant_id=tenant_id,
        target_in=DiscoveryTargetCreate(
            name=f"{tenant_id}-edge",
            target_type=DiscoveryTargetType.TLS_CONFIG,
            target_identifier=f"{tenant_id}.internal",
            is_authorized=True,
        ),
        actor_id="seed",
        session=db,
    )
    snap = discovery.discover_offline(
        tenant_id=tenant_id,
        target_id=target.target_id,
        source_kind=DiscoveryTargetType.TLS_CONFIG,
        payload=json.dumps(
            {
                "format": "nginx",
                "server_name": f"{tenant_id}.internal",
                "protocols": ["TLSv1.3"],
                "curves": ["X25519"],
                "ciphers": ["TLS_AES_256_GCM_SHA384"],
            }
        ),
        source_location="nginx.conf",
        actor_id="seed",
        session=db,
    ).snapshot
    risk = HndlRiskService(db).create_assessment(
        tenant_id=tenant_id,
        request=HndlRiskAssessmentRequest(
            snapshot_id=snap.snapshot_id,
            default_context=AssetBusinessContextInput(
                data_sensitivity=DataSensitivityTier.CONFIDENTIAL,
                confidentiality_lifetime_years=10.0,
                asset_criticality=AssetCriticalityTier.HIGH,
                external_exposure=ExternalExposureLevel.PUBLIC_INTERNET,
            ),
            request_id=f"seed-risk-{uuid4()}",
        ),
        actor_id="seed",
    )
    return snap.snapshot_id, risk.assessment_id


def test_alembic_migration_20261217_0009_head_and_chain() -> None:
    backend_dir = Path(__file__).resolve().parents[2]
    cfg = Config(str(backend_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend_dir / "migrations"))
    script = ScriptDirectory.from_config(cfg)
    heads = script.get_heads()
    assert len(heads) == 1
    assert "20261217_0009" in {rev.revision for rev in script.walk_revisions()}
    rev9 = script.get_revision("20261217_0009")
    assert rev9 is not None
    assert rev9.down_revision == "20261217_0008"


def test_database_constraints_and_cross_tenant_fk_rejection(db_session: Session) -> None:
    snap_alpha, _ = _seed_tenant_data(db_session, tenant_id="tenant-alpha")

    # Cross-tenant primary_snapshot_id must be rejected at DB FK layer
    bad_fk = ExecutiveReportModel(
        id=uuid4(),
        tenant_id="tenant-beta",
        title="Cross-tenant Attempt",
        report_type=ReportType.EXECUTIVE_POSTURE.value,
        report_format=ReportFormat.HTML.value,
        status="completed",
        primary_snapshot_id=snap_alpha,
        source_snapshot_ids=[],
        source_assessment_ids=[],
        source_plan_ids=[],
        summary_metrics={},
        content_sha256="a" * 64,
        content_size_bytes=4,
        rendered_content=b"html",
        request_id="bad-fk-1",
    )
    db_session.add(bad_fk)
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()

    # Invalid SHA-256 hex length CHECK constraint rejection
    bad_sha = ExecutiveReportModel(
        id=uuid4(),
        tenant_id="tenant-alpha",
        title="Bad Hash Length",
        report_type=ReportType.EXECUTIVE_POSTURE.value,
        report_format=ReportFormat.HTML.value,
        status="completed",
        source_snapshot_ids=[],
        source_assessment_ids=[],
        source_plan_ids=[],
        summary_metrics={},
        content_sha256="short",
        content_size_bytes=4,
        rendered_content=b"html",
        request_id="bad-sha-1",
    )
    db_session.add(bad_sha)
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()


def test_report_generation_download_tamper_detection_isolation_and_cleanup(
    db_session: Session,
) -> None:
    _seed_tenant_data(db_session, tenant_id="tenant-alpha")
    _seed_tenant_data(db_session, tenant_id="tenant-beta")
    audit = _RecordingAuditPort()
    svc = ReportingService(db_session, audit_port=audit)

    # Generate HTML & PDF reports for tenant-alpha
    html_report = svc.generate_report(
        tenant_id="tenant-alpha",
        request=CreateExecutiveReportRequest(
            title="Alpha HTML Brief",
            report_type=ReportType.EXECUTIVE_POSTURE,
            report_format=ReportFormat.HTML,
            request_id="req-alpha-html",
        ),
        actor_id="exec-1",
    )
    pdf_report = svc.generate_report(
        tenant_id="tenant-alpha",
        request=CreateExecutiveReportRequest(
            title="Alpha PDF Brief",
            report_type=ReportType.HNDL_RISK_BRIEF,
            report_format=ReportFormat.PDF,
            request_id="req-alpha-pdf",
        ),
        actor_id="exec-1",
    )

    assert html_report.integrity_verified is True
    assert pdf_report.integrity_verified is True
    assert pdf_report.content_size_bytes > 1000

    # Duplicate request_id for same tenant fails cleanly with ConflictError
    with pytest.raises(ConflictError):
        svc.generate_report(
            tenant_id="tenant-alpha",
            request=CreateExecutiveReportRequest(
                title="Duplicate",
                report_type=ReportType.EXECUTIVE_POSTURE,
                report_format=ReportFormat.HTML,
                request_id="req-alpha-html",
            ),
            actor_id="exec-1",
        )

    # Tenant isolation
    assert svc.count_reports(tenant_id="tenant-alpha") == 2
    assert svc.count_reports(tenant_id="tenant-beta") == 0
    with pytest.raises(NotFoundError):
        svc.get_report(report_id=html_report.report_id, tenant_id="tenant-beta")
    with pytest.raises(NotFoundError):
        svc.download_report(report_id=pdf_report.report_id, tenant_id="tenant-beta")

    # Verified download succeeds & records audit event
    downloaded = svc.download_report(
        report_id=pdf_report.report_id, tenant_id="tenant-alpha", actor_id="auditor"
    )
    assert downloaded.content_bytes.startswith(b"%PDF-")
    assert downloaded.media_type == "application/pdf"
    actions = [ev.action for ev, _ in audit.events]
    assert "executive_report_generated" in actions
    assert "executive_report_downloaded" in actions

    # Tamper detection: corrupt persisted bytes without altering SHA-256
    row = db_session.get(ExecutiveReportModel, html_report.report_id)
    assert row is not None
    row.rendered_content = b"<html>tampered</html>"
    db_session.commit()

    tampered_summary = svc.get_report(report_id=html_report.report_id, tenant_id="tenant-alpha")
    assert tampered_summary.integrity_verified is False
    with pytest.raises(ConflictError, match="SHA-256"):
        svc.download_report(report_id=html_report.report_id, tenant_id="tenant-alpha")

    # Retention expiry & tenant-scoped cleanup
    beta_expired = svc.generate_report(
        tenant_id="tenant-beta",
        request=CreateExecutiveReportRequest(
            title="Beta Expired",
            report_type=ReportType.EXECUTIVE_POSTURE,
            report_format=ReportFormat.HTML,
            request_id="req-beta-exp",
        ),
        actor_id="beta-exec",
    )
    row_alpha = db_session.get(ExecutiveReportModel, html_report.report_id)
    row_beta = db_session.get(ExecutiveReportModel, beta_expired.report_id)
    assert row_alpha is not None and row_beta is not None
    past = datetime.now(UTC) - timedelta(days=2)
    row_alpha.retention_expires_at = past
    row_beta.retention_expires_at = past
    db_session.commit()

    with pytest.raises(NotFoundError, match="retention expiry"):
        svc.download_report(report_id=html_report.report_id, tenant_id="tenant-alpha")

    cleanup_alpha = svc.cleanup_expired_reports(tenant_id="tenant-alpha", actor_id="admin")
    assert cleanup_alpha.deleted_count == 1
    assert svc.count_reports(tenant_id="tenant-alpha") == 1
    # Beta's expired row was untouched by alpha's cleanup
    assert svc.count_reports(tenant_id="tenant-beta") == 1


def test_trends_endpoint_bounds_and_chronological_order(db_session: Session) -> None:
    _seed_tenant_data(db_session, tenant_id="tenant-trends")
    svc = ReportingService(db_session)
    trends = svc.get_dashboard_trends(tenant_id="tenant-trends", days=30, limit=50, offset=0)
    assert trends.total_points == 1
    assert trends.points[0].point_type == "hndl_assessment"

    now = datetime.now(UTC)
    with pytest.raises(ValidationDomainError):
        svc.get_dashboard_trends(
            tenant_id="tenant-trends",
            start_date=now,
            end_date=now - timedelta(days=1),
        )
    with pytest.raises(ValidationDomainError):
        svc.get_dashboard_trends(tenant_id="tenant-trends", days=500)
