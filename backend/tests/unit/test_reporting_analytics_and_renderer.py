"""Unit tests for Reporting telemetry, partial outages, HTML/PDF rendering & security."""

from __future__ import annotations

import json
from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.core.errors import ValidationDomainError
from app.db.base import Base
from app.domain.types import RiskSeverity
from app.modules.discovery import (
    DiscoveryService,
    DiscoveryTargetCreate,
    DiscoveryTargetType,
)
from app.modules.migration_engine import (
    CreateMigrationPlanRequest,
    MigrationPlanningService,
)
from app.modules.reporting import (
    MAX_REPORT_BYTES,
    AssetAnalyticsResponse,
    DashboardSummaryResponse,
    DataAvailabilityStatus,
    ExecutiveReportRenderer,
    MetricDefinition,
    MigrationAnalyticsResponse,
    ReportFormat,
    ReportingService,
    ReportType,
    RiskAnalyticsResponse,
)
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


def _seed_snapshot(
    db: Session,
    *,
    tenant_id: str,
    target_id: UUID,
    curves: list[str],
    ciphers: list[str],
) -> UUID:
    payload = {
        "format": "nginx",
        "server_name": "edge.internal",
        "protocols": ["TLSv1.3"],
        "curves": curves,
        "ciphers": ciphers,
    }
    result = DiscoveryService(db).discover_offline(
        tenant_id=tenant_id,
        target_id=target_id,
        source_kind=DiscoveryTargetType.TLS_CONFIG,
        payload=json.dumps(payload),
        source_location="edge/nginx.conf",
        actor_id="seed",
        session=db,
    )
    return result.snapshot.snapshot_id


def test_empty_tenant_dashboard_reports_explicit_empty_status(db_session: Session) -> None:
    svc = ReportingService(db_session)
    summary = svc.get_dashboard_summary(tenant_id="tenant-empty")
    assert summary.data_status == DataAvailabilityStatus.EMPTY
    assert summary.total_discovered_assets == 0
    assert summary.unique_targets_count == 0
    assert summary.active_snapshots_count == 0
    assert summary.migration_completion_percent is None
    assert summary.assessment_coverage_percent is None
    assert summary.evidence_completeness_percent is None
    assert len(summary.metric_definitions) >= 5
    assert summary.module_availability["discovery"] == DataAvailabilityStatus.EMPTY


def test_latest_snapshot_and_assessment_deduplication_prevents_double_counting(
    db_session: Session,
) -> None:
    tenant = "tenant-dedup"
    discovery = DiscoveryService(db_session)
    target = discovery.register_target(
        tenant_id=tenant,
        target_in=DiscoveryTargetCreate(
            name="gw-prod",
            target_type=DiscoveryTargetType.TLS_CONFIG,
            target_identifier="gw.prod.internal",
            is_authorized=True,
        ),
        actor_id="admin",
        session=db_session,
    )

    # Snapshot v1 (classical X25519 + AES-256-GCM) and its superseded HNDL assessment
    snap_v1 = _seed_snapshot(
        db_session,
        tenant_id=tenant,
        target_id=target.target_id,
        curves=["X25519"],
        ciphers=["TLS_AES_256_GCM_SHA384"],
    )
    risk_svc = HndlRiskService(db_session)
    ctx = AssetBusinessContextInput(
        data_sensitivity=DataSensitivityTier.CRITICAL_REGULATED,
        confidentiality_lifetime_years=15.0,
        asset_criticality=AssetCriticalityTier.CRITICAL,
        external_exposure=ExternalExposureLevel.PUBLIC_INTERNET,
    )
    risk_svc.create_assessment(
        tenant_id=tenant,
        request=HndlRiskAssessmentRequest(
            snapshot_id=snap_v1, default_context=ctx, request_id="r-v1"
        ),
        actor_id="risk-user",
    )

    # Snapshot v2 (migrated to hybrid X25519MLKEM768 + AES-256-GCM)
    snap_v2 = _seed_snapshot(
        db_session,
        tenant_id=tenant,
        target_id=target.target_id,
        curves=["X25519MLKEM768"],
        ciphers=["TLS_AES_256_GCM_SHA384"],
    )
    # Two assessments on snap_v2; only the newest completed assessment should count
    risk_svc.create_assessment(
        tenant_id=tenant,
        request=HndlRiskAssessmentRequest(
            snapshot_id=snap_v2, default_context=ctx, request_id="r-v2-old"
        ),
        actor_id="risk-user",
    )
    risk_svc.create_assessment(
        tenant_id=tenant,
        request=HndlRiskAssessmentRequest(
            snapshot_id=snap_v2, default_context=ctx, request_id="r-v2-new"
        ),
        actor_id="risk-user",
    )

    # Migration plan pinned to stale snap_v1 should be counted as stale
    MigrationPlanningService(db_session).create_plan(
        tenant_id=tenant,
        request=CreateMigrationPlanRequest(
            plan_name="legacy-gw-plan",
            snapshot_id=snap_v1,
            request_id="mig-stale-1",
        ),
        actor_id="planner",
    )

    svc = ReportingService(db_session)
    summary = svc.get_dashboard_summary(tenant_id=tenant)

    assert summary.data_status == DataAvailabilityStatus.OK
    assert summary.unique_targets_count == 1
    assert summary.active_snapshots_count == 1
    # Must reflect ONLY snap_v2 assets (no double counting with snap_v1)
    assert summary.total_discovered_assets > 0
    assets = discovery.list_assets(tenant_id=tenant, snapshot_id=snap_v2, limit=200, offset=0)
    assert summary.total_discovered_assets == len(assets)
    # Two superseded HNDL assessments (r-v1 on stale snap_v1, r-v2-old on snap_v2)
    assert summary.stale_assessments_count == 2
    assert summary.stale_plans_count == 1
    assert summary.assessment_coverage_percent == 100.0
    assert any("excluded from active KPIs" in w for w in summary.data_warnings)

    risk_analytics = svc.get_risk_analytics(tenant_id=tenant)
    assert risk_analytics.total_assessments_evaluated == 1
    assert risk_analytics.stale_assessments_count == 2


def test_partial_module_failure_degrades_gracefully_without_crashing(
    db_session: Session,
) -> None:
    tenant = "tenant-partial"
    discovery = DiscoveryService(db_session)
    target = discovery.register_target(
        tenant_id=tenant,
        target_in=DiscoveryTargetCreate(
            name="edge-1",
            target_type=DiscoveryTargetType.TLS_CONFIG,
            target_identifier="edge1.internal",
            is_authorized=True,
        ),
        actor_id="admin",
        session=db_session,
    )
    _seed_snapshot(
        db_session,
        tenant_id=tenant,
        target_id=target.target_id,
        curves=["X25519"],
        ciphers=["TLS_AES_256_GCM_SHA384"],
    )

    class FailingRiskService:
        def list_assessments(self, **_kwargs: Any) -> list[Any]:
            raise RuntimeError("simulated upstream outage")

    svc = ReportingService(db_session, risk_service=FailingRiskService())  # type: ignore[arg-type]
    summary = svc.get_dashboard_summary(tenant_id=tenant)

    assert summary.data_status == DataAvailabilityStatus.PARTIAL
    assert summary.module_availability["discovery"] == DataAvailabilityStatus.OK
    assert summary.module_availability["risk_engine"] == DataAvailabilityStatus.UNAVAILABLE
    assert summary.total_discovered_assets > 0
    assert summary.assessment_coverage_percent is None or summary.assessment_coverage_percent == 0.0
    assert any("HNDL Risk Engine" in w for w in summary.data_warnings)


def _sample_analytics_for_renderer(
    *, title_override: str | None = None, finding_location: str = "edge.example.com:443"
) -> tuple[
    DashboardSummaryResponse,
    AssetAnalyticsResponse,
    RiskAnalyticsResponse,
    MigrationAnalyticsResponse,
]:
    now = datetime.now(UTC)
    snap_id = uuid4()
    assess_id = uuid4()
    plan_id = uuid4()
    summary = DashboardSummaryResponse(
        tenant_id="tenant-render",
        generated_at=now,
        data_status=DataAvailabilityStatus.OK,
        module_availability={
            "discovery": DataAvailabilityStatus.OK,
            "crypto_engine": DataAvailabilityStatus.OK,
            "risk_engine": DataAvailabilityStatus.OK,
            "migration_engine": DataAvailabilityStatus.OK,
        },
        data_warnings=(title_override or "No critical gaps.",),
        total_discovered_assets=10,
        unique_targets_count=2,
        active_snapshots_count=2,
        classical_count=7,
        pqc_count=2,
        hybrid_count=1,
        unknown_count=0,
        quantum_vulnerable_count=7,
        hndl_severity_distribution={"critical": 2, "high": 5, "medium": 3, "low": 0, "info": 0},
        critical_high_findings_count=7,
        migration_plans_by_status={"approved": 1},
        migration_completion_percent=30.0,
        open_blockers_count=1,
        unresolved_dependencies_count=0,
        provider_readiness_verified_count=5,
        provider_readiness_unverified_count=3,
        provider_capability_gaps_count=2,
        assessment_coverage_percent=100.0,
        evidence_completeness_percent=90.0,
        stale_assessments_count=0,
        stale_plans_count=0,
        incomplete_evidence_assets_count=1,
        metric_definitions=(
            MetricDefinition(
                metric_key="total_discovered_assets",
                definition="Latest snapshots only",
                authoritative_source="discovery",
            ),
        ),
    )
    assets = AssetAnalyticsResponse(
        tenant_id="tenant-render",
        generated_at=now,
        data_status=DataAvailabilityStatus.OK,
        total_unique_assets=10,
        by_cryptographic_mode={"classical": 7, "post_quantum": 2, "hybrid": 1, "unknown": 0},
        by_readiness={"quantum_vulnerable": 7, "quantum_safe": 2, "hybrid_transition": 1},
        by_asset_type={"algorithm": 10},
        by_source_type={"tls_config": 10},
        top_algorithms=(
            {
                "normalized_algorithm": "RSA-2048",
                "cryptographic_mode": "classical",
                "readiness": "quantum_vulnerable",
                "count": 7,
            },
        ),
        high_priority_assets=(),
        total_high_priority_assets=0,
        limit=50,
        offset=0,
    )
    from app.modules.reporting.contracts import CriticalRiskFindingView, MigrationPlanStatusItem

    risk = RiskAnalyticsResponse(
        tenant_id="tenant-render",
        generated_at=now,
        data_status=DataAvailabilityStatus.OK,
        total_assessments_evaluated=1,
        total_findings=10,
        stale_assessments_count=0,
        incomplete_evidence_findings_count=1,
        by_severity={"critical": 2, "high": 5, "medium": 3, "low": 0, "info": 0},
        by_exposure_category={"high_hndl_exposure": 7},
        by_confidence_level={"high": 9, "low": 1},
        by_asset_criticality={"critical": 7, "medium": 3},
        by_algorithm_category={"classical": 7, "post_quantum": 3},
        critical_findings=(
            CriticalRiskFindingView(
                finding_id=uuid4(),
                assessment_id=assess_id,
                snapshot_id=snap_id,
                asset_id=uuid4(),
                normalized_algorithm="X25519",
                source_location=finding_location,
                overall_severity=RiskSeverity.CRITICAL,
                confidence_level="high",
                exposure_category="high_hndl_exposure",
                migration_urgency_score=91.5,
                hndl_data_exposure_score=88.0,
                data_sensitivity="critical_regulated",
                asset_criticality="critical",
            ),
        ),
        total_critical_findings=1,
        limit=50,
        offset=0,
    )
    migration = MigrationAnalyticsResponse(
        tenant_id="tenant-render",
        generated_at=now,
        data_status=DataAvailabilityStatus.OK,
        total_plans=1,
        stale_plans_count=0,
        migration_completion_percent=30.0,
        plans_by_status={"approved": 1},
        plans_by_stage={"discover_and_inventory": 1},
        decisions_by_type={"migrate_to_pqc": 7, "retain_with_justification": 3},
        open_blockers_total=0,
        open_blockers_by_severity={},
        open_blockers_by_category={},
        unresolved_dependencies_total=0,
        cycles_detected_plans=0,
        ambiguous_dependency_plans=0,
        provider_verified_decisions=5,
        provider_unverified_decisions=3,
        provider_failed_decisions=2,
        plans=(
            MigrationPlanStatusItem(
                plan_id=plan_id,
                plan_name="Core PQC Roadmap",
                snapshot_id=snap_id,
                current_version=1,
                status="approved",
                current_stage="discover_and_inventory",
                reassessment_required=False,
                total_assets_in_scope=10,
                blocker_count=0,
                updated_at=now,
            ),
        ),
        open_blockers=(),
        limit=50,
        offset=0,
    )
    return summary, assets, risk, migration


def test_renderer_html_escapes_xss_blocks_secrets_and_renders_pdf() -> None:
    renderer = ExecutiveReportRenderer()
    summary, assets, risk, migration = _sample_analytics_for_renderer(
        finding_location="<script>alert('xss')</script>/nginx.conf"
    )
    report_id = uuid4()
    now = datetime.now(UTC)

    html_bytes, html_sha = renderer.render(
        report_id=report_id,
        title="Q4 Board <img src=x onerror=alert(1)> Posture",
        report_type=ReportType.EXECUTIVE_POSTURE,
        report_format=ReportFormat.HTML,
        generated_at=now,
        period_start=now - timedelta(days=30),
        period_end=now,
        summary=summary,
        asset_analytics=assets,
        risk_analytics=risk,
        migration_analytics=migration,
        source_snapshot_ids=(uuid4(),),
        source_assessment_ids=(uuid4(),),
        source_plan_ids=(uuid4(),),
    )
    html_text = html_bytes.decode("utf-8")
    assert html_text.startswith("<!DOCTYPE html>")
    assert "<script>" not in html_text
    assert "<img " not in html_text
    assert "&lt;script&gt;alert(&#x27;xss&#x27;)&lt;/script&gt;" in html_text
    assert renderer.verify_integrity(content_bytes=html_bytes, expected_sha256=html_sha)
    assert not renderer.verify_integrity(
        content_bytes=html_bytes + b"tamper", expected_sha256=html_sha
    )

    pdf_bytes, pdf_sha = renderer.render(
        report_id=report_id,
        title="Q4 Board Executive Posture — Clean",
        report_type=ReportType.PQC_MIGRATION_STATUS,
        report_format=ReportFormat.PDF,
        generated_at=now,
        period_start=None,
        period_end=None,
        summary=summary,
        asset_analytics=assets,
        risk_analytics=risk,
        migration_analytics=migration,
        source_snapshot_ids=(uuid4(),),
        source_assessment_ids=(uuid4(),),
        source_plan_ids=(uuid4(),),
    )
    assert pdf_bytes.startswith(b"%PDF-")
    assert 1000 < len(pdf_bytes) <= MAX_REPORT_BYTES
    assert renderer.verify_integrity(content_bytes=pdf_bytes, expected_sha256=pdf_sha)

    # Secret pattern rejection in rendered fields
    summary_secret, assets2, risk2, migration2 = _sample_analytics_for_renderer(
        finding_location="-----BEGIN RSA PRIVATE KEY-----"
    )
    with pytest.raises(ValidationDomainError):
        renderer.render(
            report_id=report_id,
            title="Secret Leak Attempt",
            report_type=ReportType.HNDL_RISK_BRIEF,
            report_format=ReportFormat.HTML,
            generated_at=now,
            period_start=None,
            period_end=None,
            summary=summary_secret,
            asset_analytics=assets2,
            risk_analytics=risk2,
            migration_analytics=migration2,
            source_snapshot_ids=(),
            source_assessment_ids=(),
            source_plan_ids=(),
        )
