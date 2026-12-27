"""Cross-module analytics aggregation and verified executive reporting service."""

from __future__ import annotations

import logging
import uuid
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import ConflictError, NotFoundError, ValidationDomainError
from app.core.logging import request_id_var
from app.core.sanitization import (
    validate_identifier,
    validate_optional_identifier,
    validate_pagination,
    validate_tenant_id,
)
from app.domain.types import (
    CorrelationContext,
    CryptographicMode,
    ModuleName,
    QuantumReadinessStatus,
    RiskSeverity,
)
from app.modules.administration import AdministrationService, GovernancePostureSummary
from app.modules.audit.contracts import AuditEventInput, AuditPort
from app.modules.communications import (
    CommunicationsPostureSummary,
    read_communications_posture_summary,
)
from app.modules.discovery import (
    CbomSnapshotMetadata,
    DiscoveredAsset,
    DiscoveryService,
)
from app.modules.migration_engine import (
    MigrationAssetDecision,
    MigrationBlockerRecord,
    MigrationDecisionType,
    MigrationPlanningService,
    MigrationPlanRecord,
    MigrationPlanStatus,
    MigrationStage,
)
from app.modules.reporting.contracts import (
    MAX_REPORT_TREND_DAYS,
    MAX_REPORTING_SNAPSHOT_ASSETS,
    AssetAnalyticsResponse,
    CreateExecutiveReportRequest,
    CriticalRiskFindingView,
    DashboardSummaryResponse,
    DashboardTrendsResponse,
    DataAvailabilityStatus,
    ExecutiveReportDownload,
    ExecutiveReportSummary,
    HighPriorityAssetView,
    HistoricalTrendPoint,
    MetricDefinition,
    MigrationAnalyticsResponse,
    MigrationPlanStatusItem,
    OpenBlockerSummaryView,
    ReportCleanupResult,
    ReportFormat,
    ReportStatus,
    ReportType,
    RiskAnalyticsResponse,
)
from app.modules.reporting.models import ExecutiveReportModel
from app.modules.reporting.renderer import ExecutiveReportRenderer
from app.modules.reporting.repository import ExecutiveReportRepository
from app.modules.risk_engine import (
    ConfidenceLevel,
    HndlAssessmentStatus,
    HndlAssetFinding,
    HndlDimensionName,
    HndlExposureCategory,
    HndlRiskAssessment,
    HndlRiskService,
)
from app.modules.vault import VaultPostureSummary, read_vault_posture_summary

logger = logging.getLogger(__name__)
_INTERNAL_PAGE_SIZE = 200

_METRIC_DEFINITIONS: tuple[MetricDefinition, ...] = (
    MetricDefinition(
        metric_key="total_discovered_assets",
        definition="Unique cryptographic assets across the latest CBOM snapshot per active target.",
        authoritative_source="discovery.CbomSnapshot & discovery.DiscoveredAsset",
    ),
    MetricDefinition(
        metric_key="quantum_vulnerable_count",
        definition="Assets classified QUANTUM_VULNERABLE by Crypto Engine during normalization.",
        authoritative_source="crypto_engine via discovery.DiscoveredAsset.readiness",
    ),
    MetricDefinition(
        metric_key="hndl_severity_distribution",
        definition="HNDL risk counts from the latest completed assessment per active snapshot.",
        authoritative_source="risk_engine.HndlRiskAssessment & HndlAssetFinding",
    ),
    MetricDefinition(
        metric_key="migration_completion_percent",
        definition=(
            "Percentage of evaluated plan assets whose target stage is completed/retained safely "
            "or inside completed plans; null when zero migration plan assets exist."
        ),
        authoritative_source="migration_engine.MigrationPlanRecord & MigrationAssetDecision",
    ),
    MetricDefinition(
        metric_key="evidence_completeness_percent",
        definition=(
            "Percentage of active assets without missing/conflicting HNDL evidence or UNKNOWN "
            "readiness; null when zero assets exist."
        ),
        authoritative_source="discovery.DiscoveredAsset & risk_engine.HndlAssetFinding",
    ),
)


@dataclass
class _CollectedTelemetry:
    active_targets_count: int
    active_snapshots: list[CbomSnapshotMetadata]
    all_snapshots: list[CbomSnapshotMetadata]
    stale_snapshot_ids: set[UUID]
    unique_assets: list[DiscoveredAsset]
    latest_assessments: list[HndlRiskAssessment]
    all_assessments: list[HndlRiskAssessment]
    stale_assessment_ids: set[UUID]
    latest_findings: list[HndlAssetFinding]
    plans: list[MigrationPlanRecord]
    stale_plan_ids: set[UUID]
    latest_plan_decisions: dict[UUID, list[MigrationAssetDecision]]
    latest_plan_blockers: dict[UUID, list[MigrationBlockerRecord]]
    plan_unresolved_edges: int
    plan_cycles_count: int
    plan_ambiguous_count: int
    module_availability: dict[str, DataAvailabilityStatus]
    warnings: list[str]
    vault_summary: VaultPostureSummary | None = None
    communications_summary: CommunicationsPostureSummary | None = None
    governance_summary: GovernancePostureSummary | None = None


class ReportingService:
    """Orchestrates tenant-scoped analytics dashboards and verified HTML/PDF reports."""

    def __init__(
        self,
        session: Session | None = None,
        *,
        discovery_service: DiscoveryService | None = None,
        risk_service: HndlRiskService | None = None,
        migration_service: MigrationPlanningService | None = None,
        audit_port: AuditPort | None = None,
        renderer: ExecutiveReportRenderer | None = None,
    ) -> None:
        self._session = session
        self._discovery = discovery_service if discovery_service is not None else DiscoveryService()
        self._risk = (
            risk_service
            if risk_service is not None
            else HndlRiskService(discovery_service=self._discovery)
        )
        self._migration = (
            migration_service
            if migration_service is not None
            else MigrationPlanningService(
                discovery_service=self._discovery, risk_service=self._risk
            )
        )
        self._audit_port = audit_port
        self._renderer = renderer if renderer is not None else ExecutiveReportRenderer()

    def _require_session(self, session: Session | None) -> Session:
        resolved = session if session is not None else self._session
        if resolved is None:
            raise ValidationDomainError("ReportingService requires an active SQLAlchemy Session.")
        return resolved

    def _resolve_req_id(self, explicit: str | None) -> str:
        raw_ctx = request_id_var.get("-")
        candidate = explicit or (raw_ctx if raw_ctx != "-" else str(uuid.uuid4()))
        return validate_identifier(candidate, field_name="request_id", max_length=64)

    def _emit_audit_event(
        self,
        *,
        action: str,
        resource_type: str,
        resource_id: str,
        outcome: str,
        tenant_id: str,
        actor_id: str | None,
        request_id: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        safe_meta = dict(metadata or {})
        safe_meta["tenant_id"] = tenant_id
        logger.info(
            action,
            extra={
                "extra_fields": {
                    "event": action,
                    "source_module": ModuleName.REPORTING.value,
                    "tenant_id": tenant_id,
                    "actor_id": actor_id,
                    "resource_type": resource_type,
                    "resource_id": resource_id,
                    "outcome": outcome,
                    "request_id": request_id,
                    **safe_meta,
                }
            },
        )
        if self._audit_port is not None:
            self._audit_port.record_event(
                AuditEventInput(
                    source_module=ModuleName.REPORTING,
                    action=action,
                    resource_type=resource_type,
                    resource_id=resource_id[:128],
                    outcome=outcome,
                    metadata=safe_meta,
                ),
                context=CorrelationContext(request_id=request_id, actor_id=actor_id),
            )

    # ------------------------------------------------------------------
    # Dashboard & Cross-Module Analytics
    # ------------------------------------------------------------------

    def get_dashboard_summary(
        self,
        *,
        tenant_id: str,
        context: CorrelationContext | None = None,
        session: Session | None = None,
    ) -> DashboardSummaryResponse:
        del context
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        telemetry = self._collect_telemetry(db=db, tenant_id=scoped_tenant)
        return self._compute_dashboard_summary(tenant_id=scoped_tenant, telemetry=telemetry)

    def get_asset_analytics(
        self,
        *,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
        session: Session | None = None,
    ) -> AssetAnalyticsResponse:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        telemetry = self._collect_telemetry(db=db, tenant_id=scoped_tenant)
        return self._compute_asset_analytics(
            tenant_id=scoped_tenant, telemetry=telemetry, limit=limit, offset=offset
        )

    def get_risk_analytics(
        self,
        *,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
        session: Session | None = None,
    ) -> RiskAnalyticsResponse:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        telemetry = self._collect_telemetry(db=db, tenant_id=scoped_tenant)
        return self._compute_risk_analytics(
            tenant_id=scoped_tenant, telemetry=telemetry, limit=limit, offset=offset
        )

    def get_migration_analytics(
        self,
        *,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
        session: Session | None = None,
    ) -> MigrationAnalyticsResponse:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        telemetry = self._collect_telemetry(db=db, tenant_id=scoped_tenant)
        return self._compute_migration_analytics(
            tenant_id=scoped_tenant, telemetry=telemetry, limit=limit, offset=offset
        )

    def get_dashboard_trends(
        self,
        *,
        tenant_id: str,
        days: int = 90,
        start_date: datetime | None = None,
        end_date: datetime | None = None,
        limit: int = 50,
        offset: int = 0,
        session: Session | None = None,
    ) -> DashboardTrendsResponse:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        if days < 1 or days > MAX_REPORT_TREND_DAYS:
            raise ValidationDomainError(f"days must be between 1 and {MAX_REPORT_TREND_DAYS}.")

        now = datetime.now(UTC)
        resolved_end = end_date if end_date is not None else now
        resolved_start = (
            start_date if start_date is not None else resolved_end - timedelta(days=days)
        )
        if resolved_end < resolved_start:
            raise ValidationDomainError("end_date must be >= start_date.")
        if (resolved_end - resolved_start) > timedelta(days=MAX_REPORT_TREND_DAYS + 1):
            raise ValidationDomainError(
                f"Trend date range cannot exceed {MAX_REPORT_TREND_DAYS} days."
            )

        telemetry = self._collect_telemetry(db=db, tenant_id=scoped_tenant, include_details=False)
        points: list[HistoricalTrendPoint] = []

        for assess in telemetry.all_assessments:
            ts = _ensure_utc(assess.created_at)
            if resolved_start <= ts <= resolved_end:
                sev = assess.risk_summary.get("severity_counts") or {}
                crit_high = int(sev.get(RiskSeverity.CRITICAL.value, 0)) + int(
                    sev.get(RiskSeverity.HIGH.value, 0)
                )
                avg_dims = assess.summary_dimensions.get("averages") or {}
                urgency_raw = avg_dims.get(HndlDimensionName.MIGRATION_URGENCY.value)
                avg_urgency = round(float(urgency_raw), 2) if urgency_raw is not None else None
                points.append(
                    HistoricalTrendPoint(
                        recorded_at=ts,
                        point_type="hndl_assessment",
                        reference_id=assess.assessment_id,
                        label=f"HNDL ({assess.policy_name} v{assess.policy_version})",
                        total_assets=assess.assessed_asset_count,
                        critical_high_count=crit_high,
                        quantum_vulnerable_count=crit_high,
                        average_urgency_score=avg_urgency,
                    )
                )

        for plan in telemetry.plans:
            ts = _ensure_utc(plan.updated_at)
            if resolved_start <= ts <= resolved_end:
                completion = self._plan_completion_pct(plan)
                points.append(
                    HistoricalTrendPoint(
                        recorded_at=ts,
                        point_type="migration_plan_version",
                        reference_id=plan.plan_id,
                        label=f"{plan.plan_name} (v{plan.current_version}, {plan.status})",
                        total_assets=plan.total_assets_in_scope,
                        critical_high_count=plan.blocker_count,
                        quantum_vulnerable_count=int(
                            plan.decision_counts.get(MigrationDecisionType.MIGRATE_TO_PQC.value, 0)
                            + plan.decision_counts.get(
                                MigrationDecisionType.HYBRID_TRANSITION.value, 0
                            )
                        ),
                        migration_completion_percent=completion,
                    )
                )

        points.sort(key=lambda p: (p.recorded_at, str(p.reference_id)))
        total_points = len(points)
        paged = tuple(points[offset : offset + limit])
        data_status = self._resolve_overall_status(
            telemetry=telemetry, has_data=bool(telemetry.all_assessments or telemetry.plans)
        )
        return DashboardTrendsResponse(
            tenant_id=scoped_tenant,
            generated_at=now,
            data_status=data_status,
            data_warnings=tuple(telemetry.warnings),
            start_date=resolved_start,
            end_date=resolved_end,
            points=paged,
            total_points=total_points,
            limit=limit,
            offset=offset,
        )

    # ------------------------------------------------------------------
    # Executive Report Generation, History, Download & Retention
    # ------------------------------------------------------------------

    def generate_report(
        self,
        *,
        tenant_id: str,
        request: CreateExecutiveReportRequest,
        actor_id: str | None = None,
        session: Session | None = None,
    ) -> ExecutiveReportSummary:
        """Generate, hash, persist, and audit an immutable HTML or PDF executive report."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_optional_identifier(actor_id, field_name="actor_id", max_length=128)
        corr_req = self._resolve_req_id(request.request_id)
        repo = ExecutiveReportRepository(db)

        if request.request_id is not None and (
            repo.get_by_request_id(corr_req, tenant_id=scoped_tenant) is not None
        ):
            raise ConflictError(
                f"Executive report with request_id '{corr_req}' already exists for tenant."
            )

        now = datetime.now(UTC)
        telemetry = self._collect_telemetry(db=db, tenant_id=scoped_tenant)
        summary = self._compute_dashboard_summary(tenant_id=scoped_tenant, telemetry=telemetry)
        asset_analytics = self._compute_asset_analytics(
            tenant_id=scoped_tenant, telemetry=telemetry, limit=100, offset=0
        )
        risk_analytics = self._compute_risk_analytics(
            tenant_id=scoped_tenant, telemetry=telemetry, limit=100, offset=0
        )
        migration_analytics = self._compute_migration_analytics(
            tenant_id=scoped_tenant, telemetry=telemetry, limit=100, offset=0
        )

        report_id = uuid.uuid4()
        snap_ids = tuple(s.snapshot_id for s in telemetry.active_snapshots)
        assess_ids = tuple(a.assessment_id for a in telemetry.latest_assessments)
        plan_ids = tuple(p.plan_id for p in telemetry.plans)

        content_bytes, sha256_hex = self._renderer.render(
            report_id=report_id,
            title=request.title,
            report_type=request.report_type,
            report_format=request.report_format,
            generated_at=now,
            period_start=request.reporting_period_start,
            period_end=request.reporting_period_end,
            summary=summary,
            asset_analytics=asset_analytics,
            risk_analytics=risk_analytics,
            migration_analytics=migration_analytics,
            source_snapshot_ids=snap_ids,
            source_assessment_ids=assess_ids,
            source_plan_ids=plan_ids,
        )

        retention_exp = now + timedelta(days=request.retention_days)
        summary_metrics = {
            "data_status": summary.data_status.value,
            "total_discovered_assets": summary.total_discovered_assets,
            "quantum_vulnerable_count": summary.quantum_vulnerable_count,
            "critical_high_findings_count": summary.critical_high_findings_count,
            "migration_completion_percent": summary.migration_completion_percent,
            "open_blockers_count": summary.open_blockers_count,
            "stale_assessments_count": summary.stale_assessments_count,
            "stale_plans_count": summary.stale_plans_count,
            "vault_active_files": (
                summary.vault_summary.active_files if summary.vault_summary is not None else None
            ),
            "communications_active_sessions": (
                summary.communications_summary.active_sessions
                if summary.communications_summary is not None
                else None
            ),
            "pending_governance_approvals": (
                summary.governance_summary.pending_approvals_count
                if summary.governance_summary is not None
                else None
            ),
        }

        row = ExecutiveReportModel(
            id=report_id,
            tenant_id=scoped_tenant,
            title=request.title,
            report_type=request.report_type.value,
            report_format=request.report_format.value,
            status=ReportStatus.COMPLETED.value,
            reporting_period_start=request.reporting_period_start,
            reporting_period_end=request.reporting_period_end,
            primary_snapshot_id=snap_ids[0] if snap_ids else None,
            primary_assessment_id=assess_ids[0] if assess_ids else None,
            primary_plan_id=plan_ids[0] if plan_ids else None,
            source_snapshot_ids=[str(x) for x in snap_ids],
            source_assessment_ids=[str(x) for x in assess_ids],
            source_plan_ids=[str(x) for x in plan_ids],
            summary_metrics=summary_metrics,
            content_sha256=sha256_hex,
            content_size_bytes=len(content_bytes),
            rendered_content=content_bytes,
            retention_expires_at=retention_exp,
            request_id=corr_req,
            created_by_actor_id=clean_actor,
        )

        try:
            persisted = repo.create_report(row)
            self._emit_audit_event(
                action="executive_report_generated",
                resource_type="executive_report",
                resource_id=str(persisted.id),
                outcome="success",
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                request_id=corr_req,
                metadata={
                    "report_type": persisted.report_type,
                    "report_format": persisted.report_format,
                    "content_sha256": persisted.content_sha256,
                    "content_size_bytes": persisted.content_size_bytes,
                },
            )
            db.commit()
            db.refresh(persisted)
        except IntegrityError as exc:
            db.rollback()
            raise ConflictError(
                "Executive report creation conflicted with tenant constraints."
            ) from exc
        except Exception:
            db.rollback()
            raise
        return self._to_report_summary(persisted)

    def get_report(
        self, *, report_id: UUID, tenant_id: str, session: Session | None = None
    ) -> ExecutiveReportSummary:
        db = self._require_session(session)
        row = ExecutiveReportRepository(db).get_by_id(report_id, tenant_id=tenant_id)
        if row is None:
            raise NotFoundError(f"Executive report '{report_id}' was not found.")
        return self._to_report_summary(row)

    def list_reports(
        self,
        *,
        tenant_id: str,
        report_type: ReportType | None = None,
        report_format: ReportFormat | None = None,
        status: ReportStatus | None = None,
        limit: int = 50,
        offset: int = 0,
        session: Session | None = None,
    ) -> list[ExecutiveReportSummary]:
        db = self._require_session(session)
        rows = ExecutiveReportRepository(db).list_reports(
            tenant_id=tenant_id,
            report_type=report_type,
            report_format=report_format,
            status=status,
            limit=limit,
            offset=offset,
        )
        return [self._to_report_summary(r) for r in rows]

    def count_reports(
        self,
        *,
        tenant_id: str,
        report_type: ReportType | None = None,
        report_format: ReportFormat | None = None,
        status: ReportStatus | None = None,
        session: Session | None = None,
    ) -> int:
        db = self._require_session(session)
        return ExecutiveReportRepository(db).count_reports(
            tenant_id=tenant_id,
            report_type=report_type,
            report_format=report_format,
            status=status,
        )

    def download_report(
        self,
        *,
        report_id: UUID,
        tenant_id: str,
        actor_id: str | None = None,
        request_id: str | None = None,
        session: Session | None = None,
    ) -> ExecutiveReportDownload:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_optional_identifier(actor_id, field_name="actor_id", max_length=128)
        corr_req = self._resolve_req_id(request_id)

        row = ExecutiveReportRepository(db).get_by_id(report_id, tenant_id=scoped_tenant)
        if row is None:
            raise NotFoundError(f"Executive report '{report_id}' was not found.")
        if row.retention_expires_at is not None and _ensure_utc(
            row.retention_expires_at
        ) <= datetime.now(UTC):
            raise NotFoundError(f"Executive report '{report_id}' has passed retention expiry.")

        raw = bytes(row.rendered_content)
        if not self._renderer.verify_integrity(
            content_bytes=raw, expected_sha256=row.content_sha256
        ):
            raise ConflictError(
                f"Executive report '{report_id}' failed cryptographic SHA-256 integrity check."
            )

        self._emit_audit_event(
            action="executive_report_downloaded",
            resource_type="executive_report",
            resource_id=str(row.id),
            outcome="success",
            tenant_id=scoped_tenant,
            actor_id=clean_actor,
            request_id=corr_req,
            metadata={
                "report_format": row.report_format,
                "content_sha256": row.content_sha256,
            },
        )
        summary = self._to_report_summary(row)
        fmt = ReportFormat(row.report_format)
        media_type = "text/html; charset=utf-8" if fmt == ReportFormat.HTML else "application/pdf"
        ext = "html" if fmt == ReportFormat.HTML else "pdf"
        return ExecutiveReportDownload(
            report=summary,
            content_bytes=raw,
            media_type=media_type,
            filename=f"qshield-executive-report-{row.id}.{ext}",
        )

    def cleanup_expired_reports(
        self,
        *,
        tenant_id: str,
        actor_id: str | None = None,
        request_id: str | None = None,
        session: Session | None = None,
    ) -> ReportCleanupResult:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_optional_identifier(actor_id, field_name="actor_id", max_length=128)
        corr_req = self._resolve_req_id(request_id)
        now = datetime.now(UTC)

        try:
            deleted = ExecutiveReportRepository(db).delete_expired_reports(
                tenant_id=scoped_tenant, now=now
            )
            self._emit_audit_event(
                action="executive_reports_cleaned_up",
                resource_type="executive_report",
                resource_id=scoped_tenant,
                outcome="success",
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                request_id=corr_req,
                metadata={"deleted_count": deleted},
            )
            db.commit()
        except Exception:
            db.rollback()
            raise
        return ReportCleanupResult(
            tenant_id=scoped_tenant,
            deleted_count=deleted,
            executed_at=now,
        )

    # ------------------------------------------------------------------
    # Internal Cross-Module Telemetry Collection (Bounded & Non-Duplicated)
    # ------------------------------------------------------------------

    def _collect_telemetry(
        self, *, db: Session, tenant_id: str, include_details: bool = True
    ) -> _CollectedTelemetry:
        warnings: list[str] = []
        avail: dict[str, DataAvailabilityStatus] = {
            "discovery": DataAvailabilityStatus.UNAVAILABLE,
            "crypto_engine": DataAvailabilityStatus.UNAVAILABLE,
            "risk_engine": DataAvailabilityStatus.UNAVAILABLE,
            "migration_engine": DataAvailabilityStatus.UNAVAILABLE,
        }

        targets_cnt = 0
        all_snapshots: list[CbomSnapshotMetadata] = []
        active_snapshots: list[CbomSnapshotMetadata] = []
        stale_snapshot_ids: set[UUID] = set()
        unique_assets: list[DiscoveredAsset] = []

        # 1. Discovery & CBOM
        try:
            targets_cnt = self._discovery.count_targets(tenant_id=tenant_id, session=db)
            all_snapshots = self._paginate_discovery_snapshots(db=db, tenant_id=tenant_id)
            latest_by_target: dict[UUID, CbomSnapshotMetadata] = {}
            for snap in all_snapshots:
                prev = latest_by_target.get(snap.target_id)
                if prev is None or snap.snapshot_version > prev.snapshot_version:
                    latest_by_target[snap.target_id] = snap
            active_snapshots = sorted(
                latest_by_target.values(),
                key=lambda s: (s.created_at, str(s.snapshot_id)),
                reverse=True,
            )
            active_ids = {s.snapshot_id for s in active_snapshots}
            stale_snapshot_ids = {
                s.snapshot_id for s in all_snapshots if s.snapshot_id not in active_ids
            }
            if include_details:
                seen_asset_ids: set[UUID] = set()
                for snap in active_snapshots:
                    snap_assets = self._paginate_snapshot_assets(
                        db=db, tenant_id=tenant_id, snapshot_id=snap.snapshot_id
                    )
                    for asset in snap_assets:
                        if asset.asset_id not in seen_asset_ids:
                            seen_asset_ids.add(asset.asset_id)
                            unique_assets.append(asset)
                    if len(unique_assets) >= MAX_REPORTING_SNAPSHOT_ASSETS:
                        warnings.append(
                            f"Active asset aggregation capped at {MAX_REPORTING_SNAPSHOT_ASSETS} "
                            "unique assets."
                        )
                        unique_assets = unique_assets[:MAX_REPORTING_SNAPSHOT_ASSETS]
                        break
            avail["discovery"] = (
                DataAvailabilityStatus.OK if active_snapshots else DataAvailabilityStatus.EMPTY
            )
            avail["crypto_engine"] = (
                DataAvailabilityStatus.OK if unique_assets else DataAvailabilityStatus.EMPTY
            )
        except Exception as exc:
            logger.warning("Reporting Discovery collection failed safely: %s", type(exc).__name__)
            avail["discovery"] = DataAvailabilityStatus.UNAVAILABLE
            avail["crypto_engine"] = DataAvailabilityStatus.UNAVAILABLE
            warnings.append("Discovery CBOM telemetry temporarily unavailable.")

        # 2. HNDL Risk Engine
        all_assessments: list[HndlRiskAssessment] = []
        latest_assessments: list[HndlRiskAssessment] = []
        stale_assessment_ids: set[UUID] = set()
        latest_findings: list[HndlAssetFinding] = []
        try:
            all_assessments = self._paginate_hndl_assessments(db=db, tenant_id=tenant_id)
            active_snap_ids = {s.snapshot_id for s in active_snapshots}
            latest_by_snap: dict[UUID, HndlRiskAssessment] = {}
            for assess in all_assessments:
                if (
                    assess.snapshot_id not in active_snap_ids
                    or assess.status != HndlAssessmentStatus.COMPLETED
                ):
                    if assess.status == HndlAssessmentStatus.COMPLETED:
                        stale_assessment_ids.add(assess.assessment_id)
                    continue
                prev_assess = latest_by_snap.get(assess.snapshot_id)
                if prev_assess is None or _ensure_utc(assess.created_at) > _ensure_utc(
                    prev_assess.created_at
                ):
                    if prev_assess is not None:
                        stale_assessment_ids.add(prev_assess.assessment_id)
                    latest_by_snap[assess.snapshot_id] = assess
                else:
                    stale_assessment_ids.add(assess.assessment_id)

            latest_assessments = sorted(
                latest_by_snap.values(),
                key=lambda a: (a.created_at, str(a.assessment_id)),
                reverse=True,
            )
            if include_details:
                seen_finding_assets: set[UUID] = set()
                for assess in latest_assessments:
                    rows = self._paginate_hndl_findings(
                        db=db, tenant_id=tenant_id, assessment_id=assess.assessment_id
                    )
                    for finding in rows:
                        if finding.asset_id not in seen_finding_assets:
                            seen_finding_assets.add(finding.asset_id)
                            latest_findings.append(finding)
                        if len(latest_findings) >= MAX_REPORTING_SNAPSHOT_ASSETS:
                            break
            avail["risk_engine"] = (
                DataAvailabilityStatus.OK if latest_assessments else DataAvailabilityStatus.EMPTY
            )
            if stale_assessment_ids:
                warnings.append(
                    f"{len(stale_assessment_ids)} historical or superseded HNDL risk assessment(s) "
                    "excluded from active KPIs to prevent double-counting."
                )
        except Exception as exc:
            logger.warning("Reporting HNDL collection failed safely: %s", type(exc).__name__)
            avail["risk_engine"] = DataAvailabilityStatus.UNAVAILABLE
            warnings.append("HNDL Risk Engine telemetry temporarily unavailable.")

        # 3. Migration Planning & Agility Engine
        plans: list[MigrationPlanRecord] = []
        stale_plan_ids: set[UUID] = set()
        latest_plan_decisions: dict[UUID, list[MigrationAssetDecision]] = {}
        latest_plan_blockers: dict[UUID, list[MigrationBlockerRecord]] = {}
        plan_unresolved_edges = 0
        plan_cycles_count = 0
        plan_ambiguous_count = 0
        try:
            plans = self._paginate_migration_plans(db=db, tenant_id=tenant_id)
            active_snap_map = {s.snapshot_id: s for s in active_snapshots}
            for p in plans:
                active_snap = active_snap_map.get(p.snapshot_id)
                if (
                    p.reassessment_required
                    or p.status == MigrationPlanStatus.REASSESSMENT_REQUIRED
                    or (p.snapshot_id in stale_snapshot_ids)
                    or (
                        p.risk_assessment_id is not None
                        and p.risk_assessment_id in stale_assessment_ids
                    )
                    or (active_snap is None and bool(all_snapshots))
                ):
                    stale_plan_ids.add(p.plan_id)

                if include_details and p.status not in {
                    MigrationPlanStatus.SUPERSEDED,
                    MigrationPlanStatus.ARCHIVED,
                }:
                    latest_plan_decisions[p.plan_id] = self._paginate_plan_decisions(
                        db=db, tenant_id=tenant_id, plan_id=p.plan_id
                    )
                    latest_plan_blockers[p.plan_id] = self._paginate_plan_blockers(
                        db=db, tenant_id=tenant_id, plan_id=p.plan_id
                    )
                    graph = self._migration.get_dependency_graph(
                        plan_id=p.plan_id,
                        tenant_id=tenant_id,
                        edge_limit=50,
                        edge_offset=0,
                        session=db,
                    )
                    if graph.cycle_detected:
                        plan_cycles_count += 1
                    if graph.ambiguities:
                        plan_ambiguous_count += 1
                        plan_unresolved_edges += len(graph.ambiguities)

            avail["migration_engine"] = (
                DataAvailabilityStatus.OK if plans else DataAvailabilityStatus.EMPTY
            )
            if stale_plan_ids:
                warnings.append(
                    f"{len(stale_plan_ids)} migration plan(s) reference stale snapshots or require "
                    "reassessment."
                )
        except Exception as exc:
            logger.warning("Reporting Migration collection failed safely: %s", type(exc).__name__)
            avail["migration_engine"] = DataAvailabilityStatus.UNAVAILABLE
            warnings.append("Migration Planning telemetry temporarily unavailable.")

        # 4. Vault, Communications, & Administration Governance (read-only when schema initialized)
        inspector = inspect(db.connection())
        vault_summary: VaultPostureSummary | None = None
        if inspector.has_table("vault_files") and inspector.has_table("vault_key_references"):
            try:
                vault_summary = read_vault_posture_summary(db, tenant_id=tenant_id)
                avail["vault"] = (
                    DataAvailabilityStatus.OK
                    if (vault_summary.total_keys > 0 or vault_summary.active_files > 0)
                    else DataAvailabilityStatus.EMPTY
                )
                if vault_summary.deprecated_keys_with_dependents > 0:
                    warnings.append(
                        f"{vault_summary.deprecated_keys_with_dependents} deprecated Vault key(s) "
                        "still wrap active encrypted files; rewrap files before key retirement."
                    )
            except Exception as exc:
                logger.warning("Reporting Vault collection failed safely: %s", type(exc).__name__)
                avail["vault"] = DataAvailabilityStatus.UNAVAILABLE
                warnings.append("Secure File Vault telemetry temporarily unavailable.")

        communications_summary: CommunicationsPostureSummary | None = None
        if inspector.has_table("communication_conversations") and inspector.has_table(
            "communication_sessions"
        ):
            try:
                communications_summary = read_communications_posture_summary(
                    db, tenant_id=tenant_id
                )
                avail["communications"] = (
                    DataAvailabilityStatus.OK
                    if communications_summary.total_conversations > 0
                    else DataAvailabilityStatus.EMPTY
                )
            except Exception as exc:
                logger.warning(
                    "Reporting Communications collection failed safely: %s", type(exc).__name__
                )
                avail["communications"] = DataAvailabilityStatus.UNAVAILABLE
                warnings.append("Secure Communications telemetry temporarily unavailable.")

        governance_summary: GovernancePostureSummary | None = None
        if inspector.has_table("admin_tenants"):
            try:
                governance_summary = AdministrationService(db).get_governance_posture_summary(
                    tenant_id=tenant_id
                )
                avail["administration"] = (
                    DataAvailabilityStatus.OK
                    if governance_summary.tenant_registered
                    else DataAvailabilityStatus.EMPTY
                )
                if governance_summary.pending_approvals_count > 0:
                    warnings.append(
                        f"{governance_summary.pending_approvals_count} dual-control governance "
                        "approval request(s) await a second administrator decision."
                    )
            except Exception as exc:
                logger.warning(
                    "Reporting Administration collection failed safely: %s", type(exc).__name__
                )
                avail["administration"] = DataAvailabilityStatus.UNAVAILABLE
                warnings.append("Enterprise Administration telemetry temporarily unavailable.")

        return _CollectedTelemetry(
            active_targets_count=targets_cnt,
            active_snapshots=active_snapshots,
            all_snapshots=all_snapshots,
            stale_snapshot_ids=stale_snapshot_ids,
            unique_assets=unique_assets,
            latest_assessments=latest_assessments,
            all_assessments=all_assessments,
            stale_assessment_ids=stale_assessment_ids,
            latest_findings=latest_findings,
            plans=plans,
            stale_plan_ids=stale_plan_ids,
            latest_plan_decisions=latest_plan_decisions,
            latest_plan_blockers=latest_plan_blockers,
            plan_unresolved_edges=plan_unresolved_edges,
            plan_cycles_count=plan_cycles_count,
            plan_ambiguous_count=plan_ambiguous_count,
            module_availability=avail,
            warnings=warnings,
            vault_summary=vault_summary,
            communications_summary=communications_summary,
            governance_summary=governance_summary,
        )

    def _paginate_discovery_snapshots(
        self, *, db: Session, tenant_id: str
    ) -> list[CbomSnapshotMetadata]:
        out: list[CbomSnapshotMetadata] = []
        offset = 0
        while len(out) < 1000:
            page = self._discovery.list_snapshots(
                tenant_id=tenant_id, limit=_INTERNAL_PAGE_SIZE, offset=offset, session=db
            )
            if not page:
                break
            out.extend(page)
            if len(page) < _INTERNAL_PAGE_SIZE:
                break
            offset += _INTERNAL_PAGE_SIZE
        return out

    def _paginate_snapshot_assets(
        self, *, db: Session, tenant_id: str, snapshot_id: UUID
    ) -> list[DiscoveredAsset]:
        out: list[DiscoveredAsset] = []
        offset = 0
        while len(out) < MAX_REPORTING_SNAPSHOT_ASSETS:
            page = self._discovery.list_assets(
                tenant_id=tenant_id,
                snapshot_id=snapshot_id,
                limit=_INTERNAL_PAGE_SIZE,
                offset=offset,
                session=db,
            )
            if not page:
                break
            out.extend(page)
            if len(page) < _INTERNAL_PAGE_SIZE:
                break
            offset += _INTERNAL_PAGE_SIZE
        return out

    def _paginate_hndl_assessments(
        self, *, db: Session, tenant_id: str
    ) -> list[HndlRiskAssessment]:
        out: list[HndlRiskAssessment] = []
        offset = 0
        while len(out) < 1000:
            page = self._risk.list_assessments(
                tenant_id=tenant_id, limit=_INTERNAL_PAGE_SIZE, offset=offset, session=db
            )
            if not page:
                break
            out.extend(page)
            if len(page) < _INTERNAL_PAGE_SIZE:
                break
            offset += _INTERNAL_PAGE_SIZE
        return out

    def _paginate_hndl_findings(
        self, *, db: Session, tenant_id: str, assessment_id: UUID
    ) -> list[HndlAssetFinding]:
        out: list[HndlAssetFinding] = []
        offset = 0
        while len(out) < MAX_REPORTING_SNAPSHOT_ASSETS:
            page = self._risk.list_findings(
                assessment_id=assessment_id,
                tenant_id=tenant_id,
                limit=_INTERNAL_PAGE_SIZE,
                offset=offset,
                session=db,
            )
            if not page:
                break
            out.extend(page)
            if len(page) < _INTERNAL_PAGE_SIZE:
                break
            offset += _INTERNAL_PAGE_SIZE
        return out

    def _paginate_migration_plans(
        self, *, db: Session, tenant_id: str
    ) -> list[MigrationPlanRecord]:
        out: list[MigrationPlanRecord] = []
        offset = 0
        while len(out) < 500:
            page = self._migration.list_plans(
                tenant_id=tenant_id, limit=_INTERNAL_PAGE_SIZE, offset=offset, session=db
            )
            if not page:
                break
            out.extend(page)
            if len(page) < _INTERNAL_PAGE_SIZE:
                break
            offset += _INTERNAL_PAGE_SIZE
        return out

    def _paginate_plan_decisions(
        self, *, db: Session, tenant_id: str, plan_id: UUID
    ) -> list[MigrationAssetDecision]:
        out: list[MigrationAssetDecision] = []
        offset = 0
        while len(out) < MAX_REPORTING_SNAPSHOT_ASSETS:
            page = self._migration.list_decisions(
                plan_id=plan_id,
                tenant_id=tenant_id,
                limit=_INTERNAL_PAGE_SIZE,
                offset=offset,
                session=db,
            )
            if not page:
                break
            out.extend(page)
            if len(page) < _INTERNAL_PAGE_SIZE:
                break
            offset += _INTERNAL_PAGE_SIZE
        return out

    def _paginate_plan_blockers(
        self, *, db: Session, tenant_id: str, plan_id: UUID
    ) -> list[MigrationBlockerRecord]:
        out: list[MigrationBlockerRecord] = []
        offset = 0
        while len(out) < MAX_REPORTING_SNAPSHOT_ASSETS:
            page = self._migration.list_blockers(
                plan_id=plan_id,
                tenant_id=tenant_id,
                is_resolved=False,
                limit=_INTERNAL_PAGE_SIZE,
                offset=offset,
                session=db,
            )
            if not page:
                break
            out.extend(page)
            if len(page) < _INTERNAL_PAGE_SIZE:
                break
            offset += _INTERNAL_PAGE_SIZE
        return out

    # ------------------------------------------------------------------
    # Aggregation Builders
    # ------------------------------------------------------------------

    @staticmethod
    def _resolve_overall_status(
        *, telemetry: _CollectedTelemetry, has_data: bool
    ) -> DataAvailabilityStatus:
        statuses = set(telemetry.module_availability.values())
        if DataAvailabilityStatus.UNAVAILABLE in statuses:
            if len(statuses) == 1:
                return DataAvailabilityStatus.UNAVAILABLE
            return DataAvailabilityStatus.PARTIAL
        return DataAvailabilityStatus.OK if has_data else DataAvailabilityStatus.EMPTY

    @staticmethod
    def _plan_completion_pct(plan: MigrationPlanRecord) -> float | None:
        if plan.status == MigrationPlanStatus.COMPLETED:
            return 100.0
        if plan.total_assets_in_scope <= 0:
            return None
        retained = int(
            plan.decision_counts.get(MigrationDecisionType.RETAIN_WITH_JUSTIFICATION.value, 0)
        )
        return round(min(100.0, (retained / plan.total_assets_in_scope) * 100.0), 2)

    def _compute_dashboard_summary(
        self, *, tenant_id: str, telemetry: _CollectedTelemetry
    ) -> DashboardSummaryResponse:
        assets = telemetry.unique_assets
        total_assets = len(assets)
        mode_counts = Counter(a.cryptographic_mode.value for a in assets)
        readiness_counts = Counter(a.readiness.value for a in assets)

        sev_dist: dict[str, int] = {s.value: 0 for s in RiskSeverity}
        for f in telemetry.latest_findings:
            sev_dist[f.overall_severity.value] += 1
        crit_high = sev_dist[RiskSeverity.CRITICAL.value] + sev_dist[RiskSeverity.HIGH.value]

        plans_by_status: dict[str, int] = {st.value: 0 for st in MigrationPlanStatus}
        active_plans: list[MigrationPlanRecord] = []
        for p in telemetry.plans:
            plans_by_status[p.status.value] += 1
            if p.status not in {MigrationPlanStatus.SUPERSEDED, MigrationPlanStatus.ARCHIVED}:
                active_plans.append(p)

        # Compute migration progress honestly across active plans without fabrication.
        total_plan_assets = sum(p.total_assets_in_scope for p in active_plans)
        migration_pct: float | None = None
        if total_plan_assets > 0:
            completed_equiv = 0
            for p in active_plans:
                if p.status == MigrationPlanStatus.COMPLETED:
                    completed_equiv += p.total_assets_in_scope
                else:
                    completed_equiv += int(
                        p.decision_counts.get(
                            MigrationDecisionType.RETAIN_WITH_JUSTIFICATION.value, 0
                        )
                    )
            migration_pct = round(min(100.0, (completed_equiv / total_plan_assets) * 100.0), 2)

        open_blockers = sum(len(v) for v in telemetry.latest_plan_blockers.values())
        verified_prov = 0
        unverified_prov = 0
        failed_prov = 0
        for dec_list in telemetry.latest_plan_decisions.values():
            for d in dec_list:
                if d.provider_capability_verified is True:
                    verified_prov += 1
                elif d.provider_capability_verified is False:
                    failed_prov += 1
                else:
                    unverified_prov += 1

        assessed_asset_ids = {f.asset_id for f in telemetry.latest_findings}
        active_asset_ids = {a.asset_id for a in assets}
        coverage_pct: float | None = (
            round((len(active_asset_ids & assessed_asset_ids) / total_assets) * 100.0, 2)
            if total_assets > 0
            else None
        )

        incomplete_finding_assets = {
            f.asset_id
            for f in telemetry.latest_findings
            if f.missing_evidence or f.conflicting_evidence
        }
        unknown_assets = {
            a.asset_id for a in assets if a.readiness == QuantumReadinessStatus.UNKNOWN
        }
        incomplete_union = incomplete_finding_assets | unknown_assets
        completeness_pct: float | None = (
            round(
                ((total_assets - len(active_asset_ids & incomplete_union)) / total_assets) * 100.0,
                2,
            )
            if total_assets > 0
            else None
        )

        has_data = bool(
            total_assets > 0
            or telemetry.latest_assessments
            or telemetry.plans
            or (
                telemetry.vault_summary is not None
                and (
                    telemetry.vault_summary.total_keys > 0
                    or telemetry.vault_summary.active_files > 0
                )
            )
            or (
                telemetry.communications_summary is not None
                and telemetry.communications_summary.total_conversations > 0
            )
            or (
                telemetry.governance_summary is not None
                and telemetry.governance_summary.tenant_registered
            )
        )
        return DashboardSummaryResponse(
            tenant_id=tenant_id,
            generated_at=datetime.now(UTC),
            data_status=self._resolve_overall_status(telemetry=telemetry, has_data=has_data),
            module_availability=telemetry.module_availability,
            data_warnings=tuple(telemetry.warnings),
            total_discovered_assets=total_assets,
            unique_targets_count=telemetry.active_targets_count,
            active_snapshots_count=len(telemetry.active_snapshots),
            classical_count=mode_counts.get(CryptographicMode.CLASSICAL.value, 0),
            pqc_count=mode_counts.get(CryptographicMode.POST_QUANTUM.value, 0),
            hybrid_count=mode_counts.get(CryptographicMode.HYBRID.value, 0),
            unknown_count=mode_counts.get(CryptographicMode.UNKNOWN.value, 0),
            quantum_vulnerable_count=readiness_counts.get(
                QuantumReadinessStatus.QUANTUM_VULNERABLE.value, 0
            ),
            hndl_severity_distribution=sev_dist,
            critical_high_findings_count=crit_high,
            migration_plans_by_status=plans_by_status,
            migration_completion_percent=migration_pct,
            open_blockers_count=open_blockers,
            unresolved_dependencies_count=telemetry.plan_unresolved_edges,
            provider_readiness_verified_count=verified_prov,
            provider_readiness_unverified_count=unverified_prov,
            provider_capability_gaps_count=failed_prov,
            assessment_coverage_percent=coverage_pct,
            evidence_completeness_percent=completeness_pct,
            stale_assessments_count=len(telemetry.stale_assessment_ids),
            stale_plans_count=len(telemetry.stale_plan_ids),
            incomplete_evidence_assets_count=len(active_asset_ids & incomplete_union),
            vault_summary=telemetry.vault_summary,
            communications_summary=telemetry.communications_summary,
            governance_summary=telemetry.governance_summary,
            metric_definitions=_METRIC_DEFINITIONS,
        )

    def _compute_asset_analytics(
        self,
        *,
        tenant_id: str,
        telemetry: _CollectedTelemetry,
        limit: int,
        offset: int,
    ) -> AssetAnalyticsResponse:
        assets = telemetry.unique_assets
        by_mode = {m.value: 0 for m in CryptographicMode}
        by_readiness = {r.value: 0 for r in QuantumReadinessStatus}
        by_type: dict[str, int] = {}
        by_source: dict[str, int] = {}
        algo_counter: dict[tuple[str, str, str], int] = {}

        priority_rank = {
            RiskSeverity.CRITICAL: 4,
            RiskSeverity.HIGH: 3,
            RiskSeverity.MEDIUM: 2,
            RiskSeverity.LOW: 1,
            RiskSeverity.INFO: 0,
        }
        high_priority: list[DiscoveredAsset] = []

        for a in assets:
            by_mode[a.cryptographic_mode.value] += 1
            by_readiness[a.readiness.value] += 1
            by_type[a.asset_type.value] = by_type.get(a.asset_type.value, 0) + 1
            by_source[a.source_type] = by_source.get(a.source_type, 0) + 1
            key = (a.normalized_algorithm, a.cryptographic_mode.value, a.readiness.value)
            algo_counter[key] = algo_counter.get(key, 0) + 1
            if (
                a.severity in {RiskSeverity.CRITICAL, RiskSeverity.HIGH}
                or a.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
            ):
                high_priority.append(a)

        top_algorithms = tuple(
            {
                "normalized_algorithm": alg,
                "cryptographic_mode": mode,
                "readiness": ready,
                "count": cnt,
            }
            for (alg, mode, ready), cnt in sorted(
                algo_counter.items(), key=lambda kv: (-kv[1], kv[0])
            )[:50]
        )

        high_priority.sort(
            key=lambda a: (
                -priority_rank[a.severity],
                a.source_location,
                str(a.asset_id),
            )
        )
        paged = tuple(
            HighPriorityAssetView(
                asset_id=a.asset_id,
                snapshot_id=a.snapshot_id,
                source_type=a.source_type,
                source_location=a.source_location,
                asset_type=a.asset_type.value,
                normalized_algorithm=a.normalized_algorithm,
                primitive_role=a.primitive_role,
                cryptographic_mode=a.cryptographic_mode,
                readiness=a.readiness,
                severity=a.severity,
                provider_name=a.provider_name,
                observed_at=a.observed_at,
            )
            for a in high_priority[offset : offset + limit]
        )

        return AssetAnalyticsResponse(
            tenant_id=tenant_id,
            generated_at=datetime.now(UTC),
            data_status=self._resolve_overall_status(telemetry=telemetry, has_data=bool(assets)),
            data_warnings=tuple(telemetry.warnings),
            total_unique_assets=len(assets),
            by_cryptographic_mode=by_mode,
            by_readiness=by_readiness,
            by_asset_type=by_type,
            by_source_type=by_source,
            top_algorithms=top_algorithms,
            high_priority_assets=paged,
            total_high_priority_assets=len(high_priority),
            limit=limit,
            offset=offset,
        )

    def _compute_risk_analytics(
        self,
        *,
        tenant_id: str,
        telemetry: _CollectedTelemetry,
        limit: int,
        offset: int,
    ) -> RiskAnalyticsResponse:
        findings = telemetry.latest_findings
        by_sev = {s.value: 0 for s in RiskSeverity}
        by_exp = {e.value: 0 for e in HndlExposureCategory}
        by_conf = {c.value: 0 for c in ConfidenceLevel}
        by_crit: dict[str, int] = {}
        by_alg_cat: dict[str, int] = {}
        incomplete = 0

        critical_list: list[HndlAssetFinding] = []
        sev_weight = {
            RiskSeverity.CRITICAL: 4,
            RiskSeverity.HIGH: 3,
            RiskSeverity.MEDIUM: 2,
            RiskSeverity.LOW: 1,
            RiskSeverity.INFO: 0,
        }

        for f in findings:
            by_sev[f.overall_severity.value] += 1
            by_exp[f.exposure_category.value] += 1
            by_conf[f.confidence_level.value] += 1
            crit_val = str(f.evidence_metadata.get("asset_criticality") or "unknown")
            by_crit[crit_val] = by_crit.get(crit_val, 0) + 1
            by_alg_cat[f.cryptographic_mode.value] = (
                by_alg_cat.get(f.cryptographic_mode.value, 0) + 1
            )
            if f.missing_evidence or f.conflicting_evidence:
                incomplete += 1
            if f.overall_severity in {RiskSeverity.CRITICAL, RiskSeverity.HIGH}:
                critical_list.append(f)

        critical_list.sort(
            key=lambda f: (
                -sev_weight[f.overall_severity],
                -f.migration_urgency_score,
                str(f.asset_id),
            )
        )
        paged = tuple(
            CriticalRiskFindingView(
                finding_id=f.finding_id,
                assessment_id=f.assessment_id or telemetry.latest_assessments[0].assessment_id,
                snapshot_id=f.snapshot_id,
                asset_id=f.asset_id,
                normalized_algorithm=f.normalized_algorithm,
                source_location=f.source_location,
                overall_severity=f.overall_severity,
                confidence_level=f.confidence_level.value,
                exposure_category=f.exposure_category.value,
                migration_urgency_score=round(f.migration_urgency_score, 2),
                hndl_data_exposure_score=round(f.hndl_data_exposure_score, 2),
                data_sensitivity=(
                    str(f.evidence_metadata["data_sensitivity"])
                    if f.evidence_metadata.get("data_sensitivity")
                    else None
                ),
                asset_criticality=(
                    str(f.evidence_metadata["asset_criticality"])
                    if f.evidence_metadata.get("asset_criticality")
                    else None
                ),
                has_missing_evidence=bool(f.missing_evidence),
                has_conflicting_evidence=bool(f.conflicting_evidence),
            )
            for f in critical_list[offset : offset + limit]
        )

        return RiskAnalyticsResponse(
            tenant_id=tenant_id,
            generated_at=datetime.now(UTC),
            data_status=self._resolve_overall_status(
                telemetry=telemetry, has_data=bool(telemetry.latest_assessments)
            ),
            data_warnings=tuple(telemetry.warnings),
            total_assessments_evaluated=len(telemetry.latest_assessments),
            total_findings=len(findings),
            stale_assessments_count=len(telemetry.stale_assessment_ids),
            incomplete_evidence_findings_count=incomplete,
            by_severity=by_sev,
            by_exposure_category=by_exp,
            by_confidence_level=by_conf,
            by_asset_criticality=by_crit,
            by_algorithm_category=by_alg_cat,
            critical_findings=paged,
            total_critical_findings=len(critical_list),
            limit=limit,
            offset=offset,
        )

    def _compute_migration_analytics(
        self,
        *,
        tenant_id: str,
        telemetry: _CollectedTelemetry,
        limit: int,
        offset: int,
    ) -> MigrationAnalyticsResponse:
        plans_by_status: dict[str, int] = {st.value: 0 for st in MigrationPlanStatus}
        plans_by_stage: dict[str, int] = {sg.value: 0 for sg in MigrationStage}
        decisions_by_type: dict[str, int] = {dt.value: 0 for dt in MigrationDecisionType}
        active_plans: list[MigrationPlanRecord] = []

        for p in telemetry.plans:
            plans_by_status[p.status.value] += 1
            plans_by_stage[p.current_stage.value] += 1
            for dt_key, dt_val in p.decision_counts.items():
                if dt_key in decisions_by_type:
                    decisions_by_type[dt_key] += int(dt_val)
            if p.status not in {MigrationPlanStatus.SUPERSEDED, MigrationPlanStatus.ARCHIVED}:
                active_plans.append(p)

        total_plan_assets = sum(p.total_assets_in_scope for p in active_plans)
        migration_pct: float | None = None
        if total_plan_assets > 0:
            completed_equiv = sum(
                p.total_assets_in_scope
                if p.status == MigrationPlanStatus.COMPLETED
                else int(
                    p.decision_counts.get(MigrationDecisionType.RETAIN_WITH_JUSTIFICATION.value, 0)
                )
                for p in active_plans
            )
            migration_pct = round(min(100.0, (completed_equiv / total_plan_assets) * 100.0), 2)

        verified = 0
        unverified = 0
        failed = 0
        for dec_list in telemetry.latest_plan_decisions.values():
            for d in dec_list:
                if d.provider_capability_verified is True:
                    verified += 1
                elif d.provider_capability_verified is False:
                    failed += 1
                else:
                    unverified += 1

        blk_by_sev: dict[str, int] = {s.value: 0 for s in RiskSeverity}
        blk_by_cat: dict[str, int] = {}
        plan_name_by_id = {p.plan_id: p.plan_name for p in telemetry.plans}
        flat_blockers: list[OpenBlockerSummaryView] = []
        sev_weight = {
            RiskSeverity.CRITICAL: 4,
            RiskSeverity.HIGH: 3,
            RiskSeverity.MEDIUM: 2,
            RiskSeverity.LOW: 1,
            RiskSeverity.INFO: 0,
        }
        for plan_id, blks in telemetry.latest_plan_blockers.items():
            for b in blks:
                blk_by_sev[b.severity.value] += 1
                blk_by_cat[b.category.value] = blk_by_cat.get(b.category.value, 0) + 1
                flat_blockers.append(
                    OpenBlockerSummaryView(
                        blocker_id=b.blocker_id,
                        plan_id=plan_id,
                        plan_name=plan_name_by_id.get(plan_id, str(plan_id)),
                        blocker_key=b.blocker_key,
                        category=b.category.value,
                        severity=b.severity,
                        title=b.title,
                        resolution_criteria=b.resolution_criteria,
                    )
                )
        flat_blockers.sort(key=lambda b: (-sev_weight[b.severity], b.plan_name, b.blocker_key))

        plan_items = tuple(
            MigrationPlanStatusItem(
                plan_id=p.plan_id,
                plan_name=p.plan_name,
                snapshot_id=p.snapshot_id,
                current_version=p.current_version,
                status=p.status.value,
                current_stage=p.current_stage.value,
                reassessment_required=p.reassessment_required,
                total_assets_in_scope=p.total_assets_in_scope,
                blocker_count=p.blocker_count,
                updated_at=p.updated_at,
            )
            for p in telemetry.plans[offset : offset + limit]
        )

        return MigrationAnalyticsResponse(
            tenant_id=tenant_id,
            generated_at=datetime.now(UTC),
            data_status=self._resolve_overall_status(
                telemetry=telemetry, has_data=bool(telemetry.plans)
            ),
            data_warnings=tuple(telemetry.warnings),
            total_plans=len(telemetry.plans),
            stale_plans_count=len(telemetry.stale_plan_ids),
            migration_completion_percent=migration_pct,
            plans_by_status=plans_by_status,
            plans_by_stage=plans_by_stage,
            decisions_by_type=decisions_by_type,
            open_blockers_total=len(flat_blockers),
            open_blockers_by_severity=blk_by_sev,
            open_blockers_by_category=blk_by_cat,
            unresolved_dependencies_total=telemetry.plan_unresolved_edges,
            cycles_detected_plans=telemetry.plan_cycles_count,
            ambiguous_dependency_plans=telemetry.plan_ambiguous_count,
            provider_verified_decisions=verified,
            provider_unverified_decisions=unverified,
            provider_failed_decisions=failed,
            plans=plan_items,
            open_blockers=tuple(flat_blockers[offset : offset + limit]),
            limit=limit,
            offset=offset,
        )

    def _to_report_summary(self, row: ExecutiveReportModel) -> ExecutiveReportSummary:
        raw = bytes(row.rendered_content)
        integrity_ok = self._renderer.verify_integrity(
            content_bytes=raw, expected_sha256=row.content_sha256
        )
        return ExecutiveReportSummary(
            report_id=row.id,
            tenant_id=row.tenant_id,
            title=row.title,
            report_type=ReportType(row.report_type),
            report_format=ReportFormat(row.report_format),
            status=ReportStatus(row.status),
            reporting_period_start=row.reporting_period_start,
            reporting_period_end=row.reporting_period_end,
            source_snapshot_ids=tuple(UUID(x) for x in (row.source_snapshot_ids or [])),
            source_assessment_ids=tuple(UUID(x) for x in (row.source_assessment_ids or [])),
            source_plan_ids=tuple(UUID(x) for x in (row.source_plan_ids or [])),
            primary_snapshot_id=row.primary_snapshot_id,
            primary_assessment_id=row.primary_assessment_id,
            primary_plan_id=row.primary_plan_id,
            summary_metrics=dict(row.summary_metrics or {}),
            content_sha256=row.content_sha256,
            content_size_bytes=row.content_size_bytes,
            integrity_verified=integrity_ok,
            retention_expires_at=row.retention_expires_at,
            created_by_actor_id=row.created_by_actor_id,
            request_id=row.request_id,
            created_at=row.created_at,
        )


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)
