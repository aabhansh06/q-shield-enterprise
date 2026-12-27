"""Public contracts and immutable DTOs for Enterprise Security Dashboard & Executive Reporting."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal, Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.errors import ValidationDomainError
from app.core.sanitization import (
    sanitize_evidence_metadata,
    validate_identifier,
    validate_optional_identifier,
)
from app.domain.types import (
    CorrelationContext,
    CryptographicMode,
    PrimitiveRole,
    QuantumReadinessStatus,
    RiskSeverity,
)
from app.modules.administration import GovernancePostureSummary
from app.modules.communications import CommunicationsPostureSummary
from app.modules.vault import VaultPostureSummary

MAX_REPORTING_SNAPSHOT_ASSETS = 5_000
MAX_REPORT_TABLE_ROWS = 100
MAX_REPORT_BYTES = 5 * 1024 * 1024  # 5 MiB rendered HTML/PDF cap
MAX_REPORT_TREND_DAYS = 365
MAX_REPORT_RETENTION_DAYS = 3650


def _clean_ident(value: str, *, field_name: str, max_length: int) -> str:
    try:
        return validate_identifier(value, field_name=field_name, max_length=max_length)
    except ValidationDomainError as exc:
        raise ValueError(exc.message) from exc


def _clean_opt_ident(value: str | None, *, field_name: str, max_length: int) -> str | None:
    try:
        return validate_optional_identifier(value, field_name=field_name, max_length=max_length)
    except ValidationDomainError as exc:
        raise ValueError(exc.message) from exc


class ReportType(StrEnum):
    """Supported executive security & compliance report scopes."""

    EXECUTIVE_POSTURE = "executive_posture"
    HNDL_RISK_BRIEF = "hndl_risk_brief"
    PQC_MIGRATION_STATUS = "pqc_migration_status"


class ReportFormat(StrEnum):
    """Supported immutable downloadable report formats."""

    HTML = "html"
    PDF = "pdf"


class ReportStatus(StrEnum):
    """Lifecycle states for persisted executive reports."""

    COMPLETED = "completed"
    FAILED = "failed"
    EXPIRED = "expired"


class DataAvailabilityStatus(StrEnum):
    """Explicit indicator distinguishing complete vs empty/partial/unavailable telemetry."""

    OK = "ok"
    EMPTY = "empty"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"


class MetricDefinition(BaseModel):
    """Explainable metric provenance mapping dashboard metrics to authoritative sources."""

    model_config = ConfigDict(frozen=True)

    metric_key: str
    definition: str
    authoritative_source: str


class HighPriorityAssetView(BaseModel):
    """Sanitized high-priority cryptographic asset summary row."""

    model_config = ConfigDict(frozen=True)

    asset_id: UUID
    snapshot_id: UUID
    source_type: str
    source_location: str
    asset_type: str
    normalized_algorithm: str
    primitive_role: PrimitiveRole
    cryptographic_mode: CryptographicMode
    readiness: QuantumReadinessStatus
    severity: RiskSeverity
    provider_name: str | None = None
    observed_at: datetime


class CriticalRiskFindingView(BaseModel):
    """Sanitized critical/high HNDL finding summary row."""

    model_config = ConfigDict(frozen=True)

    finding_id: UUID | None = None
    assessment_id: UUID
    snapshot_id: UUID
    asset_id: UUID
    normalized_algorithm: str
    source_location: str
    overall_severity: RiskSeverity
    confidence_level: str
    exposure_category: str
    migration_urgency_score: float = Field(ge=0.0, le=100.0)
    hndl_data_exposure_score: float = Field(ge=0.0, le=100.0)
    data_sensitivity: str | None = None
    asset_criticality: str | None = None
    has_missing_evidence: bool = False
    has_conflicting_evidence: bool = False


class MigrationPlanStatusItem(BaseModel):
    """Compact summary row for an enterprise tenant PQC migration plan."""

    model_config = ConfigDict(frozen=True)

    plan_id: UUID
    plan_name: str
    snapshot_id: UUID
    current_version: int = Field(ge=1)
    status: str
    current_stage: str
    reassessment_required: bool
    total_assets_in_scope: int = Field(ge=0)
    blocker_count: int = Field(ge=0)
    updated_at: datetime


class OpenBlockerSummaryView(BaseModel):
    """Sanitized unresolved migration blocker summary row."""

    model_config = ConfigDict(frozen=True)

    blocker_id: UUID | None = None
    plan_id: UUID
    plan_name: str
    blocker_key: str
    category: str
    severity: RiskSeverity
    title: str
    resolution_criteria: str


class DashboardSummaryResponse(BaseModel):
    """Unified tenant-scoped enterprise PQC & HNDL security posture summary."""

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    generated_at: datetime
    data_status: DataAvailabilityStatus
    module_availability: dict[str, DataAvailabilityStatus]
    data_warnings: tuple[str, ...] = ()

    total_discovered_assets: int = Field(ge=0)
    unique_targets_count: int = Field(ge=0)
    active_snapshots_count: int = Field(ge=0)

    classical_count: int = Field(ge=0)
    pqc_count: int = Field(ge=0)
    hybrid_count: int = Field(ge=0)
    unknown_count: int = Field(ge=0)
    quantum_vulnerable_count: int = Field(ge=0)

    hndl_severity_distribution: dict[str, int]
    critical_high_findings_count: int = Field(ge=0)

    migration_plans_by_status: dict[str, int]
    migration_completion_percent: float | None = Field(default=None, ge=0.0, le=100.0)
    open_blockers_count: int = Field(ge=0)
    unresolved_dependencies_count: int = Field(ge=0)

    provider_readiness_verified_count: int = Field(ge=0)
    provider_readiness_unverified_count: int = Field(ge=0)
    provider_capability_gaps_count: int = Field(ge=0)

    assessment_coverage_percent: float | None = Field(default=None, ge=0.0, le=100.0)
    evidence_completeness_percent: float | None = Field(default=None, ge=0.0, le=100.0)
    stale_assessments_count: int = Field(ge=0)
    stale_plans_count: int = Field(ge=0)
    incomplete_evidence_assets_count: int = Field(ge=0)

    vault_summary: VaultPostureSummary | None = None
    communications_summary: CommunicationsPostureSummary | None = None
    governance_summary: GovernancePostureSummary | None = None

    metric_definitions: tuple[MetricDefinition, ...] = ()


class AssetAnalyticsResponse(BaseModel):
    """Tenant-scoped cryptographic algorithm & asset distribution analytics."""

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    generated_at: datetime
    data_status: DataAvailabilityStatus
    data_warnings: tuple[str, ...] = ()
    total_unique_assets: int = Field(ge=0)
    by_cryptographic_mode: dict[str, int]
    by_readiness: dict[str, int]
    by_asset_type: dict[str, int]
    by_source_type: dict[str, int]
    top_algorithms: tuple[dict[str, Any], ...]
    high_priority_assets: tuple[HighPriorityAssetView, ...]
    total_high_priority_assets: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class RiskAnalyticsResponse(BaseModel):
    """Tenant-scoped consolidated HNDL risk analytics without duplicate scoring."""

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    generated_at: datetime
    data_status: DataAvailabilityStatus
    data_warnings: tuple[str, ...] = ()
    total_assessments_evaluated: int = Field(ge=0)
    total_findings: int = Field(ge=0)
    stale_assessments_count: int = Field(ge=0)
    incomplete_evidence_findings_count: int = Field(ge=0)
    by_severity: dict[str, int]
    by_exposure_category: dict[str, int]
    by_confidence_level: dict[str, int]
    by_asset_criticality: dict[str, int]
    by_algorithm_category: dict[str, int]
    critical_findings: tuple[CriticalRiskFindingView, ...]
    total_critical_findings: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class MigrationAnalyticsResponse(BaseModel):
    """Tenant-scoped PQC migration progress, blockers, dependencies, and agility metrics."""

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    generated_at: datetime
    data_status: DataAvailabilityStatus
    data_warnings: tuple[str, ...] = ()
    total_plans: int = Field(ge=0)
    stale_plans_count: int = Field(ge=0)
    migration_completion_percent: float | None = Field(default=None, ge=0.0, le=100.0)
    plans_by_status: dict[str, int]
    plans_by_stage: dict[str, int]
    decisions_by_type: dict[str, int]
    open_blockers_total: int = Field(ge=0)
    open_blockers_by_severity: dict[str, int]
    open_blockers_by_category: dict[str, int]
    unresolved_dependencies_total: int = Field(ge=0)
    cycles_detected_plans: int = Field(ge=0)
    ambiguous_dependency_plans: int = Field(ge=0)
    provider_verified_decisions: int = Field(ge=0)
    provider_unverified_decisions: int = Field(ge=0)
    provider_failed_decisions: int = Field(ge=0)
    plans: tuple[MigrationPlanStatusItem, ...]
    open_blockers: tuple[OpenBlockerSummaryView, ...]
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class HistoricalTrendPoint(BaseModel):
    """Historical point-in-time metric derived from persisted assessments or plans."""

    model_config = ConfigDict(frozen=True)

    recorded_at: datetime
    point_type: Literal["hndl_assessment", "migration_plan_version"]
    reference_id: UUID
    label: str
    total_assets: int = Field(ge=0)
    critical_high_count: int = Field(ge=0)
    quantum_vulnerable_count: int = Field(ge=0)
    migration_completion_percent: float | None = Field(default=None, ge=0.0, le=100.0)
    average_urgency_score: float | None = Field(default=None, ge=0.0, le=100.0)


class DashboardTrendsResponse(BaseModel):
    """Bounded historical trends derived strictly from persisted assessments and plan versions."""

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    generated_at: datetime
    data_status: DataAvailabilityStatus
    data_warnings: tuple[str, ...] = ()
    start_date: datetime
    end_date: datetime
    points: tuple[HistoricalTrendPoint, ...]
    total_points: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class CreateExecutiveReportRequest(BaseModel):
    """Request contract for generating and persisting a tenant executive report."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    title: str = Field(
        default="Enterprise PQC & HNDL Executive Security Report",
        min_length=1,
        max_length=200,
    )
    report_type: ReportType = ReportType.EXECUTIVE_POSTURE
    report_format: ReportFormat = ReportFormat.PDF
    reporting_period_start: datetime | None = None
    reporting_period_end: datetime | None = None
    retention_days: int = Field(default=365, ge=1, le=MAX_REPORT_RETENTION_DAYS)
    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("title")
    @classmethod
    def _validate_title(cls, value: str) -> str:
        return _clean_ident(value, field_name="title", max_length=200)

    @field_validator("request_id")
    @classmethod
    def _validate_request_id(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="request_id", max_length=64)

    @model_validator(mode="after")
    def _validate_period(self) -> CreateExecutiveReportRequest:
        if (
            self.reporting_period_start is not None
            and self.reporting_period_end is not None
            and self.reporting_period_end < self.reporting_period_start
        ):
            raise ValueError("reporting_period_end must be >= reporting_period_start.")
        return self


class ExecutiveReportSummary(BaseModel):
    """Immutable metadata and integrity summary for a persisted executive report."""

    model_config = ConfigDict(frozen=True)

    report_id: UUID
    tenant_id: str
    title: str
    report_type: ReportType
    report_format: ReportFormat
    status: ReportStatus
    reporting_period_start: datetime | None = None
    reporting_period_end: datetime | None = None
    source_snapshot_ids: tuple[UUID, ...] = ()
    source_assessment_ids: tuple[UUID, ...] = ()
    source_plan_ids: tuple[UUID, ...] = ()
    primary_snapshot_id: UUID | None = None
    primary_assessment_id: UUID | None = None
    primary_plan_id: UUID | None = None
    summary_metrics: dict[str, Any] = Field(default_factory=dict)
    content_sha256: str = Field(min_length=64, max_length=64)
    content_size_bytes: int = Field(ge=0)
    integrity_verified: bool = True
    retention_expires_at: datetime | None = None
    created_by_actor_id: str | None = None
    request_id: str
    created_at: datetime

    @field_validator("summary_metrics")
    @classmethod
    def _validate_metrics(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            return sanitize_evidence_metadata(value, field_label="report.summary_metrics")
        except ValidationDomainError as exc:
            raise ValueError(exc.message) from exc


class ExecutiveReportDownload(BaseModel):
    """Verified report binary payload plus safe download metadata."""

    model_config = ConfigDict(frozen=True)

    report: ExecutiveReportSummary
    content_bytes: bytes
    media_type: str
    filename: str


class ReportCleanupResult(BaseModel):
    """Outcome of a tenant-scoped report retention cleanup invocation."""

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    deleted_count: int = Field(ge=0)
    executed_at: datetime


class ReportingPort(Protocol):
    """Public cross-module interface exposed by the Reporting module."""

    def get_dashboard_summary(
        self,
        *,
        tenant_id: str,
        context: CorrelationContext,
    ) -> DashboardSummaryResponse: ...
