"""Public contracts and immutable DTOs for the HNDL Risk Assessment Engine."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal, Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.errors import ValidationDomainError
from app.core.sanitization import (
    ensure_finite_float,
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
from app.modules.risk_engine.standards import StandardsReference

MAX_HNDL_SNAPSHOT_ASSETS = 5_000
MAX_HNDL_ASSET_CONTEXTS = MAX_HNDL_SNAPSHOT_ASSETS
MAX_HNDL_CONSTRAINTS_PER_ASSET = 32
MAX_HNDL_INLINE_FINDINGS = 200


class HndlAssessmentStatus(StrEnum):
    """Lifecycle states of an HNDL risk assessment run."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL_FAILURE = "partial_failure"
    FAILED = "failed"


class HndlExposureCategory(StrEnum):
    """Distinguishes HNDL exposure mechanisms rather than flattening all algorithms."""

    KEY_ESTABLISHMENT_CONFIDENTIALITY = "key_establishment_confidentiality"
    SYMMETRIC_ENCRYPTION_CHAIN = "symmetric_encryption_chain"
    DIGITAL_SIGNATURE_PKI = "digital_signature_pki"
    CRYPTOGRAPHIC_LIBRARY_DEPENDENCY = "cryptographic_library_dependency"
    UNKNOWN_EXPOSURE = "unknown_exposure"


class DataSensitivityTier(StrEnum):
    """Organizational data sensitivity classification."""

    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"
    CRITICAL_REGULATED = "critical_regulated"
    UNKNOWN = "unknown"


class AssetCriticalityTier(StrEnum):
    """Business/operational criticality of the system or asset."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"
    UNKNOWN = "unknown"


class ExternalExposureLevel(StrEnum):
    """Operational network/harvesting exposure context."""

    INTERNAL_ISOLATED = "internal_isolated"
    INTERNAL_SEGMENTED = "internal_segmented"
    PARTNER_EXPOSED = "partner_exposed"
    PUBLIC_INTERNET = "public_internet"
    UNKNOWN = "unknown"


class ConfidenceLevel(StrEnum):
    """Qualitative confidence tier paired with the 0..100 numeric confidence dimension."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INSUFFICIENT_EVIDENCE = "insufficient_evidence"


class HndlDimensionName(StrEnum):
    """Independent, non-collapsed HNDL risk assessment dimensions."""

    CRYPTOGRAPHIC_QUANTUM_VULNERABILITY = "cryptographic_quantum_vulnerability"
    HNDL_DATA_EXPOSURE = "hndl_data_exposure"
    BUSINESS_IMPACT = "business_impact"
    MIGRATION_URGENCY = "migration_urgency"
    ASSESSMENT_CONFIDENCE = "assessment_confidence"


class HndlRecommendationCategory(StrEnum):
    """Categories of evidence-linked HNDL remediation guidance (planning deferred to Phase 5)."""

    PRIORITIZE_KEY_ESTABLISHMENT_MIGRATION = "prioritize_key_establishment_migration"
    REVIEW_LONG_LIVED_ENCRYPTED_DATA = "review_long_lived_encrypted_data"
    PLAN_PQC_SIGNATURE_PKI_MIGRATION = "plan_pqc_signature_pki_migration"
    INVESTIGATE_UNKNOWN_CRYPTO_ASSET = "investigate_unknown_crypto_asset"
    OBTAIN_CONFIDENTIALITY_LIFETIME_EVIDENCE = "obtain_confidentiality_lifetime_evidence"
    REVIEW_MIGRATION_DEPENDENCY_CONSTRAINTS = "review_migration_dependency_constraints"
    MAINTAIN_HYBRID_ANTI_DOWNGRADE_CONTROLS = "maintain_hybrid_anti_downgrade_controls"


def _safe_identifier(value: str, *, field_name: str, max_length: int) -> str:
    try:
        return validate_identifier(value, field_name=field_name, max_length=max_length)
    except ValidationDomainError as exc:
        raise ValueError(exc.message) from exc


def _safe_optional_identifier(value: str | None, *, field_name: str, max_length: int) -> str | None:
    try:
        return validate_optional_identifier(value, field_name=field_name, max_length=max_length)
    except ValidationDomainError as exc:
        raise ValueError(exc.message) from exc


class AssetBusinessContextInput(BaseModel):
    """Organization-supplied business, data sensitivity, and confidentiality lifetime context."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    asset_id: UUID | None = Field(
        default=None,
        description="Optional asset UUID overriding context for one specific discovered asset.",
    )
    data_sensitivity: DataSensitivityTier = DataSensitivityTier.UNKNOWN
    confidentiality_lifetime_years: float | None = Field(
        default=None,
        ge=0.0,
        le=200.0,
        description=(
            "Policy/organization-supplied duration (years) for which encrypted data must remain "
            "confidential. Omit (None) when unknown; never guessed automatically."
        ),
    )
    expected_migration_years: float | None = Field(
        default=None,
        ge=0.0,
        le=100.0,
        description="Organization-estimated years until PQC/hybrid migration completes.",
    )
    asset_criticality: AssetCriticalityTier = AssetCriticalityTier.UNKNOWN
    external_exposure: ExternalExposureLevel = ExternalExposureLevel.UNKNOWN
    data_retention_classification: str | None = Field(
        default=None,
        min_length=1,
        max_length=128,
    )
    workload_depends_on_vulnerable_kem: bool | None = Field(
        default=None,
        description=(
            "Explicit attestation of whether symmetric encryption keys for this workload rely on "
            "quantum-vulnerable key establishment/wrapping."
        ),
    )
    migration_constraints: tuple[str, ...] = Field(
        default=(),
        max_length=MAX_HNDL_CONSTRAINTS_PER_ASSET,
        description="Known technical/vendor/compliance constraints delaying PQC migration.",
    )

    @field_validator("confidentiality_lifetime_years", "expected_migration_years")
    @classmethod
    def _validate_finite_years(cls, value: float | None, info: Any) -> float | None:
        if value is None:
            return None
        try:
            return ensure_finite_float(value, field_label=str(info.field_name))
        except ValidationDomainError as exc:
            raise ValueError(exc.message) from exc

    @field_validator("data_retention_classification")
    @classmethod
    def _validate_retention(cls, value: str | None) -> str | None:
        return _safe_optional_identifier(
            value, field_name="data_retention_classification", max_length=128
        )

    @field_validator("migration_constraints")
    @classmethod
    def _validate_constraints(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if len(value) > MAX_HNDL_CONSTRAINTS_PER_ASSET:
            raise ValueError(
                f"migration_constraints must have at most {MAX_HNDL_CONSTRAINTS_PER_ASSET} items."
            )
        cleaned: list[str] = []
        seen: set[str] = set()
        for entry in value:
            norm = _safe_identifier(entry, field_name="migration_constraint", max_length=128)
            if norm not in seen:
                seen.add(norm)
                cleaned.append(norm)
        return tuple(cleaned)


class HndlRiskAssessmentRequest(BaseModel):
    """Command contract for initiating a deterministic HNDL risk assessment."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    snapshot_id: UUID | None = Field(
        default=None,
        description="Discovery CBOM snapshot ID when assessing a full snapshot.",
    )
    asset_id: UUID | None = Field(
        default=None,
        description="Discovery asset ID when assessing a single cryptographic asset.",
    )
    policy_id: UUID | None = Field(
        default=None,
        description=(
            "Explicit persisted HNDL risk policy version ID. When omitted, resolves the tenant's "
            "active default policy or explicitly labeled baseline methodology."
        ),
    )
    default_context: AssetBusinessContextInput = Field(
        default_factory=AssetBusinessContextInput,
        description="Default business/lifetime context applied when no per-asset override exists.",
    )
    asset_contexts: tuple[AssetBusinessContextInput, ...] = Field(
        default=(),
        max_length=MAX_HNDL_ASSET_CONTEXTS,
        description="Optional per-asset business/confidentiality context overrides.",
    )
    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("request_id")
    @classmethod
    def _validate_request_id(cls, value: str | None) -> str | None:
        return _safe_optional_identifier(value, field_name="request_id", max_length=64)

    @model_validator(mode="after")
    def _validate_target_selection(self) -> HndlRiskAssessmentRequest:
        if (self.snapshot_id is None and self.asset_id is None) or (
            self.snapshot_id is not None and self.asset_id is not None
        ):
            raise ValueError("Exactly one of 'snapshot_id' or 'asset_id' must be provided.")
        if self.default_context.asset_id is not None:
            raise ValueError("default_context.asset_id must be None.")
        seen_ids: set[UUID] = set()
        for ctx in self.asset_contexts:
            if ctx.asset_id is None:
                raise ValueError("Every entry in asset_contexts must specify 'asset_id'.")
            if ctx.asset_id in seen_ids:
                raise ValueError("asset_contexts must not contain duplicate asset_id entries.")
            seen_ids.add(ctx.asset_id)
        return self


class HndlReassessmentRequest(BaseModel):
    """Command contract for reassessing an existing HNDL assessment after updates."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    policy_id: UUID | None = Field(
        default=None,
        description="Target policy ID for reassessment (defaults to active/baseline policy).",
    )
    default_context: AssetBusinessContextInput | None = Field(
        default=None,
        description="Updated default context; omits to preserve prior context if applicable.",
    )
    asset_contexts: tuple[AssetBusinessContextInput, ...] = Field(
        default=(),
        max_length=MAX_HNDL_ASSET_CONTEXTS,
    )
    reason: str = Field(
        default="policy_or_evidence_update",
        min_length=1,
        max_length=256,
    )
    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("reason")
    @classmethod
    def _validate_reason(cls, value: str) -> str:
        return _safe_identifier(value, field_name="reason", max_length=256)

    @field_validator("request_id")
    @classmethod
    def _validate_request_id(cls, value: str | None) -> str | None:
        return _safe_optional_identifier(value, field_name="request_id", max_length=64)

    @model_validator(mode="after")
    def _validate_contexts(self) -> HndlReassessmentRequest:
        if self.default_context is not None and self.default_context.asset_id is not None:
            raise ValueError("default_context.asset_id must be None.")
        seen_ids: set[UUID] = set()
        for ctx in self.asset_contexts:
            if ctx.asset_id is None:
                raise ValueError("Every entry in asset_contexts must specify 'asset_id'.")
            if ctx.asset_id in seen_ids:
                raise ValueError("asset_contexts must not contain duplicate asset_id entries.")
            seen_ids.add(ctx.asset_id)
        return self


class HndlRiskFactor(BaseModel):
    """Explainable factor contribution tied to observed, inferred, assumed, or missing evidence."""

    model_config = ConfigDict(frozen=True)

    factor_key: str = Field(min_length=1, max_length=64)
    dimension: HndlDimensionName
    label: str = Field(min_length=1, max_length=128)
    raw_score: float = Field(ge=0.0, le=100.0)
    weight: float = Field(ge=0.0, le=1.0)
    weighted_contribution: float = Field(ge=0.0, le=100.0)
    evidence_status: Literal["observed", "inferred", "assumed", "missing", "conflicting"]
    explanation: str = Field(min_length=1, max_length=1024)
    evidence_refs: tuple[str, ...] = ()


class HndlDimensionScore(BaseModel):
    """Standalone, explainable score for one HNDL risk dimension."""

    model_config = ConfigDict(frozen=True)

    dimension: HndlDimensionName
    score: float = Field(ge=0.0, le=100.0)
    level: RiskSeverity
    confidence: ConfidenceLevel
    rationale: str = Field(min_length=1, max_length=1024)
    assumptions: tuple[str, ...] = ()


class HndlConfidentialityEvaluation(BaseModel):
    """Structured HNDL confidentiality-lifetime and exposure evaluation result."""

    model_config = ConfigDict(frozen=True)

    data_sensitivity: DataSensitivityTier
    confidentiality_lifetime_years: float | None = None
    expected_migration_years: float | None = None
    protection_relies_on_quantum_vulnerable_pkc: bool | None = None
    long_lived_hndl_exposure: bool | None = None
    status: Literal["exposed", "mitigated", "indeterminate", "conflicting", "non_confidentiality"]
    conflicts: tuple[str, ...] = ()
    missing_evidence: tuple[str, ...] = ()
    explanation: str = Field(min_length=1, max_length=1024)


class HndlRecommendation(BaseModel):
    """Evidence-linked remediation guidance derived from findings (not migration planning)."""

    model_config = ConfigDict(frozen=True)

    category: HndlRecommendationCategory
    priority: RiskSeverity
    title: str = Field(min_length=1, max_length=160)
    rationale: str = Field(min_length=1, max_length=1024)
    evidence_refs: tuple[str, ...] = ()
    standards_refs: tuple[str, ...] = ()
    is_blocking_dependency: bool = False


class HndlAssetFinding(BaseModel):
    """Immutable asset-level HNDL risk assessment finding with full provenance."""

    model_config = ConfigDict(frozen=True)

    finding_id: UUID | None = None
    assessment_id: UUID | None = None
    tenant_id: str | None = None
    snapshot_id: UUID
    asset_id: UUID
    source_type: str
    source_location: str
    exposure_category: HndlExposureCategory
    normalized_algorithm: str
    primitive_role: PrimitiveRole
    cryptographic_mode: CryptographicMode
    readiness: QuantumReadinessStatus
    overall_severity: RiskSeverity
    confidence_level: ConfidenceLevel

    # Five independent, non-collapsed dimension scores (0..100)
    quantum_vulnerability_score: float = Field(ge=0.0, le=100.0)
    hndl_data_exposure_score: float = Field(ge=0.0, le=100.0)
    business_impact_score: float = Field(ge=0.0, le=100.0)
    migration_urgency_score: float = Field(ge=0.0, le=100.0)
    confidence_score: float = Field(ge=0.0, le=100.0)

    dimension_scores: dict[HndlDimensionName, HndlDimensionScore]
    confidentiality_evaluation: HndlConfidentialityEvaluation
    factors: tuple[HndlRiskFactor, ...]
    recommendations: tuple[HndlRecommendation, ...]
    missing_evidence: tuple[str, ...] = ()
    conflicting_evidence: tuple[str, ...] = ()
    assumptions: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()
    standards_references: tuple[StandardsReference, ...] = ()
    evidence_metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime | None = None

    @field_validator("evidence_metadata")
    @classmethod
    def _validate_evidence(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            return sanitize_evidence_metadata(value, field_label="finding.evidence_metadata")
        except ValidationDomainError as exc:
            raise ValueError(exc.message) from exc


class HndlRiskAssessmentSummary(BaseModel):
    """Non-collapsed summary of an HNDL risk assessment run."""

    model_config = ConfigDict(frozen=True)

    assessment_id: UUID
    tenant_id: str
    snapshot_id: UUID | None = None
    target_asset_id: UUID | None = None
    assessment_scope: Literal["snapshot", "asset"]
    status: HndlAssessmentStatus
    policy_id: UUID | None = None
    policy_name: str
    policy_version: str
    methodology_version: str
    total_assets_in_scope: int = Field(ge=0)
    assessed_asset_count: int = Field(ge=0)
    failed_asset_count: int = Field(ge=0)
    dimension_averages: dict[str, float]
    dimension_maxima: dict[str, float]
    severity_counts: dict[str, int]
    exposure_category_counts: dict[str, int]
    confidence_counts: dict[str, int]
    unknown_or_insufficient_count: int = Field(ge=0)
    long_lived_exposed_count: int = Field(ge=0)
    priority_recommendations: tuple[HndlRecommendation, ...] = ()
    standards_references: tuple[StandardsReference, ...] = ()
    methodology_notes: tuple[str, ...] = ()


class HndlRiskAssessment(BaseModel):
    """Persisted HNDL risk assessment execution record."""

    model_config = ConfigDict(frozen=True)

    assessment_id: UUID
    tenant_id: str
    snapshot_id: UUID | None = None
    target_asset_id: UUID | None = None
    assessment_scope: Literal["snapshot", "asset"]
    policy_id: UUID | None = None
    policy_name: str
    policy_version: str
    methodology_version: str
    status: HndlAssessmentStatus
    request_id: str
    actor_id: str | None = None
    parent_assessment_id: UUID | None = None
    reassessment_reason: str | None = None
    total_assets_in_scope: int = Field(ge=0)
    assessed_asset_count: int = Field(ge=0)
    failed_asset_count: int = Field(ge=0)
    summary_dimensions: dict[str, Any]
    risk_summary: dict[str, Any]
    methodology_metadata: dict[str, Any]
    standards_references: tuple[StandardsReference, ...] = ()
    error_summary: str | None = None
    created_at: datetime
    updated_at: datetime
    findings: tuple[HndlAssetFinding, ...] = ()


class PersistedHndlPolicy(BaseModel):
    """Immutable persisted HNDL risk policy version."""

    model_config = ConfigDict(frozen=True)

    policy_id: UUID
    tenant_id: str
    policy_name: str
    policy_version: str
    methodology_version: str
    is_active: bool
    policy_config: dict[str, Any]
    created_by_actor_id: str | None = None
    created_at: datetime
    updated_at: datetime


class HndlAssetRiskDelta(BaseModel):
    """Change in HNDL risk posture for one asset between baseline and target assessments."""

    model_config = ConfigDict(frozen=True)

    asset_id: UUID
    baseline_asset_id: UUID | None = None
    target_asset_id: UUID | None = None
    logical_asset_key: str | None = None
    normalized_algorithm: str
    source_location: str
    change_type: Literal["new_risk", "resolved_risk", "escalated", "deescalated", "unchanged"]
    baseline_severity: RiskSeverity | None = None
    target_severity: RiskSeverity | None = None
    baseline_urgency_score: float | None = None
    target_urgency_score: float | None = None
    urgency_score_delta: float | None = None
    explanation: str


class HndlAssessmentComparison(BaseModel):
    """Historical comparison between two tenant-owned HNDL risk assessments."""

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    baseline_assessment_id: UUID
    target_assessment_id: UUID
    baseline_policy_version: str
    target_policy_version: str
    baseline_methodology_version: str
    target_methodology_version: str
    policy_changed: bool
    methodology_changed: bool
    newly_discovered_risks: tuple[HndlAssetRiskDelta, ...]
    resolved_risks: tuple[HndlAssetRiskDelta, ...]
    escalated_risks: tuple[HndlAssetRiskDelta, ...]
    deescalated_risks: tuple[HndlAssetRiskDelta, ...]
    unchanged_count: int = Field(ge=0)
    dimension_deltas: dict[str, float]
    methodology_notes: tuple[str, ...] = ()


class HndlRiskPort(Protocol):
    """Public cross-module service boundary for HNDL risk assessments."""

    def get_assessment_summary(
        self,
        assessment_id: UUID,
        *,
        tenant_id: str,
        context: CorrelationContext,
    ) -> HndlRiskAssessmentSummary | None: ...
