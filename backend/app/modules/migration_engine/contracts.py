"""Public contracts and immutable DTOs for PQC Migration Planning & Crypto Agility."""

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
from app.modules.risk_engine import StandardsReference

MAX_MIGRATION_SNAPSHOT_ASSETS = 5_000
MAX_MIGRATION_INLINE_ITEMS = 200
MAX_AGILITY_RULES = 256
MAX_PROVIDER_CAPABILITIES = 128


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


class MigrationDecisionType(StrEnum):
    """Policy-driven migration action classification for a cryptographic asset."""

    MIGRATE_TO_PQC = "migrate_to_pqc"
    HYBRID_TRANSITION = "hybrid_transition"
    RETAIN_WITH_JUSTIFICATION = "retain_with_justification"
    REPLACE_OR_UPGRADE = "replace_or_upgrade"
    MITIGATE_AND_REASSESS = "mitigate_and_reassess"
    MANUAL_REVIEW = "manual_review"


class MigrationStage(StrEnum):
    """Canonical enterprise PQC migration lifecycle stages."""

    DISCOVERY_VALIDATION = "discovery_validation"
    INVENTORY_AND_CLASSIFICATION = "inventory_and_classification"
    DEPENDENCY_ANALYSIS = "dependency_analysis"
    CRYPTO_AGILITY_PREPARATION = "crypto_agility_preparation"
    HYBRID_TRANSITION = "hybrid_transition"
    PQC_MIGRATION = "pqc_migration"
    INTEROPERABILITY_VALIDATION = "interoperability_validation"
    PRODUCTION_READINESS_REVIEW = "production_readiness_review"
    COMPLETED = "completed"


class MigrationPlanStatus(StrEnum):
    """Controlled lifecycle states for a tenant-scoped migration plan."""

    DRAFT = "draft"
    IN_REVIEW = "in_review"
    APPROVED = "approved"
    EXECUTING = "executing"
    REASSESSMENT_REQUIRED = "reassessment_required"
    COMPLETED = "completed"
    SUPERSEDED = "superseded"
    ARCHIVED = "archived"


VALID_PLAN_TRANSITIONS: dict[MigrationPlanStatus, frozenset[MigrationPlanStatus]] = {
    MigrationPlanStatus.DRAFT: frozenset(
        {
            MigrationPlanStatus.IN_REVIEW,
            MigrationPlanStatus.REASSESSMENT_REQUIRED,
            MigrationPlanStatus.ARCHIVED,
        }
    ),
    MigrationPlanStatus.IN_REVIEW: frozenset(
        {
            MigrationPlanStatus.DRAFT,
            MigrationPlanStatus.APPROVED,
            MigrationPlanStatus.REASSESSMENT_REQUIRED,
            MigrationPlanStatus.ARCHIVED,
        }
    ),
    MigrationPlanStatus.APPROVED: frozenset(
        {
            MigrationPlanStatus.EXECUTING,
            MigrationPlanStatus.IN_REVIEW,
            MigrationPlanStatus.REASSESSMENT_REQUIRED,
            MigrationPlanStatus.SUPERSEDED,
            MigrationPlanStatus.ARCHIVED,
        }
    ),
    MigrationPlanStatus.EXECUTING: frozenset(
        {
            MigrationPlanStatus.COMPLETED,
            MigrationPlanStatus.REASSESSMENT_REQUIRED,
            MigrationPlanStatus.SUPERSEDED,
            MigrationPlanStatus.ARCHIVED,
        }
    ),
    MigrationPlanStatus.REASSESSMENT_REQUIRED: frozenset(
        {
            MigrationPlanStatus.SUPERSEDED,
            MigrationPlanStatus.ARCHIVED,
        }
    ),
    MigrationPlanStatus.COMPLETED: frozenset(
        {
            MigrationPlanStatus.SUPERSEDED,
            MigrationPlanStatus.ARCHIVED,
            MigrationPlanStatus.REASSESSMENT_REQUIRED,
        }
    ),
    MigrationPlanStatus.SUPERSEDED: frozenset({MigrationPlanStatus.ARCHIVED}),
    MigrationPlanStatus.ARCHIVED: frozenset(),
}


class AlgorithmLifecycleState(StrEnum):
    """Crypto-agility organizational lifecycle posture for a cryptographic primitive."""

    APPROVED = "approved"
    HYBRID_TRANSITION_ONLY = "hybrid_transition_only"
    DEPRECATED = "deprecated"
    RESTRICTED = "restricted"
    PROHIBITED = "prohibited"
    UNCLASSIFIED = "unclassified"


class DependencyNodeKind(StrEnum):
    """Normalized entity categories inside a migration dependency graph."""

    APPLICATION_WORKLOAD = "application_workload"
    CRYPTOGRAPHIC_LIBRARY = "cryptographic_library"
    KEY_MANAGEMENT_SYSTEM = "key_management_system"
    TLS_CONFIGURATION = "tls_configuration"
    CERTIFICATE_PKI = "certificate_pki"
    ALGORITHM_PRIMITIVE = "algorithm_primitive"
    SERVICE_COMPONENT = "service_component"


class DependencyEdgeType(StrEnum):
    """Explicit evidence-backed relationship types between migration nodes."""

    CBOM_DEPENDENCY = "cbom_dependency"
    CBOM_PROVIDES = "cbom_provides"
    WORKLOAD_OWNERSHIP = "workload_ownership"
    TLS_CIPHER_KEY_EXCHANGE_CHAIN = "tls_cipher_key_exchange_chain"
    CERTIFICATE_SIGNING_CHAIN = "certificate_signing_chain"
    LIBRARY_RUNTIME_CONTEXT = "library_runtime_context"
    KMS_KEY_CUSTODY = "kms_key_custody"
    BLOCKED_BY_CAPABILITY = "blocked_by_capability"


class BlockerCategory(StrEnum):
    """Categorized migration blockers requiring engineering or PKI resolution."""

    MISSING_PROVIDER_CAPABILITY = "missing_provider_capability"
    AMBIGUOUS_DEPENDENCY = "ambiguous_dependency"
    UNKNOWN_OR_CONFLICTING_EVIDENCE = "unknown_or_conflicting_evidence"
    UNVERIFIED_PKI_ISSUER = "unverified_pki_issuer"
    TLS_DOWNGRADE_OR_GROUP_INCOMPATIBILITY = "tls_downgrade_or_group_incompatibility"
    SYMMETRIC_KEM_CHAIN_MISSING = "symmetric_kem_chain_missing"
    PROHIBITED_OR_DEPRECATED_PRIMITIVE = "prohibited_or_deprecated_primitive"
    STALE_SOURCE_EVIDENCE = "stale_source_evidence"
    EXTERNAL_MIGRATION_CONSTRAINT = "external_migration_constraint"


class MigrationDependencyNode(BaseModel):
    """Structured node inside the cryptographic migration dependency graph."""

    model_config = ConfigDict(frozen=True)

    node_id: str = Field(min_length=1, max_length=256)
    node_kind: DependencyNodeKind
    label: str = Field(min_length=1, max_length=256)
    asset_id: UUID | None = None
    bom_ref: str | None = Field(default=None, max_length=256)
    normalized_algorithm: str | None = Field(default=None, max_length=128)
    primitive_role: PrimitiveRole | None = None
    readiness: QuantumReadinessStatus | None = None
    source_location: str | None = Field(default=None, max_length=512)
    shared_component: bool = False
    wave_order: int = Field(default=0, ge=0)


class MigrationDependencyEdge(BaseModel):
    """Evidence-backed directed edge representing dependency or blocking order."""

    model_config = ConfigDict(frozen=True)

    source_node_id: str = Field(min_length=1, max_length=256)
    target_node_id: str = Field(min_length=1, max_length=256)
    edge_type: DependencyEdgeType
    is_ambiguous: bool = False
    evidence_basis: str = Field(min_length=1, max_length=512)
    metadata: dict[str, Any] = Field(default_factory=dict)


class MigrationBlockerRecord(BaseModel):
    """Explainable migration blocker linked to evidence and resolution criteria."""

    model_config = ConfigDict(frozen=True)

    blocker_id: UUID | None = None
    blocker_key: str = Field(min_length=1, max_length=128)
    category: BlockerCategory
    severity: RiskSeverity
    asset_id: UUID | None = None
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1, max_length=1024)
    resolution_criteria: str = Field(min_length=1, max_length=1024)
    is_resolved: bool = False
    resolved_at: datetime | None = None
    resolved_by_actor_id: str | None = Field(default=None, max_length=128)
    resolution_notes: str | None = Field(default=None, max_length=1024)
    evidence_refs: tuple[str, ...] = ()


class MigrationDependencyGraph(BaseModel):
    """Complete structured dependency graph, wave ordering, and ambiguity inventory."""

    model_config = ConfigDict(frozen=True)

    snapshot_id: UUID
    nodes: tuple[MigrationDependencyNode, ...]
    edges: tuple[MigrationDependencyEdge, ...]
    total_nodes: int | None = Field(default=None, ge=0)
    total_edges: int | None = Field(default=None, ge=0)
    edge_limit: int | None = Field(default=None, ge=1)
    edge_offset: int = Field(default=0, ge=0)
    edges_truncated: bool = False
    shared_node_ids: tuple[str, ...] = ()
    recommended_sequence: tuple[str, ...] = ()
    cycle_detected: bool = False
    ambiguities: tuple[str, ...] = ()


class MigrationAssetDecision(BaseModel):
    """Immutable per-asset migration decision grounded in Crypto Engine, agility, and HNDL."""

    model_config = ConfigDict(frozen=True)

    decision_id: UUID | None = None
    plan_id: UUID | None = None
    plan_version_id: UUID | None = None
    tenant_id: str | None = None
    snapshot_id: UUID
    asset_id: UUID
    source_type: str
    source_location: str
    normalized_algorithm: str
    parameter_set: str | None = None
    primitive_role: PrimitiveRole
    cryptographic_mode: CryptographicMode
    readiness: QuantumReadinessStatus
    lifecycle_state: AlgorithmLifecycleState
    hndl_severity: RiskSeverity
    priority_rank: int = Field(ge=1)
    priority_score: float = Field(ge=0.0, le=100.0)
    decision: MigrationDecisionType
    target_stage: MigrationStage
    recommended_target_algorithm: str | None = Field(default=None, max_length=256)
    recommended_target_parameter_set: str | None = Field(default=None, max_length=128)
    target_primitive_role: PrimitiveRole | None = None
    provider_capability_verified: bool | None = None
    rationale: str = Field(min_length=1, max_length=2048)
    prerequisites: tuple[str, ...] = ()
    validation_requirements: tuple[str, ...] = ()
    rollback_requirements: tuple[str, ...] = ()
    blocker_keys: tuple[str, ...] = ()
    dependency_node_ids: tuple[str, ...] = ()
    assumptions: tuple[str, ...] = ()
    confidence_note: str = Field(min_length=1, max_length=512)
    evidence_refs: tuple[str, ...] = ()
    standards_references: tuple[StandardsReference, ...] = ()
    evidence_metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("priority_score")
    @classmethod
    def _validate_score(cls, value: float) -> float:
        try:
            return ensure_finite_float(value, field_label="priority_score")
        except ValidationDomainError as exc:
            raise ValueError(exc.message) from exc

    @field_validator("evidence_metadata")
    @classmethod
    def _validate_evidence(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            return sanitize_evidence_metadata(value, field_label="decision.evidence_metadata")
        except ValidationDomainError as exc:
            raise ValueError(exc.message) from exc


class MigrationRoadmapStageSummary(BaseModel):
    """Policy-driven roadmap stage grouping asset decisions, prerequisites, and gates."""

    model_config = ConfigDict(frozen=True)

    stage: MigrationStage
    order_index: int = Field(ge=1)
    objective: str
    asset_count: int = Field(ge=0)
    blocking_count: int = Field(ge=0)
    entry_criteria: tuple[str, ...] = ()
    exit_criteria: tuple[str, ...] = ()
    decision_breakdown: dict[str, int] = Field(default_factory=dict)
    top_asset_ids: tuple[UUID, ...] = ()


class MigrationAssessmentRequest(BaseModel):
    """Request contract for stateless or persisted snapshot migration assessment."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    snapshot_id: UUID
    risk_assessment_id: UUID | None = None
    policy_id: UUID | None = None
    agility_profile_id: UUID | None = None


class CreateMigrationPlanRequest(BaseModel):
    """Request contract for creating a versioned, tenant-isolated PQC migration plan."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    plan_name: str = Field(min_length=1, max_length=128)
    snapshot_id: UUID
    risk_assessment_id: UUID | None = None
    policy_id: UUID | None = None
    agility_profile_id: UUID | None = None
    request_id: str | None = Field(default=None, min_length=1, max_length=64)
    change_summary: str = Field(
        default="Initial PQC migration plan baseline.",
        min_length=1,
        max_length=256,
    )

    @field_validator("plan_name", "change_summary")
    @classmethod
    def _validate_names(cls, value: str, info: Any) -> str:
        max_len = 256 if info.field_name == "change_summary" else 128
        return _clean_ident(value, field_name=str(info.field_name), max_length=max_len)

    @field_validator("request_id")
    @classmethod
    def _validate_req_id(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="request_id", max_length=64)


class TransitionMigrationPlanRequest(BaseModel):
    """Controlled lifecycle state/stage transition request for a migration plan."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    target_status: MigrationPlanStatus
    target_stage: MigrationStage | None = None
    reason: str = Field(min_length=1, max_length=256)

    @field_validator("reason")
    @classmethod
    def _validate_reason(cls, value: str) -> str:
        return _clean_ident(value, field_name="reason", max_length=256)


class RefreshMigrationPlanRequest(BaseModel):
    """Request to regenerate a migration plan version from updated snapshot, risk, or policy."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    snapshot_id: UUID | None = None
    risk_assessment_id: UUID | None = None
    policy_id: UUID | None = None
    agility_profile_id: UUID | None = None
    change_summary: str = Field(
        default="Regenerated migration plan from updated evidence or policy.",
        min_length=1,
        max_length=256,
    )
    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("change_summary")
    @classmethod
    def _validate_summary(cls, value: str) -> str:
        return _clean_ident(value, field_name="change_summary", max_length=256)

    @field_validator("request_id")
    @classmethod
    def _validate_req_id(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="request_id", max_length=64)


class ResolveMigrationBlockerRequest(BaseModel):
    """Audited request to resolve an eligible non-algorithmic migration blocker."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    resolution_rationale: str = Field(min_length=8, max_length=1024)
    resolution_evidence_refs: tuple[str, ...] = Field(default=(), min_length=1, max_length=32)
    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("resolution_rationale")
    @classmethod
    def _validate_rationale(cls, value: str) -> str:
        return _clean_ident(value, field_name="resolution_rationale", max_length=1024)

    @field_validator("resolution_evidence_refs")
    @classmethod
    def _validate_evidence_refs(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        cleaned: list[str] = []
        for item in value:
            cleaned.append(
                _clean_ident(item, field_name="resolution_evidence_refs", max_length=256)
            )
        return tuple(dict.fromkeys(cleaned))

    @field_validator("request_id")
    @classmethod
    def _validate_blocker_req_id(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="request_id", max_length=64)


class MigrationAssessmentPreview(BaseModel):
    """Bounded deterministic migration assessment result (prior to or alongside plan saving)."""

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    snapshot_id: UUID
    risk_assessment_id: UUID | None = None
    policy_id: UUID | None = None
    policy_name: str
    policy_version: str
    agility_profile_id: UUID | None = None
    agility_profile_name: str
    agility_profile_version: str
    methodology_version: str
    total_assets_evaluated: int = Field(ge=0)
    total_blockers: int | None = Field(default=None, ge=0)
    decisions_truncated: bool = False
    blockers_truncated: bool = False
    decision_counts: dict[str, int]
    blocker_counts: dict[str, int]
    roadmap_stages: tuple[MigrationRoadmapStageSummary, ...]
    dependency_graph: MigrationDependencyGraph
    blockers: tuple[MigrationBlockerRecord, ...]
    decisions: tuple[MigrationAssetDecision, ...]
    standards_references: tuple[StandardsReference, ...] = ()
    methodology_notes: tuple[str, ...] = ()


class PersistedMigrationPolicy(BaseModel):
    """Immutable persisted migration planning policy version."""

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


class PersistedCryptoAgilityProfile(BaseModel):
    """Immutable persisted crypto-agility capability and lifecycle profile version."""

    model_config = ConfigDict(frozen=True)

    profile_id: UUID
    tenant_id: str
    profile_name: str
    profile_version: str
    is_active: bool
    profile_config: dict[str, Any]
    created_by_actor_id: str | None = None
    created_at: datetime
    updated_at: datetime


class MigrationPlanVersionSummary(BaseModel):
    """Immutable historical snapshot record of one migration plan version."""

    model_config = ConfigDict(frozen=True)

    plan_version_id: UUID
    plan_id: UUID
    tenant_id: str
    version_number: int = Field(ge=1)
    snapshot_id: UUID
    risk_assessment_id: UUID | None = None
    policy_id: UUID | None = None
    policy_name: str
    policy_version: str
    agility_profile_id: UUID | None = None
    agility_profile_name: str
    agility_profile_version: str
    methodology_version: str
    status_at_version: MigrationPlanStatus
    stage_at_version: MigrationStage
    change_summary: str
    roadmap_summary: dict[str, Any]
    dependency_summary: dict[str, Any]
    standards_references: tuple[StandardsReference, ...] = ()
    created_by_actor_id: str | None = None
    created_at: datetime


class MigrationPlanRecord(BaseModel):
    """Persisted tenant-scoped PQC migration plan header and summary state."""

    model_config = ConfigDict(frozen=True)

    plan_id: UUID
    tenant_id: str
    plan_name: str
    snapshot_id: UUID
    risk_assessment_id: UUID | None = None
    policy_id: UUID | None = None
    agility_profile_id: UUID | None = None
    current_version: int = Field(ge=1)
    current_version_id: UUID
    current_stage: MigrationStage
    status: MigrationPlanStatus
    reassessment_required: bool
    reassessment_reason: str | None = None
    total_assets_in_scope: int = Field(ge=0)
    blocker_count: int = Field(ge=0)
    decision_counts: dict[str, int]
    roadmap_stages: tuple[MigrationRoadmapStageSummary, ...]
    standards_references: tuple[StandardsReference, ...] = ()
    request_id: str
    created_by_actor_id: str | None = None
    updated_by_actor_id: str | None = None
    created_at: datetime
    updated_at: datetime


class MigrationDecisionDelta(BaseModel):
    """Asset decision change between baseline and target migration plan versions."""

    model_config = ConfigDict(frozen=True)

    logical_asset_key: str
    normalized_algorithm: str
    source_location: str
    change_type: Literal[
        "added",
        "removed",
        "decision_changed",
        "stage_or_target_changed",
        "ambiguous_duplicate",
    ]
    baseline_decision: MigrationDecisionType | None = None
    target_decision: MigrationDecisionType | None = None
    baseline_stage: MigrationStage | None = None
    target_stage: MigrationStage | None = None
    baseline_target_algorithm: str | None = None
    target_algorithm: str | None = None
    explanation: str


class MigrationPlanComparison(BaseModel):
    """Historical comparison between two tenant-owned migration plan versions."""

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    baseline_plan_id: UUID
    baseline_version: int
    target_plan_id: UUID
    target_version: int
    policy_changed: bool
    agility_profile_changed: bool
    decision_deltas: tuple[MigrationDecisionDelta, ...]
    total_deltas: int | None = Field(default=None, ge=0)
    delta_limit: int | None = Field(default=None, ge=1)
    delta_offset: int = Field(default=0, ge=0)
    deltas_truncated: bool = False
    unchanged_count: int = Field(ge=0)
    blocker_count_delta: int
    methodology_notes: tuple[str, ...] = ()


class MigrationPlanningPort(Protocol):
    """Public cross-module interface exposed by the Migration Planning Engine."""

    def get_plan_summary(
        self,
        plan_id: UUID,
        *,
        tenant_id: str,
        context: CorrelationContext,
    ) -> MigrationPlanRecord | None: ...


class PlanComparisonSelector(BaseModel):
    """Validated query parameters identifying two tenant-owned plan versions to compare."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    baseline_plan_id: UUID
    target_plan_id: UUID
    baseline_version: int | None = Field(default=None, ge=1)
    target_version: int | None = Field(default=None, ge=1)

    @model_validator(mode="after")
    def _validate_versions(self) -> PlanComparisonSelector:
        if (
            self.baseline_plan_id == self.target_plan_id
            and self.baseline_version is not None
            and self.target_version is not None
            and self.baseline_version == self.target_version
        ):
            raise ValueError("Cannot compare an identical plan_id and version against itself.")
        return self
