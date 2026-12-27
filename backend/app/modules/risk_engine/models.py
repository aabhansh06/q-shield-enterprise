"""SQLAlchemy 2.x persistence models for the HNDL Risk Assessment Engine."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Float,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import JSONB_VARIANT, Base, TimestampMixin


class HndlRiskPolicyModel(Base, TimestampMixin):
    """Tenant-scoped, versioned declarative HNDL risk assessment policy."""

    __tablename__ = "hndl_risk_policies"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "policy_name",
            "policy_version",
            name="uq_hndl_risk_policies_tenant_name_version",
        ),
        UniqueConstraint(
            "tenant_id",
            "id",
            name="uq_hndl_risk_policies_tenant_id_id",
        ),
        CheckConstraint(
            "char_length(btrim(tenant_id)) > 0",
            name="tenant_id_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(policy_name)) > 0",
            name="policy_name_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(policy_version)) > 0",
            name="policy_version_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(methodology_version)) > 0",
            name="methodology_version_non_empty",
        ),
        Index(
            "ix_hndl_risk_policies_tenant_name_active",
            "tenant_id",
            "policy_name",
            "is_active",
        ),
        Index(
            "uq_hndl_risk_policies_active_tenant_name",
            "tenant_id",
            "policy_name",
            unique=True,
            postgresql_where=text("is_active IS TRUE"),
            sqlite_where=text("is_active IS TRUE"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    policy_name: Mapped[str] = mapped_column(String(128), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False)
    methodology_version: Mapped[str] = mapped_column(String(64), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    policy_config: Mapped[dict[str, Any]] = mapped_column(JSONB_VARIANT, nullable=False)
    created_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)


class HndlRiskAssessmentModel(Base, TimestampMixin):
    """Persisted HNDL risk assessment run bound strictly to tenant and Discovery references."""

    __tablename__ = "hndl_risk_assessments"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "id",
            name="uq_hndl_risk_assessments_tenant_id_id",
        ),
        UniqueConstraint(
            "tenant_id",
            "request_id",
            name="uq_hndl_risk_assessments_tenant_request_id",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["hndl_risk_policies.tenant_id", "hndl_risk_policies.id"],
            ondelete="RESTRICT",
            name="fk_hndl_risk_assessments_tenant_policy",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["cbom_snapshots.tenant_id", "cbom_snapshots.id"],
            ondelete="RESTRICT",
            name="fk_hndl_risk_assessments_tenant_snapshot",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "target_asset_id"],
            ["crypto_assets.tenant_id", "crypto_assets.id"],
            ondelete="RESTRICT",
            name="fk_hndl_risk_assessments_tenant_target_asset",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "parent_assessment_id"],
            ["hndl_risk_assessments.tenant_id", "hndl_risk_assessments.id"],
            ondelete="RESTRICT",
            name="fk_hndl_risk_assessments_tenant_parent",
        ),
        CheckConstraint(
            "char_length(btrim(tenant_id)) > 0",
            name="tenant_id_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(policy_name)) > 0",
            name="policy_name_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(policy_version)) > 0",
            name="policy_version_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(methodology_version)) > 0",
            name="methodology_version_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(request_id)) > 0",
            name="request_id_non_empty",
        ),
        CheckConstraint(
            "assessment_scope IN ('snapshot', 'asset')",
            name="assessment_scope_allowed",
        ),
        CheckConstraint(
            "status IN ('pending', 'running', 'completed', 'partial_failure', 'failed')",
            name="status_allowed",
        ),
        CheckConstraint(
            "total_assets_in_scope >= 0",
            name="total_assets_non_neg",
        ),
        CheckConstraint(
            "assessed_asset_count >= 0",
            name="assessed_assets_non_neg",
        ),
        CheckConstraint(
            "failed_asset_count >= 0",
            name="failed_assets_non_neg",
        ),
        CheckConstraint(
            "(assessment_scope = 'snapshot' AND snapshot_id IS NOT NULL "
            "AND target_asset_id IS NULL) OR "
            "(assessment_scope = 'asset' AND snapshot_id IS NOT NULL "
            "AND target_asset_id IS NOT NULL)",
            name="scope_targets_consistent",
        ),
        Index("ix_hndl_risk_assessments_tenant_created", "tenant_id", "created_at"),
        Index("ix_hndl_risk_assessments_tenant_snapshot", "tenant_id", "snapshot_id"),
        Index("ix_hndl_risk_assessments_tenant_status", "tenant_id", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    snapshot_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    target_asset_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    assessment_scope: Mapped[str] = mapped_column(String(32), nullable=False)
    policy_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    policy_name: Mapped[str] = mapped_column(String(128), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False)
    methodology_version: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_snapshot: Mapped[dict[str, Any]] = mapped_column(
        JSONB_VARIANT,
        nullable=False,
        default=dict,
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    parent_assessment_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    reassessment_reason: Mapped[str | None] = mapped_column(String(256), nullable=True)
    total_assets_in_scope: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    assessed_asset_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    failed_asset_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    summary_dimensions: Mapped[dict[str, Any]] = mapped_column(
        JSONB_VARIANT,
        nullable=False,
        default=dict,
    )
    risk_summary: Mapped[dict[str, Any]] = mapped_column(
        JSONB_VARIANT,
        nullable=False,
        default=dict,
    )
    methodology_metadata: Mapped[dict[str, Any]] = mapped_column(
        JSONB_VARIANT,
        nullable=False,
        default=dict,
    )
    standards_references: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB_VARIANT,
        nullable=False,
        default=list,
    )
    error_summary: Mapped[str | None] = mapped_column(String(512), nullable=True)

    findings: Mapped[list[HndlAssetRiskFindingModel]] = relationship(
        back_populates="assessment",
        foreign_keys="[HndlAssetRiskFindingModel.assessment_id]",
        overlaps="findings",
    )


class HndlAssetRiskFindingModel(Base, TimestampMixin):
    """Persisted asset-level HNDL risk finding linked to snapshot and Discovery asset."""

    __tablename__ = "hndl_asset_risk_findings"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "assessment_id",
            "asset_id",
            name="uq_hndl_findings_tenant_assess_asset",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "assessment_id"],
            ["hndl_risk_assessments.tenant_id", "hndl_risk_assessments.id"],
            ondelete="RESTRICT",
            name="fk_hndl_findings_tenant_assessment",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["cbom_snapshots.tenant_id", "cbom_snapshots.id"],
            ondelete="RESTRICT",
            name="fk_hndl_findings_tenant_snapshot",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["crypto_assets.tenant_id", "crypto_assets.id"],
            ondelete="RESTRICT",
            name="fk_hndl_findings_tenant_asset",
        ),
        CheckConstraint(
            "char_length(btrim(tenant_id)) > 0",
            name="tenant_id_non_empty",
        ),
        CheckConstraint(
            "quantum_vulnerability_score >= 0.0 AND quantum_vulnerability_score <= 100.0",
            name="quantum_vuln_score_bounds",
        ),
        CheckConstraint(
            "hndl_data_exposure_score >= 0.0 AND hndl_data_exposure_score <= 100.0",
            name="hndl_exposure_score_bounds",
        ),
        CheckConstraint(
            "business_impact_score >= 0.0 AND business_impact_score <= 100.0",
            name="business_impact_score_bounds",
        ),
        CheckConstraint(
            "migration_urgency_score >= 0.0 AND migration_urgency_score <= 100.0",
            name="migration_urgency_score_bounds",
        ),
        CheckConstraint(
            "confidence_score >= 0.0 AND confidence_score <= 100.0",
            name="confidence_score_bounds",
        ),
        CheckConstraint(
            "overall_severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="overall_severity_allowed",
        ),
        CheckConstraint(
            "confidence_level IN ('high', 'medium', 'low', 'insufficient_evidence')",
            name="confidence_level_allowed",
        ),
        CheckConstraint(
            "exposure_category IN ('key_establishment_confidentiality', "
            "'symmetric_encryption_chain', 'digital_signature_pki', "
            "'cryptographic_library_dependency', 'unknown_exposure')",
            name="exposure_category_allowed",
        ),
        CheckConstraint(
            "primitive_role IN ('kem', 'key_agreement', 'hybrid_key_agreement', "
            "'key_transport', 'asymmetric_encryption', 'digital_signature', "
            "'symmetric_aead', 'kdf', 'hash', 'other')",
            name="primitive_role_allowed",
        ),
        CheckConstraint(
            "cryptographic_mode IN ('classical', 'hybrid', 'post_quantum', 'unknown')",
            name="cryptographic_mode_allowed",
        ),
        CheckConstraint(
            "readiness IN ('quantum_safe', 'hybrid', 'quantum_vulnerable', 'unknown')",
            name="readiness_allowed",
        ),
        Index("ix_hndl_findings_tenant_assessment", "tenant_id", "assessment_id"),
        Index("ix_hndl_findings_tenant_asset", "tenant_id", "asset_id"),
        Index("ix_hndl_findings_tenant_severity", "tenant_id", "overall_severity"),
        Index("ix_hndl_findings_tenant_exposure", "tenant_id", "exposure_category"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    assessment_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    snapshot_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    asset_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False)
    source_location: Mapped[str] = mapped_column(String(512), nullable=False)
    exposure_category: Mapped[str] = mapped_column(String(64), nullable=False)
    normalized_algorithm: Mapped[str] = mapped_column(String(128), nullable=False)
    primitive_role: Mapped[str] = mapped_column(String(64), nullable=False)
    cryptographic_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    readiness: Mapped[str] = mapped_column(String(32), nullable=False)
    overall_severity: Mapped[str] = mapped_column(String(32), nullable=False)
    confidence_level: Mapped[str] = mapped_column(String(32), nullable=False)

    quantum_vulnerability_score: Mapped[float] = mapped_column(Float, nullable=False)
    hndl_data_exposure_score: Mapped[float] = mapped_column(Float, nullable=False)
    business_impact_score: Mapped[float] = mapped_column(Float, nullable=False)
    migration_urgency_score: Mapped[float] = mapped_column(Float, nullable=False)
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False)

    dimension_scores: Mapped[dict[str, Any]] = mapped_column(
        JSONB_VARIANT,
        nullable=False,
        default=dict,
    )
    confidentiality_evaluation: Mapped[dict[str, Any]] = mapped_column(
        JSONB_VARIANT,
        nullable=False,
        default=dict,
    )
    factors: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB_VARIANT,
        nullable=False,
        default=list,
    )
    recommendations: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB_VARIANT,
        nullable=False,
        default=list,
    )
    missing_evidence: Mapped[list[str]] = mapped_column(
        JSONB_VARIANT,
        nullable=False,
        default=list,
    )
    conflicting_evidence: Mapped[list[str]] = mapped_column(
        JSONB_VARIANT,
        nullable=False,
        default=list,
    )
    assumptions: Mapped[list[str]] = mapped_column(
        JSONB_VARIANT,
        nullable=False,
        default=list,
    )
    evidence_refs: Mapped[list[str]] = mapped_column(
        JSONB_VARIANT,
        nullable=False,
        default=list,
    )
    standards_references: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB_VARIANT,
        nullable=False,
        default=list,
    )
    evidence_metadata: Mapped[dict[str, Any]] = mapped_column(
        JSONB_VARIANT,
        nullable=False,
        default=dict,
    )

    assessment: Mapped[HndlRiskAssessmentModel] = relationship(
        back_populates="findings",
        foreign_keys="[HndlAssetRiskFindingModel.assessment_id]",
    )
