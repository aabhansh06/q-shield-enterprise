"""SQLAlchemy 2.x persistence models for the PQC Migration Planning & Crypto Agility Engine."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import JSONB_VARIANT, Base, TimestampMixin


class MigrationPolicyModel(Base, TimestampMixin):
    """Tenant-scoped, immutable versioned PQC migration planning policy."""

    __tablename__ = "migration_policies"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "policy_name",
            "policy_version",
            name="uq_migration_policies_tenant_name_version",
        ),
        UniqueConstraint("tenant_id", "id", name="uq_migration_policies_tenant_id_id"),
        CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        CheckConstraint("char_length(btrim(policy_name)) > 0", name="policy_name_non_empty"),
        CheckConstraint("char_length(btrim(policy_version)) > 0", name="policy_version_non_empty"),
        CheckConstraint(
            "char_length(btrim(methodology_version)) > 0",
            name="methodology_version_non_empty",
        ),
        Index("ix_migration_policies_tenant_name_active", "tenant_id", "policy_name", "is_active"),
        Index(
            "uq_migration_policies_active_tenant_name",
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


class CryptoAgilityProfileModel(Base, TimestampMixin):
    """Tenant-scoped, immutable versioned crypto-agility lifecycle & provider profile."""

    __tablename__ = "crypto_agility_profiles"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "profile_name",
            "profile_version",
            name="uq_crypto_agility_profiles_tenant_name_version",
        ),
        UniqueConstraint("tenant_id", "id", name="uq_crypto_agility_profiles_tenant_id_id"),
        CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        CheckConstraint("char_length(btrim(profile_name)) > 0", name="profile_name_non_empty"),
        CheckConstraint(
            "char_length(btrim(profile_version)) > 0", name="profile_version_non_empty"
        ),
        Index(
            "ix_crypto_agility_profiles_tenant_name_active",
            "tenant_id",
            "profile_name",
            "is_active",
        ),
        Index(
            "uq_crypto_agility_profiles_active_tenant_name",
            "tenant_id",
            "profile_name",
            unique=True,
            postgresql_where=text("is_active IS TRUE"),
            sqlite_where=text("is_active IS TRUE"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    profile_name: Mapped[str] = mapped_column(String(128), nullable=False)
    profile_version: Mapped[str] = mapped_column(String(64), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    profile_config: Mapped[dict[str, Any]] = mapped_column(JSONB_VARIANT, nullable=False)
    created_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)


class MigrationPlanModel(Base, TimestampMixin):
    """Tenant-scoped migration plan header referencing CBOM snapshot and optional HNDL run."""

    __tablename__ = "migration_plans"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_migration_plans_tenant_id_id"),
        UniqueConstraint("tenant_id", "request_id", name="uq_migration_plans_tenant_request_id"),
        ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["migration_policies.tenant_id", "migration_policies.id"],
            ondelete="RESTRICT",
            name="fk_migration_plans_tenant_policy",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "agility_profile_id"],
            ["crypto_agility_profiles.tenant_id", "crypto_agility_profiles.id"],
            ondelete="RESTRICT",
            name="fk_migration_plans_tenant_agility_profile",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["cbom_snapshots.tenant_id", "cbom_snapshots.id"],
            ondelete="RESTRICT",
            name="fk_migration_plans_tenant_snapshot",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "risk_assessment_id"],
            ["hndl_risk_assessments.tenant_id", "hndl_risk_assessments.id"],
            ondelete="RESTRICT",
            name="fk_migration_plans_tenant_risk_assessment",
        ),
        CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        CheckConstraint("char_length(btrim(plan_name)) > 0", name="plan_name_non_empty"),
        CheckConstraint("char_length(btrim(request_id)) > 0", name="request_id_non_empty"),
        CheckConstraint("current_version >= 1", name="current_version_pos"),
        CheckConstraint("total_assets_in_scope >= 0", name="total_assets_non_neg"),
        CheckConstraint("blocker_count >= 0", name="blocker_count_non_neg"),
        CheckConstraint(
            "status IN ('draft', 'in_review', 'approved', 'executing', "
            "'reassessment_required', 'completed', 'superseded', 'archived')",
            name="status_allowed",
        ),
        CheckConstraint(
            "current_stage IN ('discovery_validation', 'inventory_and_classification', "
            "'dependency_analysis', 'crypto_agility_preparation', 'hybrid_transition', "
            "'pqc_migration', 'interoperability_validation', 'production_readiness_review', "
            "'completed')",
            name="current_stage_allowed",
        ),
        Index("ix_migration_plans_tenant_status", "tenant_id", "status"),
        Index("ix_migration_plans_tenant_snapshot", "tenant_id", "snapshot_id"),
        Index("ix_migration_plans_tenant_created", "tenant_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    plan_name: Mapped[str] = mapped_column(String(128), nullable=False)
    snapshot_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    risk_assessment_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    policy_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    agility_profile_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    current_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    current_version_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    current_stage: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    reassessment_required: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    reassessment_reason: Mapped[str | None] = mapped_column(String(256), nullable=True)
    total_assets_in_scope: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    blocker_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    decision_counts: Mapped[dict[str, int]] = mapped_column(
        JSONB_VARIANT, nullable=False, default=dict
    )
    roadmap_summary: Mapped[dict[str, Any]] = mapped_column(
        JSONB_VARIANT, nullable=False, default=dict
    )
    standards_references: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB_VARIANT, nullable=False, default=list
    )
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    updated_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)


class MigrationPlanVersionModel(Base, TimestampMixin):
    """Immutable historical snapshot of one migration plan version."""

    __tablename__ = "migration_plan_versions"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_migration_plan_versions_tenant_id_id"),
        UniqueConstraint(
            "tenant_id",
            "plan_id",
            "version_number",
            name="uq_migration_plan_versions_tenant_plan_ver",
        ),
        UniqueConstraint(
            "tenant_id",
            "request_id",
            name="uq_migration_plan_versions_tenant_req_id",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "plan_id"],
            ["migration_plans.tenant_id", "migration_plans.id"],
            ondelete="RESTRICT",
            name="fk_migration_plan_versions_tenant_plan",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["cbom_snapshots.tenant_id", "cbom_snapshots.id"],
            ondelete="RESTRICT",
            name="fk_migration_plan_versions_tenant_snapshot",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "risk_assessment_id"],
            ["hndl_risk_assessments.tenant_id", "hndl_risk_assessments.id"],
            ondelete="RESTRICT",
            name="fk_migration_plan_versions_tenant_risk_assessment",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["migration_policies.tenant_id", "migration_policies.id"],
            ondelete="RESTRICT",
            name="fk_migration_plan_versions_tenant_policy",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "agility_profile_id"],
            ["crypto_agility_profiles.tenant_id", "crypto_agility_profiles.id"],
            ondelete="RESTRICT",
            name="fk_migration_plan_versions_tenant_agility_profile",
        ),
        CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        CheckConstraint("char_length(btrim(request_id)) > 0", name="request_id_non_empty"),
        CheckConstraint("version_number >= 1", name="version_number_pos"),
        CheckConstraint(
            "status_at_version IN ('draft', 'in_review', 'approved', 'executing', "
            "'reassessment_required', 'completed', 'superseded', 'archived')",
            name="status_at_version_allowed",
        ),
        CheckConstraint(
            "stage_at_version IN ('discovery_validation', 'inventory_and_classification', "
            "'dependency_analysis', 'crypto_agility_preparation', 'hybrid_transition', "
            "'pqc_migration', 'interoperability_validation', 'production_readiness_review', "
            "'completed')",
            name="stage_at_version_allowed",
        ),
        Index("ix_migration_plan_versions_tenant_plan", "tenant_id", "plan_id", "version_number"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    plan_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    snapshot_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    risk_assessment_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    policy_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    policy_name: Mapped[str] = mapped_column(String(128), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False)
    policy_snapshot: Mapped[dict[str, Any]] = mapped_column(JSONB_VARIANT, nullable=False)
    agility_profile_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    agility_profile_name: Mapped[str] = mapped_column(String(128), nullable=False)
    agility_profile_version: Mapped[str] = mapped_column(String(64), nullable=False)
    agility_profile_snapshot: Mapped[dict[str, Any]] = mapped_column(JSONB_VARIANT, nullable=False)
    methodology_version: Mapped[str] = mapped_column(String(64), nullable=False)
    status_at_version: Mapped[str] = mapped_column(String(32), nullable=False)
    stage_at_version: Mapped[str] = mapped_column(String(64), nullable=False)
    change_summary: Mapped[str] = mapped_column(String(256), nullable=False)
    roadmap_summary: Mapped[dict[str, Any]] = mapped_column(JSONB_VARIANT, nullable=False)
    dependency_summary: Mapped[dict[str, Any]] = mapped_column(JSONB_VARIANT, nullable=False)
    standards_references: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB_VARIANT, nullable=False, default=list
    )
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)


class MigrationDecisionModel(Base, TimestampMixin):
    """Per-asset migration decision tied strictly to tenant, plan version, and asset."""

    __tablename__ = "migration_decisions"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "plan_version_id",
            "asset_id",
            name="uq_migration_decisions_tenant_ver_asset",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "plan_id"],
            ["migration_plans.tenant_id", "migration_plans.id"],
            ondelete="RESTRICT",
            name="fk_migration_decisions_tenant_plan",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "plan_version_id"],
            ["migration_plan_versions.tenant_id", "migration_plan_versions.id"],
            ondelete="RESTRICT",
            name="fk_migration_decisions_tenant_plan_version",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["cbom_snapshots.tenant_id", "cbom_snapshots.id"],
            ondelete="RESTRICT",
            name="fk_migration_decisions_tenant_snapshot",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["crypto_assets.tenant_id", "crypto_assets.id"],
            ondelete="RESTRICT",
            name="fk_migration_decisions_tenant_asset",
        ),
        CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        CheckConstraint("priority_rank >= 1", name="priority_rank_pos"),
        CheckConstraint(
            "priority_score >= 0.0 AND priority_score <= 100.0",
            name="priority_score_bounds",
        ),
        CheckConstraint(
            "decision IN ('migrate_to_pqc', 'hybrid_transition', 'retain_with_justification', "
            "'replace_or_upgrade', 'mitigate_and_reassess', 'manual_review')",
            name="decision_allowed",
        ),
        CheckConstraint(
            "target_stage IN ('discovery_validation', 'inventory_and_classification', "
            "'dependency_analysis', 'crypto_agility_preparation', 'hybrid_transition', "
            "'pqc_migration', 'interoperability_validation', 'production_readiness_review', "
            "'completed')",
            name="target_stage_allowed",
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
        CheckConstraint(
            "lifecycle_state IN ('approved', 'hybrid_transition_only', 'deprecated', "
            "'restricted', 'prohibited', 'unclassified')",
            name="lifecycle_state_allowed",
        ),
        CheckConstraint(
            "hndl_severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="hndl_severity_allowed",
        ),
        CheckConstraint(
            "target_primitive_role IS NULL OR target_primitive_role IN ("
            "'kem', 'key_agreement', 'hybrid_key_agreement', 'key_transport', "
            "'asymmetric_encryption', 'digital_signature', 'symmetric_aead', "
            "'kdf', 'hash', 'other')",
            name="target_primitive_role_allowed",
        ),
        Index("ix_migration_decisions_tenant_version", "tenant_id", "plan_version_id"),
        Index("ix_migration_decisions_tenant_asset", "tenant_id", "asset_id"),
        Index("ix_migration_decisions_tenant_decision", "tenant_id", "decision"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    plan_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    plan_version_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    snapshot_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    asset_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False)
    source_location: Mapped[str] = mapped_column(String(512), nullable=False)
    normalized_algorithm: Mapped[str] = mapped_column(String(128), nullable=False)
    parameter_set: Mapped[str | None] = mapped_column(String(64), nullable=True)
    primitive_role: Mapped[str] = mapped_column(String(64), nullable=False)
    cryptographic_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    readiness: Mapped[str] = mapped_column(String(32), nullable=False)
    lifecycle_state: Mapped[str] = mapped_column(String(32), nullable=False)
    hndl_severity: Mapped[str] = mapped_column(String(32), nullable=False)
    priority_rank: Mapped[int] = mapped_column(Integer, nullable=False)
    priority_score: Mapped[float] = mapped_column(Float, nullable=False)
    decision: Mapped[str] = mapped_column(String(64), nullable=False)
    target_stage: Mapped[str] = mapped_column(String(64), nullable=False)
    recommended_target_algorithm: Mapped[str | None] = mapped_column(String(256), nullable=True)
    recommended_target_parameter_set: Mapped[str | None] = mapped_column(String(128), nullable=True)
    target_primitive_role: Mapped[str | None] = mapped_column(String(64), nullable=True)
    provider_capability_verified: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    rationale: Mapped[str] = mapped_column(String(2048), nullable=False)
    details_payload: Mapped[dict[str, Any]] = mapped_column(
        JSONB_VARIANT, nullable=False, default=dict
    )
    standards_references: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB_VARIANT, nullable=False, default=list
    )
    evidence_metadata: Mapped[dict[str, Any]] = mapped_column(
        JSONB_VARIANT, nullable=False, default=dict
    )


class MigrationDependencyModel(Base, TimestampMixin):
    """Persisted dependency relationship edge inside a migration plan version."""

    __tablename__ = "migration_dependencies"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "plan_version_id",
            "source_node_id",
            "target_node_id",
            "edge_type",
            name="uq_migration_deps_tenant_ver_edge",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "plan_id"],
            ["migration_plans.tenant_id", "migration_plans.id"],
            ondelete="RESTRICT",
            name="fk_migration_dependencies_tenant_plan",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "plan_version_id"],
            ["migration_plan_versions.tenant_id", "migration_plan_versions.id"],
            ondelete="RESTRICT",
            name="fk_migration_dependencies_tenant_plan_version",
        ),
        CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        CheckConstraint("char_length(btrim(source_node_id)) > 0", name="source_node_id_non_empty"),
        CheckConstraint("char_length(btrim(target_node_id)) > 0", name="target_node_id_non_empty"),
        CheckConstraint(
            "edge_type IN ('cbom_dependency', 'cbom_provides', 'workload_ownership', "
            "'tls_cipher_key_exchange_chain', 'certificate_signing_chain', "
            "'library_runtime_context', 'kms_key_custody', 'blocked_by_capability')",
            name="edge_type_allowed",
        ),
        Index("ix_migration_dependencies_tenant_version", "tenant_id", "plan_version_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    plan_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    plan_version_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    source_node_id: Mapped[str] = mapped_column(String(256), nullable=False)
    target_node_id: Mapped[str] = mapped_column(String(256), nullable=False)
    edge_type: Mapped[str] = mapped_column(String(64), nullable=False)
    is_ambiguous: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    evidence_basis: Mapped[str] = mapped_column(String(512), nullable=False)
    edge_metadata: Mapped[dict[str, Any]] = mapped_column(
        JSONB_VARIANT, nullable=False, default=dict
    )


class MigrationBlockerModel(Base, TimestampMixin):
    """Persisted migration blocker & resolution criteria per plan version."""

    __tablename__ = "migration_blockers"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "plan_version_id",
            "blocker_key",
            name="uq_migration_blockers_tenant_ver_key",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "plan_id"],
            ["migration_plans.tenant_id", "migration_plans.id"],
            ondelete="RESTRICT",
            name="fk_migration_blockers_tenant_plan",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "plan_version_id"],
            ["migration_plan_versions.tenant_id", "migration_plan_versions.id"],
            ondelete="RESTRICT",
            name="fk_migration_blockers_tenant_plan_version",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["crypto_assets.tenant_id", "crypto_assets.id"],
            ondelete="RESTRICT",
            name="fk_migration_blockers_tenant_asset",
        ),
        CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        CheckConstraint("char_length(btrim(blocker_key)) > 0", name="blocker_key_non_empty"),
        CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="severity_allowed",
        ),
        CheckConstraint(
            "category IN ('missing_provider_capability', 'ambiguous_dependency', "
            "'unknown_or_conflicting_evidence', 'unverified_pki_issuer', "
            "'tls_downgrade_or_group_incompatibility', 'symmetric_kem_chain_missing', "
            "'prohibited_or_deprecated_primitive', 'stale_source_evidence', "
            "'external_migration_constraint')",
            name="category_allowed",
        ),
        CheckConstraint(
            "(NOT is_resolved) OR (resolved_at IS NOT NULL AND "
            "char_length(btrim(coalesce(resolution_notes, ''))) > 0)",
            name="resolution_consistency",
        ),
        Index("ix_migration_blockers_tenant_version", "tenant_id", "plan_version_id"),
        Index("ix_migration_blockers_tenant_severity", "tenant_id", "severity"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    plan_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    plan_version_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    asset_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    blocker_key: Mapped[str] = mapped_column(String(128), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(String(1024), nullable=False)
    resolution_criteria: Mapped[str] = mapped_column(String(1024), nullable=False)
    is_resolved: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    resolution_notes: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    evidence_refs: Mapped[list[str]] = mapped_column(JSONB_VARIANT, nullable=False, default=list)
