"""Create PQC Migration Planning & Crypto Agility persistence tables.

Revision ID: 20261217_0007
Revises: 20261216_0006
Create Date: 2026-12-17 00:15:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "20261217_0007"
down_revision: str | Sequence[str] | None = "20261216_0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSONB = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    op.create_table(
        "migration_policies",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("policy_name", sa.String(length=128), nullable=False),
        sa.Column("policy_version", sa.String(length=64), nullable=False),
        sa.Column("methodology_version", sa.String(length=64), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("policy_config", _JSONB, nullable=False),
        sa.Column("created_by_actor_id", sa.String(length=128), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_migration_policies"),
        sa.UniqueConstraint(
            "tenant_id",
            "policy_name",
            "policy_version",
            name="uq_migration_policies_tenant_name_version",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_migration_policies_tenant_id_id"),
        sa.CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        sa.CheckConstraint("char_length(btrim(policy_name)) > 0", name="policy_name_non_empty"),
        sa.CheckConstraint(
            "char_length(btrim(policy_version)) > 0", name="policy_version_non_empty"
        ),
        sa.CheckConstraint(
            "char_length(btrim(methodology_version)) > 0", name="methodology_version_non_empty"
        ),
    )
    op.create_index("ix_migration_policies_tenant_id", "migration_policies", ["tenant_id"])
    op.create_index(
        "ix_migration_policies_tenant_name_active",
        "migration_policies",
        ["tenant_id", "policy_name", "is_active"],
    )
    op.create_index(
        "uq_migration_policies_active_tenant_name",
        "migration_policies",
        ["tenant_id", "policy_name"],
        unique=True,
        postgresql_where=sa.text("is_active IS TRUE"),
    )

    op.create_table(
        "crypto_agility_profiles",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("profile_name", sa.String(length=128), nullable=False),
        sa.Column("profile_version", sa.String(length=64), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("profile_config", _JSONB, nullable=False),
        sa.Column("created_by_actor_id", sa.String(length=128), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_crypto_agility_profiles"),
        sa.UniqueConstraint(
            "tenant_id",
            "profile_name",
            "profile_version",
            name="uq_crypto_agility_profiles_tenant_name_version",
        ),
        sa.UniqueConstraint("tenant_id", "id", name="uq_crypto_agility_profiles_tenant_id_id"),
        sa.CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        sa.CheckConstraint("char_length(btrim(profile_name)) > 0", name="profile_name_non_empty"),
        sa.CheckConstraint(
            "char_length(btrim(profile_version)) > 0", name="profile_version_non_empty"
        ),
    )
    op.create_index(
        "ix_crypto_agility_profiles_tenant_id", "crypto_agility_profiles", ["tenant_id"]
    )
    op.create_index(
        "ix_crypto_agility_profiles_tenant_name_active",
        "crypto_agility_profiles",
        ["tenant_id", "profile_name", "is_active"],
    )
    op.create_index(
        "uq_crypto_agility_profiles_active_tenant_name",
        "crypto_agility_profiles",
        ["tenant_id", "profile_name"],
        unique=True,
        postgresql_where=sa.text("is_active IS TRUE"),
    )

    op.create_table(
        "migration_plans",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("plan_name", sa.String(length=128), nullable=False),
        sa.Column("snapshot_id", sa.Uuid(), nullable=False),
        sa.Column("risk_assessment_id", sa.Uuid(), nullable=True),
        sa.Column("policy_id", sa.Uuid(), nullable=True),
        sa.Column("agility_profile_id", sa.Uuid(), nullable=True),
        sa.Column("current_version", sa.Integer(), nullable=False),
        sa.Column("current_version_id", sa.Uuid(), nullable=False),
        sa.Column("current_stage", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("reassessment_required", sa.Boolean(), nullable=False),
        sa.Column("reassessment_reason", sa.String(length=256), nullable=True),
        sa.Column("total_assets_in_scope", sa.Integer(), nullable=False),
        sa.Column("blocker_count", sa.Integer(), nullable=False),
        sa.Column("decision_counts", _JSONB, nullable=False),
        sa.Column("roadmap_summary", _JSONB, nullable=False),
        sa.Column("standards_references", _JSONB, nullable=False),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column("created_by_actor_id", sa.String(length=128), nullable=True),
        sa.Column("updated_by_actor_id", sa.String(length=128), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_migration_plans"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_migration_plans_tenant_id_id"),
        sa.UniqueConstraint("tenant_id", "request_id", name="uq_migration_plans_tenant_request_id"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["migration_policies.tenant_id", "migration_policies.id"],
            ondelete="RESTRICT",
            name="fk_migration_plans_tenant_policy",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "agility_profile_id"],
            ["crypto_agility_profiles.tenant_id", "crypto_agility_profiles.id"],
            ondelete="RESTRICT",
            name="fk_migration_plans_tenant_agility_profile",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["cbom_snapshots.tenant_id", "cbom_snapshots.id"],
            ondelete="RESTRICT",
            name="fk_migration_plans_tenant_snapshot",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "risk_assessment_id"],
            ["hndl_risk_assessments.tenant_id", "hndl_risk_assessments.id"],
            ondelete="RESTRICT",
            name="fk_migration_plans_tenant_risk_assessment",
        ),
        sa.CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        sa.CheckConstraint("char_length(btrim(plan_name)) > 0", name="plan_name_non_empty"),
        sa.CheckConstraint("char_length(btrim(request_id)) > 0", name="request_id_non_empty"),
        sa.CheckConstraint("current_version >= 1", name="current_version_pos"),
        sa.CheckConstraint("total_assets_in_scope >= 0", name="total_assets_non_neg"),
        sa.CheckConstraint("blocker_count >= 0", name="blocker_count_non_neg"),
        sa.CheckConstraint(
            "status IN ('draft', 'in_review', 'approved', 'executing', "
            "'reassessment_required', 'completed', 'superseded', 'archived')",
            name="status_allowed",
        ),
        sa.CheckConstraint(
            "current_stage IN ('discovery_validation', 'inventory_and_classification', "
            "'dependency_analysis', 'crypto_agility_preparation', 'hybrid_transition', "
            "'pqc_migration', 'interoperability_validation', 'production_readiness_review', "
            "'completed')",
            name="current_stage_allowed",
        ),
    )
    op.create_index("ix_migration_plans_tenant_id", "migration_plans", ["tenant_id"])
    op.create_index("ix_migration_plans_tenant_status", "migration_plans", ["tenant_id", "status"])
    op.create_index(
        "ix_migration_plans_tenant_snapshot", "migration_plans", ["tenant_id", "snapshot_id"]
    )
    op.create_index(
        "ix_migration_plans_tenant_created", "migration_plans", ["tenant_id", "created_at"]
    )

    op.create_table(
        "migration_plan_versions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("plan_id", sa.Uuid(), nullable=False),
        sa.Column("version_number", sa.Integer(), nullable=False),
        sa.Column("snapshot_id", sa.Uuid(), nullable=False),
        sa.Column("risk_assessment_id", sa.Uuid(), nullable=True),
        sa.Column("policy_id", sa.Uuid(), nullable=True),
        sa.Column("policy_name", sa.String(length=128), nullable=False),
        sa.Column("policy_version", sa.String(length=64), nullable=False),
        sa.Column("policy_snapshot", _JSONB, nullable=False),
        sa.Column("agility_profile_id", sa.Uuid(), nullable=True),
        sa.Column("agility_profile_name", sa.String(length=128), nullable=False),
        sa.Column("agility_profile_version", sa.String(length=64), nullable=False),
        sa.Column("agility_profile_snapshot", _JSONB, nullable=False),
        sa.Column("methodology_version", sa.String(length=64), nullable=False),
        sa.Column("status_at_version", sa.String(length=32), nullable=False),
        sa.Column("stage_at_version", sa.String(length=64), nullable=False),
        sa.Column("change_summary", sa.String(length=256), nullable=False),
        sa.Column("roadmap_summary", _JSONB, nullable=False),
        sa.Column("dependency_summary", _JSONB, nullable=False),
        sa.Column("standards_references", _JSONB, nullable=False),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column("created_by_actor_id", sa.String(length=128), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_migration_plan_versions"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_migration_plan_versions_tenant_id_id"),
        sa.UniqueConstraint(
            "tenant_id",
            "plan_id",
            "version_number",
            name="uq_migration_plan_versions_tenant_plan_ver",
        ),
        sa.UniqueConstraint(
            "tenant_id", "request_id", name="uq_migration_plan_versions_tenant_req_id"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "plan_id"],
            ["migration_plans.tenant_id", "migration_plans.id"],
            ondelete="RESTRICT",
            name="fk_migration_plan_versions_tenant_plan",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["cbom_snapshots.tenant_id", "cbom_snapshots.id"],
            ondelete="RESTRICT",
            name="fk_migration_plan_versions_tenant_snapshot",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "risk_assessment_id"],
            ["hndl_risk_assessments.tenant_id", "hndl_risk_assessments.id"],
            ondelete="RESTRICT",
            name="fk_migration_plan_versions_tenant_risk_assessment",
        ),
        sa.CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        sa.CheckConstraint("version_number >= 1", name="version_number_pos"),
    )
    op.create_index(
        "ix_migration_plan_versions_tenant_id", "migration_plan_versions", ["tenant_id"]
    )
    op.create_index(
        "ix_migration_plan_versions_tenant_plan",
        "migration_plan_versions",
        ["tenant_id", "plan_id", "version_number"],
    )

    op.create_table(
        "migration_decisions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("plan_id", sa.Uuid(), nullable=False),
        sa.Column("plan_version_id", sa.Uuid(), nullable=False),
        sa.Column("snapshot_id", sa.Uuid(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=False),
        sa.Column("source_type", sa.String(length=64), nullable=False),
        sa.Column("source_location", sa.String(length=512), nullable=False),
        sa.Column("normalized_algorithm", sa.String(length=128), nullable=False),
        sa.Column("parameter_set", sa.String(length=64), nullable=True),
        sa.Column("primitive_role", sa.String(length=64), nullable=False),
        sa.Column("cryptographic_mode", sa.String(length=32), nullable=False),
        sa.Column("readiness", sa.String(length=32), nullable=False),
        sa.Column("lifecycle_state", sa.String(length=32), nullable=False),
        sa.Column("hndl_severity", sa.String(length=32), nullable=False),
        sa.Column("priority_rank", sa.Integer(), nullable=False),
        sa.Column("priority_score", sa.Float(), nullable=False),
        sa.Column("decision", sa.String(length=64), nullable=False),
        sa.Column("target_stage", sa.String(length=64), nullable=False),
        sa.Column("recommended_target_algorithm", sa.String(length=256), nullable=True),
        sa.Column("recommended_target_parameter_set", sa.String(length=128), nullable=True),
        sa.Column("target_primitive_role", sa.String(length=64), nullable=True),
        sa.Column("provider_capability_verified", sa.Boolean(), nullable=True),
        sa.Column("rationale", sa.String(length=2048), nullable=False),
        sa.Column("details_payload", _JSONB, nullable=False),
        sa.Column("standards_references", _JSONB, nullable=False),
        sa.Column("evidence_metadata", _JSONB, nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_migration_decisions"),
        sa.UniqueConstraint(
            "tenant_id",
            "plan_version_id",
            "asset_id",
            name="uq_migration_decisions_tenant_ver_asset",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "plan_id"],
            ["migration_plans.tenant_id", "migration_plans.id"],
            ondelete="RESTRICT",
            name="fk_migration_decisions_tenant_plan",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "plan_version_id"],
            ["migration_plan_versions.tenant_id", "migration_plan_versions.id"],
            ondelete="RESTRICT",
            name="fk_migration_decisions_tenant_plan_version",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["cbom_snapshots.tenant_id", "cbom_snapshots.id"],
            ondelete="RESTRICT",
            name="fk_migration_decisions_tenant_snapshot",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["crypto_assets.tenant_id", "crypto_assets.id"],
            ondelete="RESTRICT",
            name="fk_migration_decisions_tenant_asset",
        ),
        sa.CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        sa.CheckConstraint("priority_rank >= 1", name="priority_rank_pos"),
        sa.CheckConstraint(
            "priority_score >= 0.0 AND priority_score <= 100.0", name="priority_score_bounds"
        ),
        sa.CheckConstraint(
            "decision IN ('migrate_to_pqc', 'hybrid_transition', 'retain_with_justification', "
            "'replace_or_upgrade', 'mitigate_and_reassess', 'manual_review')",
            name="decision_allowed",
        ),
        sa.CheckConstraint(
            "target_stage IN ('discovery_validation', 'inventory_and_classification', "
            "'dependency_analysis', 'crypto_agility_preparation', 'hybrid_transition', "
            "'pqc_migration', 'interoperability_validation', 'production_readiness_review', "
            "'completed')",
            name="target_stage_allowed",
        ),
    )
    op.create_index("ix_migration_decisions_tenant_id", "migration_decisions", ["tenant_id"])
    op.create_index(
        "ix_migration_decisions_tenant_version",
        "migration_decisions",
        ["tenant_id", "plan_version_id"],
    )
    op.create_index(
        "ix_migration_decisions_tenant_asset", "migration_decisions", ["tenant_id", "asset_id"]
    )
    op.create_index(
        "ix_migration_decisions_tenant_decision", "migration_decisions", ["tenant_id", "decision"]
    )

    op.create_table(
        "migration_dependencies",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("plan_id", sa.Uuid(), nullable=False),
        sa.Column("plan_version_id", sa.Uuid(), nullable=False),
        sa.Column("source_node_id", sa.String(length=256), nullable=False),
        sa.Column("target_node_id", sa.String(length=256), nullable=False),
        sa.Column("edge_type", sa.String(length=64), nullable=False),
        sa.Column("is_ambiguous", sa.Boolean(), nullable=False),
        sa.Column("evidence_basis", sa.String(length=512), nullable=False),
        sa.Column("edge_metadata", _JSONB, nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_migration_dependencies"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "plan_id"],
            ["migration_plans.tenant_id", "migration_plans.id"],
            ondelete="RESTRICT",
            name="fk_migration_dependencies_tenant_plan",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "plan_version_id"],
            ["migration_plan_versions.tenant_id", "migration_plan_versions.id"],
            ondelete="RESTRICT",
            name="fk_migration_dependencies_tenant_plan_version",
        ),
        sa.CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        sa.CheckConstraint(
            "char_length(btrim(source_node_id)) > 0", name="source_node_id_non_empty"
        ),
        sa.CheckConstraint(
            "char_length(btrim(target_node_id)) > 0", name="target_node_id_non_empty"
        ),
    )
    op.create_index("ix_migration_dependencies_tenant_id", "migration_dependencies", ["tenant_id"])
    op.create_index(
        "ix_migration_dependencies_tenant_version",
        "migration_dependencies",
        ["tenant_id", "plan_version_id"],
    )

    op.create_table(
        "migration_blockers",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("plan_id", sa.Uuid(), nullable=False),
        sa.Column("plan_version_id", sa.Uuid(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=True),
        sa.Column("blocker_key", sa.String(length=128), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("description", sa.String(length=1024), nullable=False),
        sa.Column("resolution_criteria", sa.String(length=1024), nullable=False),
        sa.Column("is_resolved", sa.Boolean(), nullable=False),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("evidence_refs", _JSONB, nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_migration_blockers"),
        sa.UniqueConstraint(
            "tenant_id",
            "plan_version_id",
            "blocker_key",
            name="uq_migration_blockers_tenant_ver_key",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "plan_id"],
            ["migration_plans.tenant_id", "migration_plans.id"],
            ondelete="RESTRICT",
            name="fk_migration_blockers_tenant_plan",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "plan_version_id"],
            ["migration_plan_versions.tenant_id", "migration_plan_versions.id"],
            ondelete="RESTRICT",
            name="fk_migration_blockers_tenant_plan_version",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["crypto_assets.tenant_id", "crypto_assets.id"],
            ondelete="RESTRICT",
            name="fk_migration_blockers_tenant_asset",
        ),
        sa.CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        sa.CheckConstraint("char_length(btrim(blocker_key)) > 0", name="blocker_key_non_empty"),
        sa.CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="severity_allowed",
        ),
    )
    op.create_index("ix_migration_blockers_tenant_id", "migration_blockers", ["tenant_id"])
    op.create_index(
        "ix_migration_blockers_tenant_version",
        "migration_blockers",
        ["tenant_id", "plan_version_id"],
    )
    op.create_index(
        "ix_migration_blockers_tenant_severity", "migration_blockers", ["tenant_id", "severity"]
    )


def downgrade() -> None:
    op.drop_index("ix_migration_blockers_tenant_severity", table_name="migration_blockers")
    op.drop_index("ix_migration_blockers_tenant_version", table_name="migration_blockers")
    op.drop_index("ix_migration_blockers_tenant_id", table_name="migration_blockers")
    op.drop_table("migration_blockers")

    op.drop_index("ix_migration_dependencies_tenant_version", table_name="migration_dependencies")
    op.drop_index("ix_migration_dependencies_tenant_id", table_name="migration_dependencies")
    op.drop_table("migration_dependencies")

    op.drop_index("ix_migration_decisions_tenant_decision", table_name="migration_decisions")
    op.drop_index("ix_migration_decisions_tenant_asset", table_name="migration_decisions")
    op.drop_index("ix_migration_decisions_tenant_version", table_name="migration_decisions")
    op.drop_index("ix_migration_decisions_tenant_id", table_name="migration_decisions")
    op.drop_table("migration_decisions")

    op.drop_index("ix_migration_plan_versions_tenant_plan", table_name="migration_plan_versions")
    op.drop_index("ix_migration_plan_versions_tenant_id", table_name="migration_plan_versions")
    op.drop_table("migration_plan_versions")

    op.drop_index("ix_migration_plans_tenant_created", table_name="migration_plans")
    op.drop_index("ix_migration_plans_tenant_snapshot", table_name="migration_plans")
    op.drop_index("ix_migration_plans_tenant_status", table_name="migration_plans")
    op.drop_index("ix_migration_plans_tenant_id", table_name="migration_plans")
    op.drop_table("migration_plans")

    op.drop_index(
        "uq_crypto_agility_profiles_active_tenant_name",
        table_name="crypto_agility_profiles",
        postgresql_where=sa.text("is_active IS TRUE"),
    )
    op.drop_index(
        "ix_crypto_agility_profiles_tenant_name_active", table_name="crypto_agility_profiles"
    )
    op.drop_index("ix_crypto_agility_profiles_tenant_id", table_name="crypto_agility_profiles")
    op.drop_table("crypto_agility_profiles")

    op.drop_index(
        "uq_migration_policies_active_tenant_name",
        table_name="migration_policies",
        postgresql_where=sa.text("is_active IS TRUE"),
    )
    op.drop_index("ix_migration_policies_tenant_name_active", table_name="migration_policies")
    op.drop_index("ix_migration_policies_tenant_id", table_name="migration_policies")
    op.drop_table("migration_policies")
