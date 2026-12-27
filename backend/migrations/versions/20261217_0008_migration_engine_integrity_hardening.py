"""Harden migration_engine composite FKs, enum checks, edge uniqueness, and blocker fields.

Revision ID: 20261217_0008
Revises: 20261217_0007
Create Date: 2026-12-17 01:10:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "20261217_0008"
down_revision: str | Sequence[str] | None = "20261217_0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_PRIMITIVE_ROLES_SQL = (
    "('kem', 'key_agreement', 'hybrid_key_agreement', 'key_transport', "
    "'asymmetric_encryption', 'digital_signature', 'symmetric_aead', 'kdf', 'hash', 'other')"
)


def upgrade() -> None:
    op.create_foreign_key(
        "fk_migration_plan_versions_tenant_policy",
        "migration_plan_versions",
        "migration_policies",
        ["tenant_id", "policy_id"],
        ["tenant_id", "id"],
        ondelete="RESTRICT",
    )
    op.create_foreign_key(
        "fk_migration_plan_versions_tenant_agility_profile",
        "migration_plan_versions",
        "crypto_agility_profiles",
        ["tenant_id", "agility_profile_id"],
        ["tenant_id", "id"],
        ondelete="RESTRICT",
    )
    op.create_check_constraint(
        "request_id_non_empty",
        "migration_plan_versions",
        "char_length(btrim(request_id)) > 0",
    )
    op.create_check_constraint(
        "status_at_version_allowed",
        "migration_plan_versions",
        "status_at_version IN ('draft', 'in_review', 'approved', 'executing', "
        "'reassessment_required', 'completed', 'superseded', 'archived')",
    )
    op.create_check_constraint(
        "stage_at_version_allowed",
        "migration_plan_versions",
        "stage_at_version IN ('discovery_validation', 'inventory_and_classification', "
        "'dependency_analysis', 'crypto_agility_preparation', 'hybrid_transition', "
        "'pqc_migration', 'interoperability_validation', 'production_readiness_review', "
        "'completed')",
    )

    op.create_check_constraint(
        "primitive_role_allowed",
        "migration_decisions",
        f"primitive_role IN {_PRIMITIVE_ROLES_SQL}",
    )
    op.create_check_constraint(
        "cryptographic_mode_allowed",
        "migration_decisions",
        "cryptographic_mode IN ('classical', 'hybrid', 'post_quantum', 'unknown')",
    )
    op.create_check_constraint(
        "readiness_allowed",
        "migration_decisions",
        "readiness IN ('quantum_safe', 'hybrid', 'quantum_vulnerable', 'unknown')",
    )
    op.create_check_constraint(
        "lifecycle_state_allowed",
        "migration_decisions",
        "lifecycle_state IN ('approved', 'hybrid_transition_only', 'deprecated', "
        "'restricted', 'prohibited', 'unclassified')",
    )
    op.create_check_constraint(
        "hndl_severity_allowed",
        "migration_decisions",
        "hndl_severity IN ('critical', 'high', 'medium', 'low', 'info')",
    )
    op.create_check_constraint(
        "target_primitive_role_allowed",
        "migration_decisions",
        f"target_primitive_role IS NULL OR target_primitive_role IN {_PRIMITIVE_ROLES_SQL}",
    )

    op.create_unique_constraint(
        "uq_migration_deps_tenant_ver_edge",
        "migration_dependencies",
        ["tenant_id", "plan_version_id", "source_node_id", "target_node_id", "edge_type"],
    )
    op.create_check_constraint(
        "edge_type_allowed",
        "migration_dependencies",
        "edge_type IN ('cbom_dependency', 'cbom_provides', 'workload_ownership', "
        "'tls_cipher_key_exchange_chain', 'certificate_signing_chain', "
        "'library_runtime_context', 'kms_key_custody', 'blocked_by_capability')",
    )

    op.add_column(
        "migration_blockers",
        sa.Column("resolved_by_actor_id", sa.String(length=128), nullable=True),
    )
    op.add_column(
        "migration_blockers",
        sa.Column("resolution_notes", sa.String(length=1024), nullable=True),
    )
    op.create_check_constraint(
        "category_allowed",
        "migration_blockers",
        "category IN ('missing_provider_capability', 'ambiguous_dependency', "
        "'unknown_or_conflicting_evidence', 'unverified_pki_issuer', "
        "'tls_downgrade_or_group_incompatibility', 'symmetric_kem_chain_missing', "
        "'prohibited_or_deprecated_primitive', 'stale_source_evidence', "
        "'external_migration_constraint')",
    )
    op.create_check_constraint(
        "resolution_consistency",
        "migration_blockers",
        "(NOT is_resolved) OR (resolved_at IS NOT NULL AND "
        "char_length(btrim(coalesce(resolution_notes, ''))) > 0)",
    )


def downgrade() -> None:
    op.drop_constraint("resolution_consistency", "migration_blockers", type_="check")
    op.drop_constraint("category_allowed", "migration_blockers", type_="check")
    op.drop_column("migration_blockers", "resolution_notes")
    op.drop_column("migration_blockers", "resolved_by_actor_id")

    op.drop_constraint("edge_type_allowed", "migration_dependencies", type_="check")
    op.drop_constraint(
        "uq_migration_deps_tenant_ver_edge", "migration_dependencies", type_="unique"
    )

    op.drop_constraint("target_primitive_role_allowed", "migration_decisions", type_="check")
    op.drop_constraint("hndl_severity_allowed", "migration_decisions", type_="check")
    op.drop_constraint("lifecycle_state_allowed", "migration_decisions", type_="check")
    op.drop_constraint("readiness_allowed", "migration_decisions", type_="check")
    op.drop_constraint("cryptographic_mode_allowed", "migration_decisions", type_="check")
    op.drop_constraint("primitive_role_allowed", "migration_decisions", type_="check")

    op.drop_constraint("stage_at_version_allowed", "migration_plan_versions", type_="check")
    op.drop_constraint("status_at_version_allowed", "migration_plan_versions", type_="check")
    op.drop_constraint("request_id_non_empty", "migration_plan_versions", type_="check")
    op.drop_constraint(
        "fk_migration_plan_versions_tenant_agility_profile",
        "migration_plan_versions",
        type_="foreignkey",
    )
    op.drop_constraint(
        "fk_migration_plan_versions_tenant_policy",
        "migration_plan_versions",
        type_="foreignkey",
    )
