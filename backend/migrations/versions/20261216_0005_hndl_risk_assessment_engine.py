"""Create HNDL risk policy, assessment, and finding persistence tables.

Revision ID: 20261216_0005
Revises: 20261216_0004
Create Date: 2026-12-16 20:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "20261216_0005"
down_revision: str | Sequence[str] | None = "20261216_0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


_JSONB_VARIANT = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    op.create_unique_constraint(
        "uq_crypto_assets_tenant_id_id",
        "crypto_assets",
        ["tenant_id", "id"],
    )

    op.create_table(
        "hndl_risk_policies",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("policy_name", sa.String(length=128), nullable=False),
        sa.Column("policy_version", sa.String(length=64), nullable=False),
        sa.Column("methodology_version", sa.String(length=64), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("policy_config", _JSONB_VARIANT, nullable=False),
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
        sa.PrimaryKeyConstraint("id", name="pk_hndl_risk_policies"),
        sa.UniqueConstraint(
            "tenant_id",
            "policy_name",
            "policy_version",
            name="uq_hndl_risk_policies_tenant_name_version",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "id",
            name="uq_hndl_risk_policies_tenant_id_id",
        ),
        sa.CheckConstraint(
            "char_length(btrim(tenant_id)) > 0",
            name="ck_hndl_risk_policies_tenant_id_non_empty",
        ),
        sa.CheckConstraint(
            "char_length(btrim(policy_name)) > 0",
            name="ck_hndl_risk_policies_policy_name_non_empty",
        ),
        sa.CheckConstraint(
            "char_length(btrim(policy_version)) > 0",
            name="ck_hndl_risk_policies_policy_version_non_empty",
        ),
        sa.CheckConstraint(
            "char_length(btrim(methodology_version)) > 0",
            name="ck_hndl_risk_policies_methodology_version_non_empty",
        ),
    )
    op.create_index(
        "ix_hndl_risk_policies_tenant_id",
        "hndl_risk_policies",
        ["tenant_id"],
    )
    op.create_index(
        "ix_hndl_risk_policies_tenant_name_active",
        "hndl_risk_policies",
        ["tenant_id", "policy_name", "is_active"],
    )
    op.create_index(
        "uq_hndl_risk_policies_active_tenant_name",
        "hndl_risk_policies",
        ["tenant_id", "policy_name"],
        unique=True,
        postgresql_where=sa.text("is_active IS TRUE"),
    )

    op.create_table(
        "hndl_risk_assessments",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("snapshot_id", sa.Uuid(), nullable=True),
        sa.Column("target_asset_id", sa.Uuid(), nullable=True),
        sa.Column("assessment_scope", sa.String(length=32), nullable=False),
        sa.Column("policy_id", sa.Uuid(), nullable=True),
        sa.Column("policy_name", sa.String(length=128), nullable=False),
        sa.Column("policy_version", sa.String(length=64), nullable=False),
        sa.Column("methodology_version", sa.String(length=64), nullable=False),
        sa.Column("policy_snapshot", _JSONB_VARIANT, nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column("actor_id", sa.String(length=128), nullable=True),
        sa.Column("parent_assessment_id", sa.Uuid(), nullable=True),
        sa.Column("reassessment_reason", sa.String(length=256), nullable=True),
        sa.Column("total_assets_in_scope", sa.Integer(), nullable=False),
        sa.Column("assessed_asset_count", sa.Integer(), nullable=False),
        sa.Column("failed_asset_count", sa.Integer(), nullable=False),
        sa.Column("summary_dimensions", _JSONB_VARIANT, nullable=False),
        sa.Column("risk_summary", _JSONB_VARIANT, nullable=False),
        sa.Column("methodology_metadata", _JSONB_VARIANT, nullable=False),
        sa.Column("standards_references", _JSONB_VARIANT, nullable=False),
        sa.Column("error_summary", sa.String(length=512), nullable=True),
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
        sa.PrimaryKeyConstraint("id", name="pk_hndl_risk_assessments"),
        sa.UniqueConstraint(
            "tenant_id",
            "id",
            name="uq_hndl_risk_assessments_tenant_id_id",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "request_id",
            name="uq_hndl_risk_assessments_tenant_request_id",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["hndl_risk_policies.tenant_id", "hndl_risk_policies.id"],
            ondelete="RESTRICT",
            name="fk_hndl_risk_assessments_tenant_policy",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["cbom_snapshots.tenant_id", "cbom_snapshots.id"],
            ondelete="RESTRICT",
            name="fk_hndl_risk_assessments_tenant_snapshot",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "target_asset_id"],
            ["crypto_assets.tenant_id", "crypto_assets.id"],
            ondelete="RESTRICT",
            name="fk_hndl_risk_assessments_tenant_target_asset",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "parent_assessment_id"],
            ["hndl_risk_assessments.tenant_id", "hndl_risk_assessments.id"],
            ondelete="RESTRICT",
            name="fk_hndl_risk_assessments_tenant_parent",
        ),
        sa.CheckConstraint(
            "char_length(btrim(tenant_id)) > 0",
            name="ck_hndl_risk_assessments_tenant_id_non_empty",
        ),
        sa.CheckConstraint(
            "char_length(btrim(policy_name)) > 0",
            name="ck_hndl_risk_assessments_policy_name_non_empty",
        ),
        sa.CheckConstraint(
            "char_length(btrim(policy_version)) > 0",
            name="ck_hndl_risk_assessments_policy_version_non_empty",
        ),
        sa.CheckConstraint(
            "char_length(btrim(methodology_version)) > 0",
            name="ck_hndl_risk_assessments_methodology_version_non_empty",
        ),
        sa.CheckConstraint(
            "char_length(btrim(request_id)) > 0",
            name="ck_hndl_risk_assessments_request_id_non_empty",
        ),
        sa.CheckConstraint(
            "assessment_scope IN ('snapshot', 'asset')",
            name="ck_hndl_risk_assessments_assessment_scope_allowed",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'running', 'completed', 'partial_failure', 'failed')",
            name="ck_hndl_risk_assessments_status_allowed",
        ),
        sa.CheckConstraint(
            "total_assets_in_scope >= 0",
            name="ck_hndl_risk_assessments_total_assets_non_neg",
        ),
        sa.CheckConstraint(
            "assessed_asset_count >= 0",
            name="ck_hndl_risk_assessments_assessed_assets_non_neg",
        ),
        sa.CheckConstraint(
            "failed_asset_count >= 0",
            name="ck_hndl_risk_assessments_failed_assets_non_neg",
        ),
    )
    op.create_index(
        "ix_hndl_risk_assessments_tenant_id",
        "hndl_risk_assessments",
        ["tenant_id"],
    )
    op.create_index(
        "ix_hndl_risk_assessments_tenant_created",
        "hndl_risk_assessments",
        ["tenant_id", "created_at"],
    )
    op.create_index(
        "ix_hndl_risk_assessments_tenant_snapshot",
        "hndl_risk_assessments",
        ["tenant_id", "snapshot_id"],
    )
    op.create_index(
        "ix_hndl_risk_assessments_tenant_status",
        "hndl_risk_assessments",
        ["tenant_id", "status"],
    )

    op.create_table(
        "hndl_asset_risk_findings",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("assessment_id", sa.Uuid(), nullable=False),
        sa.Column("snapshot_id", sa.Uuid(), nullable=False),
        sa.Column("asset_id", sa.Uuid(), nullable=False),
        sa.Column("source_type", sa.String(length=64), nullable=False),
        sa.Column("source_location", sa.String(length=512), nullable=False),
        sa.Column("exposure_category", sa.String(length=64), nullable=False),
        sa.Column("normalized_algorithm", sa.String(length=128), nullable=False),
        sa.Column("primitive_role", sa.String(length=64), nullable=False),
        sa.Column("cryptographic_mode", sa.String(length=32), nullable=False),
        sa.Column("readiness", sa.String(length=32), nullable=False),
        sa.Column("overall_severity", sa.String(length=32), nullable=False),
        sa.Column("confidence_level", sa.String(length=32), nullable=False),
        sa.Column("quantum_vulnerability_score", sa.Float(), nullable=False),
        sa.Column("hndl_data_exposure_score", sa.Float(), nullable=False),
        sa.Column("business_impact_score", sa.Float(), nullable=False),
        sa.Column("migration_urgency_score", sa.Float(), nullable=False),
        sa.Column("confidence_score", sa.Float(), nullable=False),
        sa.Column("dimension_scores", _JSONB_VARIANT, nullable=False),
        sa.Column("confidentiality_evaluation", _JSONB_VARIANT, nullable=False),
        sa.Column("factors", _JSONB_VARIANT, nullable=False),
        sa.Column("recommendations", _JSONB_VARIANT, nullable=False),
        sa.Column("missing_evidence", _JSONB_VARIANT, nullable=False),
        sa.Column("conflicting_evidence", _JSONB_VARIANT, nullable=False),
        sa.Column("assumptions", _JSONB_VARIANT, nullable=False),
        sa.Column("evidence_refs", _JSONB_VARIANT, nullable=False),
        sa.Column("standards_references", _JSONB_VARIANT, nullable=False),
        sa.Column("evidence_metadata", _JSONB_VARIANT, nullable=False),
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
        sa.PrimaryKeyConstraint("id", name="pk_hndl_asset_risk_findings"),
        sa.UniqueConstraint(
            "tenant_id",
            "assessment_id",
            "asset_id",
            name="uq_hndl_findings_tenant_assess_asset",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "assessment_id"],
            ["hndl_risk_assessments.tenant_id", "hndl_risk_assessments.id"],
            ondelete="RESTRICT",
            name="fk_hndl_findings_tenant_assessment",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["cbom_snapshots.tenant_id", "cbom_snapshots.id"],
            ondelete="RESTRICT",
            name="fk_hndl_findings_tenant_snapshot",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "asset_id"],
            ["crypto_assets.tenant_id", "crypto_assets.id"],
            ondelete="RESTRICT",
            name="fk_hndl_findings_tenant_asset",
        ),
        sa.CheckConstraint(
            "char_length(btrim(tenant_id)) > 0",
            name="ck_hndl_asset_risk_findings_tenant_id_non_empty",
        ),
        sa.CheckConstraint(
            "quantum_vulnerability_score >= 0.0 AND quantum_vulnerability_score <= 100.0",
            name="ck_hndl_asset_risk_findings_quantum_vuln_score_bounds",
        ),
        sa.CheckConstraint(
            "hndl_data_exposure_score >= 0.0 AND hndl_data_exposure_score <= 100.0",
            name="ck_hndl_asset_risk_findings_hndl_exposure_score_bounds",
        ),
        sa.CheckConstraint(
            "business_impact_score >= 0.0 AND business_impact_score <= 100.0",
            name="ck_hndl_asset_risk_findings_business_impact_score_bounds",
        ),
        sa.CheckConstraint(
            "migration_urgency_score >= 0.0 AND migration_urgency_score <= 100.0",
            name="ck_hndl_asset_risk_findings_migration_urgency_score_bounds",
        ),
        sa.CheckConstraint(
            "confidence_score >= 0.0 AND confidence_score <= 100.0",
            name="ck_hndl_asset_risk_findings_confidence_score_bounds",
        ),
        sa.CheckConstraint(
            "overall_severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_hndl_asset_risk_findings_overall_severity_allowed",
        ),
    )
    op.create_index(
        "ix_hndl_asset_risk_findings_tenant_id",
        "hndl_asset_risk_findings",
        ["tenant_id"],
    )
    op.create_index(
        "ix_hndl_findings_tenant_assessment",
        "hndl_asset_risk_findings",
        ["tenant_id", "assessment_id"],
    )
    op.create_index(
        "ix_hndl_findings_tenant_asset",
        "hndl_asset_risk_findings",
        ["tenant_id", "asset_id"],
    )
    op.create_index(
        "ix_hndl_findings_tenant_severity",
        "hndl_asset_risk_findings",
        ["tenant_id", "overall_severity"],
    )
    op.create_index(
        "ix_hndl_findings_tenant_exposure",
        "hndl_asset_risk_findings",
        ["tenant_id", "exposure_category"],
    )


def downgrade() -> None:
    op.drop_index("ix_hndl_findings_tenant_exposure", table_name="hndl_asset_risk_findings")
    op.drop_index("ix_hndl_findings_tenant_severity", table_name="hndl_asset_risk_findings")
    op.drop_index("ix_hndl_findings_tenant_asset", table_name="hndl_asset_risk_findings")
    op.drop_index("ix_hndl_findings_tenant_assessment", table_name="hndl_asset_risk_findings")
    op.drop_index("ix_hndl_asset_risk_findings_tenant_id", table_name="hndl_asset_risk_findings")
    op.drop_table("hndl_asset_risk_findings")

    op.drop_index("ix_hndl_risk_assessments_tenant_status", table_name="hndl_risk_assessments")
    op.drop_index("ix_hndl_risk_assessments_tenant_snapshot", table_name="hndl_risk_assessments")
    op.drop_index("ix_hndl_risk_assessments_tenant_created", table_name="hndl_risk_assessments")
    op.drop_index("ix_hndl_risk_assessments_tenant_id", table_name="hndl_risk_assessments")
    op.drop_table("hndl_risk_assessments")

    op.drop_index(
        "uq_hndl_risk_policies_active_tenant_name",
        table_name="hndl_risk_policies",
        postgresql_where=sa.text("is_active IS TRUE"),
    )
    op.drop_index("ix_hndl_risk_policies_tenant_name_active", table_name="hndl_risk_policies")
    op.drop_index("ix_hndl_risk_policies_tenant_id", table_name="hndl_risk_policies")
    op.drop_table("hndl_risk_policies")

    op.drop_constraint(
        "uq_crypto_assets_tenant_id_id",
        "crypto_assets",
        type_="unique",
    )
