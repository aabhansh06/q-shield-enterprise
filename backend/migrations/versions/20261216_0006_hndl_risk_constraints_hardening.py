"""Add scope consistency and enum CHECK constraints for HNDL risk tables.

Revision ID: 20261216_0006
Revises: 20261216_0005
Create Date: 2026-12-17 00:05:00+00:00
"""

from collections.abc import Sequence

from alembic import op

revision: str = "20261216_0006"
down_revision: str | Sequence[str] | None = "20261216_0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_check_constraint(
        "scope_targets_consistent",
        "hndl_risk_assessments",
        "(assessment_scope = 'snapshot' AND snapshot_id IS NOT NULL "
        "AND target_asset_id IS NULL) OR "
        "(assessment_scope = 'asset' AND snapshot_id IS NOT NULL "
        "AND target_asset_id IS NOT NULL)",
    )
    op.create_check_constraint(
        "confidence_level_allowed",
        "hndl_asset_risk_findings",
        "confidence_level IN ('high', 'medium', 'low', 'insufficient_evidence')",
    )
    op.create_check_constraint(
        "exposure_category_allowed",
        "hndl_asset_risk_findings",
        "exposure_category IN ('key_establishment_confidentiality', "
        "'symmetric_encryption_chain', 'digital_signature_pki', "
        "'cryptographic_library_dependency', 'unknown_exposure')",
    )
    op.create_check_constraint(
        "primitive_role_allowed",
        "hndl_asset_risk_findings",
        "primitive_role IN ('kem', 'key_agreement', 'hybrid_key_agreement', "
        "'key_transport', 'asymmetric_encryption', 'digital_signature', "
        "'symmetric_aead', 'kdf', 'hash', 'other')",
    )
    op.create_check_constraint(
        "cryptographic_mode_allowed",
        "hndl_asset_risk_findings",
        "cryptographic_mode IN ('classical', 'hybrid', 'post_quantum', 'unknown')",
    )
    op.create_check_constraint(
        "readiness_allowed",
        "hndl_asset_risk_findings",
        "readiness IN ('quantum_safe', 'hybrid', 'quantum_vulnerable', 'unknown')",
    )


def downgrade() -> None:
    op.drop_constraint(
        "readiness_allowed",
        "hndl_asset_risk_findings",
        type_="check",
    )
    op.drop_constraint(
        "cryptographic_mode_allowed",
        "hndl_asset_risk_findings",
        type_="check",
    )
    op.drop_constraint(
        "primitive_role_allowed",
        "hndl_asset_risk_findings",
        type_="check",
    )
    op.drop_constraint(
        "exposure_category_allowed",
        "hndl_asset_risk_findings",
        type_="check",
    )
    op.drop_constraint(
        "confidence_level_allowed",
        "hndl_asset_risk_findings",
        type_="check",
    )
    op.drop_constraint(
        "scope_targets_consistent",
        "hndl_risk_assessments",
        type_="check",
    )
