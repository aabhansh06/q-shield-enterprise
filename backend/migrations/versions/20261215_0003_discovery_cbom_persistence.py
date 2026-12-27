"""Create discovery and CBOM persistence tables.

Revision ID: 20261215_0003
Revises: 20261215_0002
Create Date: 2026-12-15 22:09:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "20261215_0003"
down_revision: str | Sequence[str] | None = "20261215_0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSONB_VARIANT = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "discovery_targets",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("target_type", sa.String(length=64), nullable=False),
        sa.Column("target_identifier", sa.String(length=512), nullable=False),
        sa.Column("is_authorized", sa.Boolean(), nullable=False),
        sa.Column("allow_private_network", sa.Boolean(), nullable=False),
        sa.Column("authorized_by_actor_id", sa.String(length=128), nullable=True),
        sa.Column("authorized_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("target_metadata", _JSONB_VARIANT, nullable=False),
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
        sa.CheckConstraint(
            "char_length(btrim(tenant_id)) > 0",
            name=op.f("ck_discovery_targets_tenant_id_non_empty"),
        ),
        sa.CheckConstraint(
            "char_length(btrim(name)) > 0",
            name=op.f("ck_discovery_targets_name_non_empty"),
        ),
        sa.CheckConstraint(
            "char_length(btrim(target_type)) > 0",
            name=op.f("ck_discovery_targets_target_type_non_empty"),
        ),
        sa.CheckConstraint(
            "char_length(btrim(target_identifier)) > 0",
            name=op.f("ck_discovery_targets_target_identifier_non_empty"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_discovery_targets")),
        sa.UniqueConstraint(
            "tenant_id",
            "id",
            name="uq_discovery_targets_tenant_id_id",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "target_type",
            "target_identifier",
            name="uq_discovery_targets_tenant_type_identifier",
        ),
    )
    op.create_index(
        op.f("ix_discovery_targets_tenant_id"),
        "discovery_targets",
        ["tenant_id"],
        unique=False,
    )
    op.create_index(
        "ix_discovery_targets_tenant_type_auth",
        "discovery_targets",
        ["tenant_id", "target_type", "is_authorized"],
        unique=False,
    )

    op.create_table(
        "discovery_jobs",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("trigger_type", sa.String(length=32), nullable=False),
        sa.Column("requested_by_actor_id", sa.String(length=128), nullable=True),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error_summary", sa.String(length=512), nullable=True),
        sa.Column("summary_counts", _JSONB_VARIANT, nullable=False),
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
        sa.CheckConstraint(
            "char_length(btrim(tenant_id)) > 0",
            name=op.f("ck_discovery_jobs_tenant_id_non_empty"),
        ),
        sa.CheckConstraint(
            "char_length(btrim(status)) > 0",
            name=op.f("ck_discovery_jobs_status_non_empty"),
        ),
        sa.CheckConstraint(
            "char_length(btrim(trigger_type)) > 0",
            name=op.f("ck_discovery_jobs_trigger_type_non_empty"),
        ),
        sa.CheckConstraint(
            "char_length(btrim(request_id)) > 0",
            name=op.f("ck_discovery_jobs_request_id_non_empty"),
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "target_id"],
            ["discovery_targets.tenant_id", "discovery_targets.id"],
            name="fk_discovery_jobs_tenant_target",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_discovery_jobs")),
        sa.UniqueConstraint(
            "tenant_id",
            "id",
            name="uq_discovery_jobs_tenant_id_id",
        ),
    )
    op.create_index(
        "ix_discovery_jobs_tenant_created",
        "discovery_jobs",
        ["tenant_id", "created_at"],
        unique=False,
    )
    op.create_index(
        op.f("ix_discovery_jobs_tenant_id"),
        "discovery_jobs",
        ["tenant_id"],
        unique=False,
    )
    op.create_index(
        "ix_discovery_jobs_tenant_status",
        "discovery_jobs",
        ["tenant_id", "status"],
        unique=False,
    )
    op.create_index(
        "ix_discovery_jobs_tenant_target",
        "discovery_jobs",
        ["tenant_id", "target_id"],
        unique=False,
    )

    op.create_table(
        "cbom_snapshots",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("job_id", sa.Uuid(), nullable=True),
        sa.Column("bom_format", sa.String(length=32), nullable=False),
        sa.Column("spec_version", sa.String(length=16), nullable=False),
        sa.Column("serial_number", sa.String(length=128), nullable=False),
        sa.Column("snapshot_version", sa.Integer(), nullable=False),
        sa.Column("asset_count", sa.Integer(), nullable=False),
        sa.Column("risk_summary", _JSONB_VARIANT, nullable=False),
        sa.Column("cbom_document", _JSONB_VARIANT, nullable=False),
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
        sa.CheckConstraint(
            "char_length(btrim(tenant_id)) > 0",
            name=op.f("ck_cbom_snapshots_tenant_id_non_empty"),
        ),
        sa.CheckConstraint(
            "char_length(btrim(bom_format)) > 0",
            name=op.f("ck_cbom_snapshots_bom_format_non_empty"),
        ),
        sa.CheckConstraint(
            "char_length(btrim(spec_version)) > 0",
            name=op.f("ck_cbom_snapshots_spec_version_non_empty"),
        ),
        sa.CheckConstraint(
            "char_length(btrim(serial_number)) > 0",
            name=op.f("ck_cbom_snapshots_serial_number_non_empty"),
        ),
        sa.CheckConstraint(
            "snapshot_version >= 1",
            name=op.f("ck_cbom_snapshots_snapshot_version_pos"),
        ),
        sa.CheckConstraint(
            "asset_count >= 0",
            name=op.f("ck_cbom_snapshots_asset_count_non_neg"),
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "job_id"],
            ["discovery_jobs.tenant_id", "discovery_jobs.id"],
            name="fk_cbom_snapshots_tenant_job",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "target_id"],
            ["discovery_targets.tenant_id", "discovery_targets.id"],
            name="fk_cbom_snapshots_tenant_target",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_cbom_snapshots")),
        sa.UniqueConstraint(
            "tenant_id",
            "id",
            name="uq_cbom_snapshots_tenant_id_id",
        ),
        sa.UniqueConstraint(
            "tenant_id",
            "serial_number",
            name="uq_cbom_snapshots_tenant_serial",
        ),
    )
    op.create_index(
        "ix_cbom_snapshots_tenant_created",
        "cbom_snapshots",
        ["tenant_id", "created_at"],
        unique=False,
    )
    op.create_index(
        op.f("ix_cbom_snapshots_tenant_id"),
        "cbom_snapshots",
        ["tenant_id"],
        unique=False,
    )
    op.create_index(
        "ix_cbom_snapshots_tenant_job",
        "cbom_snapshots",
        ["tenant_id", "job_id"],
        unique=False,
    )
    op.create_index(
        "ix_cbom_snapshots_tenant_target",
        "cbom_snapshots",
        ["tenant_id", "target_id"],
        unique=False,
    )

    op.create_table(
        "crypto_assets",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("snapshot_id", sa.Uuid(), nullable=False),
        sa.Column("asset_type", sa.String(length=32), nullable=False),
        sa.Column("source_type", sa.String(length=64), nullable=False),
        sa.Column("source_location", sa.String(length=512), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_inferred", sa.Boolean(), nullable=False),
        sa.Column("inference_basis", sa.String(length=256), nullable=True),
        sa.Column("raw_algorithm_name", sa.String(length=128), nullable=False),
        sa.Column("oid_or_iana_id", sa.String(length=128), nullable=True),
        sa.Column("key_size_bits", sa.Integer(), nullable=True),
        sa.Column("curve_name", sa.String(length=64), nullable=True),
        sa.Column("signature_scheme", sa.String(length=64), nullable=True),
        sa.Column("signature_oid", sa.String(length=128), nullable=True),
        sa.Column("tls_version", sa.String(length=32), nullable=True),
        sa.Column("cipher_suite", sa.String(length=128), nullable=True),
        sa.Column("provider_name", sa.String(length=64), nullable=True),
        sa.Column("provider_version", sa.String(length=64), nullable=True),
        sa.Column("cert_subject", sa.String(length=512), nullable=True),
        sa.Column("cert_issuer", sa.String(length=512), nullable=True),
        sa.Column("cert_serial_number", sa.String(length=128), nullable=True),
        sa.Column("cert_not_before", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cert_not_after", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cert_sha256_fingerprint", sa.String(length=64), nullable=True),
        sa.Column("package_name", sa.String(length=256), nullable=True),
        sa.Column("package_version", sa.String(length=64), nullable=True),
        sa.Column("package_ecosystem", sa.String(length=32), nullable=True),
        sa.Column("normalized_algorithm", sa.String(length=128), nullable=False),
        sa.Column("algorithm_family", sa.String(length=64), nullable=True),
        sa.Column("primitive_role", sa.String(length=64), nullable=False),
        sa.Column("cryptographic_mode", sa.String(length=32), nullable=False),
        sa.Column("parameter_set", sa.String(length=64), nullable=True),
        sa.Column("readiness", sa.String(length=32), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("recommended_replacement", sa.String(length=256), nullable=True),
        sa.Column("rationale", sa.Text(), nullable=False),
        sa.Column("assessment_policy_id", sa.Uuid(), nullable=True),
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
        sa.CheckConstraint(
            "char_length(btrim(tenant_id)) > 0",
            name=op.f("ck_crypto_assets_tenant_id_non_empty"),
        ),
        sa.CheckConstraint(
            "char_length(btrim(asset_type)) > 0",
            name=op.f("ck_crypto_assets_asset_type_non_empty"),
        ),
        sa.CheckConstraint(
            "asset_type IN ('certificate', 'public_key', 'algorithm', 'protocol', 'library')",
            name=op.f("ck_crypto_assets_asset_type_allowed"),
        ),
        sa.CheckConstraint(
            "char_length(btrim(source_type)) > 0",
            name=op.f("ck_crypto_assets_source_type_non_empty"),
        ),
        sa.CheckConstraint(
            "char_length(btrim(source_location)) > 0",
            name=op.f("ck_crypto_assets_source_location_non_empty"),
        ),
        sa.CheckConstraint(
            "char_length(btrim(raw_algorithm_name)) > 0",
            name=op.f("ck_crypto_assets_raw_algorithm_non_empty"),
        ),
        sa.CheckConstraint(
            "char_length(btrim(normalized_algorithm)) > 0",
            name=op.f("ck_crypto_assets_normalized_alg_non_empty"),
        ),
        sa.CheckConstraint(
            "char_length(btrim(primitive_role)) > 0",
            name=op.f("ck_crypto_assets_primitive_role_non_empty"),
        ),
        sa.CheckConstraint(
            "char_length(btrim(cryptographic_mode)) > 0",
            name=op.f("ck_crypto_assets_crypto_mode_non_empty"),
        ),
        sa.CheckConstraint(
            "char_length(btrim(readiness)) > 0",
            name=op.f("ck_crypto_assets_readiness_non_empty"),
        ),
        sa.CheckConstraint(
            "char_length(btrim(severity)) > 0",
            name=op.f("ck_crypto_assets_severity_non_empty"),
        ),
        sa.CheckConstraint(
            "key_size_bits IS NULL OR key_size_bits > 0",
            name=op.f("ck_crypto_assets_key_size_bits_positive"),
        ),
        sa.CheckConstraint(
            "(is_inferred IS FALSE AND inference_basis IS NULL) OR "
            "(is_inferred IS TRUE AND inference_basis IS NOT NULL AND "
            "char_length(btrim(inference_basis)) > 0)",
            name=op.f("ck_crypto_assets_inference_consistent"),
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["cbom_snapshots.tenant_id", "cbom_snapshots.id"],
            name="fk_crypto_assets_tenant_snapshot",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_crypto_assets")),
    )
    op.create_index(
        "ix_crypto_assets_normalized_algorithm",
        "crypto_assets",
        ["normalized_algorithm"],
        unique=False,
    )
    op.create_index(
        "ix_crypto_assets_tenant_asset_type",
        "crypto_assets",
        ["tenant_id", "asset_type"],
        unique=False,
    )
    op.create_index(
        "ix_crypto_assets_tenant_crypto_mode",
        "crypto_assets",
        ["tenant_id", "cryptographic_mode"],
        unique=False,
    )
    op.create_index(
        op.f("ix_crypto_assets_tenant_id"),
        "crypto_assets",
        ["tenant_id"],
        unique=False,
    )
    op.create_index(
        "ix_crypto_assets_tenant_readiness",
        "crypto_assets",
        ["tenant_id", "readiness"],
        unique=False,
    )
    op.create_index(
        "ix_crypto_assets_tenant_severity",
        "crypto_assets",
        ["tenant_id", "severity"],
        unique=False,
    )
    op.create_index(
        "ix_crypto_assets_tenant_snapshot",
        "crypto_assets",
        ["tenant_id", "snapshot_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_crypto_assets_tenant_snapshot", table_name="crypto_assets")
    op.drop_index("ix_crypto_assets_tenant_severity", table_name="crypto_assets")
    op.drop_index("ix_crypto_assets_tenant_readiness", table_name="crypto_assets")
    op.drop_index(op.f("ix_crypto_assets_tenant_id"), table_name="crypto_assets")
    op.drop_index("ix_crypto_assets_tenant_crypto_mode", table_name="crypto_assets")
    op.drop_index("ix_crypto_assets_tenant_asset_type", table_name="crypto_assets")
    op.drop_index("ix_crypto_assets_normalized_algorithm", table_name="crypto_assets")
    op.drop_table("crypto_assets")

    op.drop_index("ix_cbom_snapshots_tenant_target", table_name="cbom_snapshots")
    op.drop_index("ix_cbom_snapshots_tenant_job", table_name="cbom_snapshots")
    op.drop_index(op.f("ix_cbom_snapshots_tenant_id"), table_name="cbom_snapshots")
    op.drop_index("ix_cbom_snapshots_tenant_created", table_name="cbom_snapshots")
    op.drop_table("cbom_snapshots")

    op.drop_index("ix_discovery_jobs_tenant_target", table_name="discovery_jobs")
    op.drop_index("ix_discovery_jobs_tenant_status", table_name="discovery_jobs")
    op.drop_index(op.f("ix_discovery_jobs_tenant_id"), table_name="discovery_jobs")
    op.drop_index("ix_discovery_jobs_tenant_created", table_name="discovery_jobs")
    op.drop_table("discovery_jobs")

    op.drop_index("ix_discovery_targets_tenant_type_auth", table_name="discovery_targets")
    op.drop_index(op.f("ix_discovery_targets_tenant_id"), table_name="discovery_targets")
    op.drop_table("discovery_targets")
