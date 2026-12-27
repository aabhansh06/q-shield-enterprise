"""Create crypto_engine persistence tables.

Revision ID: 20261214_0001
Revises: None
Create Date: 2026-12-14 17:27:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "20261214_0001"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSONB_VARIANT = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "crypto_algorithm_catalog",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("algorithm_id", sa.String(length=64), nullable=False),
        sa.Column("parameter_set", sa.String(length=128), nullable=False),
        sa.Column("standard_reference", sa.String(length=256), nullable=False),
        sa.Column("primitive_role", sa.String(length=64), nullable=False),
        sa.Column("cryptographic_mode", sa.String(length=32), nullable=False),
        sa.Column("standardization_status", sa.String(length=32), nullable=False),
        sa.Column("security_purpose", sa.Text(), nullable=False),
        sa.Column("oid", sa.String(length=128), nullable=True),
        sa.Column("signature_oids", _JSONB_VARIANT, nullable=False),
        sa.Column("curve_name", sa.String(length=64), nullable=True),
        sa.Column("curve_oid", sa.String(length=128), nullable=True),
        sa.Column("tls_named_group_id", sa.String(length=32), nullable=True),
        sa.Column("key_size_bits", sa.Integer(), nullable=True),
        sa.Column("aliases", _JSONB_VARIANT, nullable=False),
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
            "key_size_bits IS NULL OR key_size_bits > 0",
            name=op.f("ck_crypto_algorithm_catalog_key_size_bits_positive"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_crypto_algorithm_catalog")),
        sa.UniqueConstraint(
            "parameter_set",
            name=op.f("uq_crypto_algorithm_catalog_parameter_set"),
        ),
    )
    op.create_index(
        op.f("ix_crypto_algorithm_catalog_algorithm_id"),
        "crypto_algorithm_catalog",
        ["algorithm_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_crypto_algorithm_catalog_cryptographic_mode"),
        "crypto_algorithm_catalog",
        ["cryptographic_mode"],
        unique=False,
    )
    op.create_index(
        op.f("ix_crypto_algorithm_catalog_oid"),
        "crypto_algorithm_catalog",
        ["oid"],
        unique=False,
    )
    op.create_index(
        op.f("ix_crypto_algorithm_catalog_primitive_role"),
        "crypto_algorithm_catalog",
        ["primitive_role"],
        unique=False,
    )

    op.create_table(
        "crypto_assessment_policies",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("policy_name", sa.String(length=128), nullable=False),
        sa.Column("policy_version", sa.String(length=64), nullable=False),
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
        sa.PrimaryKeyConstraint("id", name=op.f("pk_crypto_assessment_policies")),
        sa.UniqueConstraint(
            "tenant_id",
            "policy_name",
            "policy_version",
            name=op.f("uq_crypto_assessment_policies_tenant_id"),
        ),
    )
    op.create_index(
        op.f("ix_crypto_assessment_policies_tenant_id"),
        "crypto_assessment_policies",
        ["tenant_id"],
        unique=False,
    )
    op.create_index(
        "ix_crypto_assessment_policies_tenant_name_active",
        "crypto_assessment_policies",
        ["tenant_id", "policy_name", "is_active"],
        unique=False,
    )

    op.create_table(
        "crypto_assessment_records",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("policy_id", sa.Uuid(), nullable=True),
        sa.Column("algorithm_catalog_id", sa.Uuid(), nullable=True),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column("actor_id", sa.String(length=128), nullable=True),
        sa.Column("input_algorithm_name", sa.String(length=128), nullable=False),
        sa.Column("input_usage_context", sa.String(length=64), nullable=False),
        sa.Column("input_key_size_bits", sa.Integer(), nullable=True),
        sa.Column("normalized_algorithm", sa.String(length=128), nullable=False),
        sa.Column("algorithm_family", sa.String(length=64), nullable=True),
        sa.Column("primitive_role", sa.String(length=64), nullable=False),
        sa.Column("cryptographic_mode", sa.String(length=32), nullable=False),
        sa.Column("parameter_set", sa.String(length=64), nullable=True),
        sa.Column("oid_or_iana_id", sa.String(length=128), nullable=True),
        sa.Column("curve_name", sa.String(length=64), nullable=True),
        sa.Column("curve_oid", sa.String(length=128), nullable=True),
        sa.Column("tls_named_group_id", sa.String(length=32), nullable=True),
        sa.Column("signature_scheme", sa.String(length=64), nullable=True),
        sa.Column("signature_oid", sa.String(length=128), nullable=True),
        sa.Column("provider_name", sa.String(length=64), nullable=True),
        sa.Column("provider_version", sa.String(length=64), nullable=True),
        sa.Column("readiness", sa.String(length=32), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("recommended_replacement", sa.String(length=256), nullable=True),
        sa.Column("rationale", sa.Text(), nullable=False),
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
            "input_key_size_bits IS NULL OR input_key_size_bits > 0",
            name=op.f("ck_crypto_assessment_records_input_key_size_bits_positive"),
        ),
        sa.ForeignKeyConstraint(
            ["algorithm_catalog_id"],
            ["crypto_algorithm_catalog.id"],
            name=op.f("fk_crypto_assessment_records_algorithm_catalog_id_crypto_algorithm_catalog"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["policy_id"],
            ["crypto_assessment_policies.id"],
            name=op.f("fk_crypto_assessment_records_policy_id_crypto_assessment_policies"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_crypto_assessment_records")),
    )
    op.create_index(
        op.f("ix_crypto_assessment_records_algorithm_catalog_id"),
        "crypto_assessment_records",
        ["algorithm_catalog_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_crypto_assessment_records_algorithm_family"),
        "crypto_assessment_records",
        ["algorithm_family"],
        unique=False,
    )
    op.create_index(
        op.f("ix_crypto_assessment_records_cryptographic_mode"),
        "crypto_assessment_records",
        ["cryptographic_mode"],
        unique=False,
    )
    op.create_index(
        op.f("ix_crypto_assessment_records_normalized_algorithm"),
        "crypto_assessment_records",
        ["normalized_algorithm"],
        unique=False,
    )
    op.create_index(
        op.f("ix_crypto_assessment_records_policy_id"),
        "crypto_assessment_records",
        ["policy_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_crypto_assessment_records_readiness"),
        "crypto_assessment_records",
        ["readiness"],
        unique=False,
    )
    op.create_index(
        op.f("ix_crypto_assessment_records_request_id"),
        "crypto_assessment_records",
        ["request_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_crypto_assessment_records_severity"),
        "crypto_assessment_records",
        ["severity"],
        unique=False,
    )
    op.create_index(
        "ix_crypto_assessment_records_tenant_created",
        "crypto_assessment_records",
        ["tenant_id", "created_at"],
        unique=False,
    )
    op.create_index(
        op.f("ix_crypto_assessment_records_tenant_id"),
        "crypto_assessment_records",
        ["tenant_id"],
        unique=False,
    )
    op.create_index(
        "ix_crypto_assessment_records_tenant_readiness",
        "crypto_assessment_records",
        ["tenant_id", "readiness"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        "ix_crypto_assessment_records_tenant_readiness",
        table_name="crypto_assessment_records",
    )
    op.drop_index(
        op.f("ix_crypto_assessment_records_tenant_id"),
        table_name="crypto_assessment_records",
    )
    op.drop_index(
        "ix_crypto_assessment_records_tenant_created",
        table_name="crypto_assessment_records",
    )
    op.drop_index(
        op.f("ix_crypto_assessment_records_severity"),
        table_name="crypto_assessment_records",
    )
    op.drop_index(
        op.f("ix_crypto_assessment_records_request_id"),
        table_name="crypto_assessment_records",
    )
    op.drop_index(
        op.f("ix_crypto_assessment_records_readiness"),
        table_name="crypto_assessment_records",
    )
    op.drop_index(
        op.f("ix_crypto_assessment_records_policy_id"),
        table_name="crypto_assessment_records",
    )
    op.drop_index(
        op.f("ix_crypto_assessment_records_normalized_algorithm"),
        table_name="crypto_assessment_records",
    )
    op.drop_index(
        op.f("ix_crypto_assessment_records_cryptographic_mode"),
        table_name="crypto_assessment_records",
    )
    op.drop_index(
        op.f("ix_crypto_assessment_records_algorithm_family"),
        table_name="crypto_assessment_records",
    )
    op.drop_index(
        op.f("ix_crypto_assessment_records_algorithm_catalog_id"),
        table_name="crypto_assessment_records",
    )
    op.drop_table("crypto_assessment_records")

    op.drop_index(
        "ix_crypto_assessment_policies_tenant_name_active",
        table_name="crypto_assessment_policies",
    )
    op.drop_index(
        op.f("ix_crypto_assessment_policies_tenant_id"),
        table_name="crypto_assessment_policies",
    )
    op.drop_table("crypto_assessment_policies")

    op.drop_index(
        op.f("ix_crypto_algorithm_catalog_primitive_role"),
        table_name="crypto_algorithm_catalog",
    )
    op.drop_index(
        op.f("ix_crypto_algorithm_catalog_oid"),
        table_name="crypto_algorithm_catalog",
    )
    op.drop_index(
        op.f("ix_crypto_algorithm_catalog_cryptographic_mode"),
        table_name="crypto_algorithm_catalog",
    )
    op.drop_index(
        op.f("ix_crypto_algorithm_catalog_algorithm_id"),
        table_name="crypto_algorithm_catalog",
    )
    op.drop_table("crypto_algorithm_catalog")
