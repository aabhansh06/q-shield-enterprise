"""Create Crypto-Agile Secure File Vault persistence tables.

Revision ID: 20261217_0010
Revises: 20261217_0009
Create Date: 2026-12-17 07:00:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "20261217_0010"
down_revision: str | Sequence[str] | None = "20261217_0009"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSONB = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    op.create_table(
        "vault_key_references",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("key_alias", sa.String(length=128), nullable=False),
        sa.Column("key_version", sa.Integer(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("backend_type", sa.String(length=32), nullable=False),
        sa.Column("protection_mode", sa.String(length=32), nullable=False),
        sa.Column("wrap_algorithm", sa.String(length=64), nullable=False),
        sa.Column("kem_algorithm", sa.String(length=64), nullable=True),
        sa.Column("provider_name", sa.String(length=128), nullable=False),
        sa.Column("provider_version", sa.String(length=64), nullable=False),
        sa.Column("external_key_uri", sa.String(length=512), nullable=True),
        sa.Column("public_key_fingerprint_sha256", sa.String(length=64), nullable=True),
        sa.Column("public_key_material_b64", sa.Text(), nullable=True),
        sa.Column("protected_kem_priv_b64", sa.Text(), nullable=True),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column("created_by_actor_id", sa.String(length=128), nullable=True),
        sa.Column("retired_at", sa.DateTime(timezone=True), nullable=True),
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
        sa.PrimaryKeyConstraint("id", name="pk_vault_key_references"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_vault_keys_tenant_id"),
        sa.UniqueConstraint(
            "tenant_id", "key_alias", "key_version", name="uq_vault_keys_alias_ver"
        ),
        sa.CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        sa.CheckConstraint("char_length(btrim(key_alias)) > 0", name="key_alias_non_empty"),
        sa.CheckConstraint("key_version >= 1", name="key_version_pos"),
        sa.CheckConstraint("status IN ('active', 'rotated', 'retired')", name="status_allowed"),
        sa.CheckConstraint(
            "backend_type IN ('env_master_key', 'aws_kms', 'hashicorp_vault', 'pkcs11_hsm')",
            name="backend_type_allowed",
        ),
        sa.CheckConstraint(
            "protection_mode IN ('classical', 'hybrid', 'post_quantum')",
            name="protection_mode_allowed",
        ),
        sa.CheckConstraint(
            "(is_active IS FALSE) OR (status = 'active')", name="active_flag_matches_status"
        ),
    )
    op.create_index("ix_vault_key_references_tenant_id", "vault_key_references", ["tenant_id"])
    op.create_index("ix_vault_keys_tenant_status", "vault_key_references", ["tenant_id", "status"])
    op.create_index(
        "uq_vault_keys_active_alias",
        "vault_key_references",
        ["tenant_id", "key_alias"],
        unique=True,
        postgresql_where=sa.text("is_active IS TRUE"),
    )

    op.create_table(
        "vault_key_rotation_events",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("key_alias", sa.String(length=128), nullable=False),
        sa.Column("from_key_id", sa.Uuid(), nullable=False),
        sa.Column("to_key_id", sa.Uuid(), nullable=False),
        sa.Column("from_version", sa.Integer(), nullable=False),
        sa.Column("to_version", sa.Integer(), nullable=False),
        sa.Column("rewrapped_versions_count", sa.Integer(), nullable=False),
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
        sa.PrimaryKeyConstraint("id", name="pk_vault_key_rotation_events"),
        sa.UniqueConstraint("tenant_id", "request_id", name="uq_vault_rotations_tenant_req"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "from_key_id"],
            ["vault_key_references.tenant_id", "vault_key_references.id"],
            ondelete="RESTRICT",
            name="fk_vault_rotations_from_key",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "to_key_id"],
            ["vault_key_references.tenant_id", "vault_key_references.id"],
            ondelete="RESTRICT",
            name="fk_vault_rotations_to_key",
        ),
        sa.CheckConstraint(
            "from_version >= 1 AND to_version > from_version", name="versions_ordered"
        ),
        sa.CheckConstraint("rewrapped_versions_count >= 0", name="rewrapped_non_neg"),
    )
    op.create_index(
        "ix_vault_key_rotation_events_tenant_id", "vault_key_rotation_events", ["tenant_id"]
    )
    op.create_index(
        "ix_vault_rotations_tenant_alias",
        "vault_key_rotation_events",
        ["tenant_id", "key_alias"],
    )

    op.create_table(
        "vault_files",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("filename", sa.String(length=180), nullable=False),
        sa.Column("content_type", sa.String(length=128), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("current_version_number", sa.Integer(), nullable=False),
        sa.Column("retention_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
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
        sa.PrimaryKeyConstraint("id", name="pk_vault_files"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_vault_files_tenant_id"),
        sa.UniqueConstraint("tenant_id", "request_id", name="uq_vault_files_tenant_req"),
        sa.CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        sa.CheckConstraint("char_length(btrim(filename)) > 0", name="filename_non_empty"),
        sa.CheckConstraint("current_version_number >= 0", name="version_non_neg"),
        sa.CheckConstraint("status IN ('active', 'deleted', 'expired')", name="status_allowed"),
    )
    op.create_index("ix_vault_files_tenant_id", "vault_files", ["tenant_id"])
    op.create_index("ix_vault_files_tenant_status", "vault_files", ["tenant_id", "status"])
    op.create_index("ix_vault_files_tenant_created", "vault_files", ["tenant_id", "created_at"])

    op.create_table(
        "vault_file_versions",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("file_id", sa.Uuid(), nullable=False),
        sa.Column("version_number", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("storage_object_key", sa.String(length=256), nullable=False),
        sa.Column("plaintext_size_bytes", sa.Integer(), nullable=False),
        sa.Column("ciphertext_size_bytes", sa.Integer(), nullable=False),
        sa.Column("plaintext_sha256", sa.String(length=64), nullable=False),
        sa.Column("ciphertext_sha256", sa.String(length=64), nullable=False),
        sa.Column("chunk_size_bytes", sa.Integer(), nullable=False),
        sa.Column("chunk_count", sa.Integer(), nullable=False),
        sa.Column("aead_algorithm", sa.String(length=64), nullable=False),
        sa.Column("data_nonce_prefix", sa.LargeBinary(length=8), nullable=False),
        sa.Column("key_reference_id", sa.Uuid(), nullable=False),
        sa.Column("wrap_algorithm", sa.String(length=64), nullable=False),
        sa.Column("kem_algorithm", sa.String(length=64), nullable=True),
        sa.Column("wrapped_dek_b64", sa.Text(), nullable=False),
        sa.Column("kem_ciphertext_b64", sa.Text(), nullable=True),
        sa.Column("kdf_algorithm", sa.String(length=64), nullable=False),
        sa.Column("kdf_salt_b64", sa.String(length=128), nullable=False),
        sa.Column("protection_mode", sa.String(length=32), nullable=False),
        sa.Column("quantum_readiness", sa.String(length=32), nullable=False),
        sa.Column("policy_requirement", sa.String(length=32), nullable=False),
        sa.Column("crypto_provider_name", sa.String(length=128), nullable=False),
        sa.Column("crypto_provider_version", sa.String(length=64), nullable=False),
        sa.Column("evidence_metadata", _JSONB, nullable=False),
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
        sa.PrimaryKeyConstraint("id", name="pk_vault_file_versions"),
        sa.UniqueConstraint("tenant_id", "file_id", "version_number", name="uq_vault_ver_file_num"),
        sa.UniqueConstraint("tenant_id", "request_id", name="uq_vault_ver_tenant_req"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "file_id"],
            ["vault_files.tenant_id", "vault_files.id"],
            ondelete="RESTRICT",
            name="fk_vault_versions_tenant_file",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "key_reference_id"],
            ["vault_key_references.tenant_id", "vault_key_references.id"],
            ondelete="RESTRICT",
            name="fk_vault_versions_tenant_key",
        ),
        sa.CheckConstraint("version_number >= 1", name="version_num_pos"),
        sa.CheckConstraint("plaintext_size_bytes >= 0", name="pt_size_non_neg"),
        sa.CheckConstraint("ciphertext_size_bytes >= 0", name="ct_size_non_neg"),
        sa.CheckConstraint("chunk_size_bytes >= 1", name="chunk_size_pos"),
        sa.CheckConstraint("chunk_count >= 1", name="chunk_count_pos"),
        sa.CheckConstraint("char_length(plaintext_sha256) = 64", name="pt_sha_len"),
        sa.CheckConstraint("char_length(ciphertext_sha256) = 64", name="ct_sha_len"),
        sa.CheckConstraint(
            "status IN ('staging', 'completed', 'failed', 'deleted')", name="status_allowed"
        ),
        sa.CheckConstraint(
            "protection_mode IN ('classical', 'hybrid', 'post_quantum', 'unknown')",
            name="protection_mode_allowed",
        ),
        sa.CheckConstraint(
            "quantum_readiness IN ('quantum_safe', 'hybrid', 'quantum_vulnerable', 'unknown')",
            name="readiness_allowed",
        ),
        sa.CheckConstraint(
            "policy_requirement IN ('classical_allowed', 'hybrid_required', 'pqc_required')",
            name="policy_req_allowed",
        ),
    )
    op.create_index("ix_vault_file_versions_tenant_id", "vault_file_versions", ["tenant_id"])
    op.create_index(
        "ix_vault_ver_tenant_file",
        "vault_file_versions",
        ["tenant_id", "file_id", "version_number"],
    )
    op.create_index(
        "ix_vault_ver_tenant_key",
        "vault_file_versions",
        ["tenant_id", "key_reference_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_vault_ver_tenant_key", table_name="vault_file_versions")
    op.drop_index("ix_vault_ver_tenant_file", table_name="vault_file_versions")
    op.drop_index("ix_vault_file_versions_tenant_id", table_name="vault_file_versions")
    op.drop_table("vault_file_versions")

    op.drop_index("ix_vault_files_tenant_created", table_name="vault_files")
    op.drop_index("ix_vault_files_tenant_status", table_name="vault_files")
    op.drop_index("ix_vault_files_tenant_id", table_name="vault_files")
    op.drop_table("vault_files")

    op.drop_index("ix_vault_rotations_tenant_alias", table_name="vault_key_rotation_events")
    op.drop_index("ix_vault_key_rotation_events_tenant_id", table_name="vault_key_rotation_events")
    op.drop_table("vault_key_rotation_events")

    op.drop_index("uq_vault_keys_active_alias", table_name="vault_key_references")
    op.drop_index("ix_vault_keys_tenant_status", table_name="vault_key_references")
    op.drop_index("ix_vault_key_references_tenant_id", table_name="vault_key_references")
    op.drop_table("vault_key_references")
