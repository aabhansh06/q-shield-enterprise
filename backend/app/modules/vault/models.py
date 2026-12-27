"""SQLAlchemy 2.x persistence models for Crypto-Agile Secure File Vault."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import JSONB_VARIANT, Base, TimestampMixin


class VaultKeyReferenceModel(Base, TimestampMixin):
    """Persisted tenant-scoped KEK reference and wrapped PQC/hybrid handle metadata.

    Never stores raw DEKs, unencrypted KEK secrets, or plaintext private keys.
    """

    __tablename__ = "vault_key_references"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_vault_keys_tenant_id"),
        UniqueConstraint("tenant_id", "key_alias", "key_version", name="uq_vault_keys_alias_ver"),
        CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        CheckConstraint("char_length(btrim(key_alias)) > 0", name="key_alias_non_empty"),
        CheckConstraint("key_version >= 1", name="key_version_pos"),
        CheckConstraint(
            "status IN ('active', 'rotated', 'retired')",
            name="status_allowed",
        ),
        CheckConstraint(
            "backend_type IN ('env_master_key', 'aws_kms', 'hashicorp_vault', 'pkcs11_hsm')",
            name="backend_type_allowed",
        ),
        CheckConstraint(
            "protection_mode IN ('classical', 'hybrid', 'post_quantum')",
            name="protection_mode_allowed",
        ),
        CheckConstraint(
            "(is_active IS FALSE) OR (status = 'active')",
            name="active_flag_matches_status",
        ),
        Index(
            "uq_vault_keys_active_alias",
            "tenant_id",
            "key_alias",
            unique=True,
            sqlite_where=text("is_active = 1"),
            postgresql_where=text("is_active IS TRUE"),
        ),
        Index("ix_vault_keys_tenant_status", "tenant_id", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    key_alias: Mapped[str] = mapped_column(String(128), nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")
    backend_type: Mapped[str] = mapped_column(String(32), nullable=False)
    protection_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    wrap_algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    kem_algorithm: Mapped[str | None] = mapped_column(String(64), nullable=True)
    provider_name: Mapped[str] = mapped_column(String(128), nullable=False)
    provider_version: Mapped[str] = mapped_column(String(64), nullable=False)
    external_key_uri: Mapped[str | None] = mapped_column(String(512), nullable=True)
    public_key_fingerprint_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    public_key_material_b64: Mapped[str | None] = mapped_column(Text, nullable=True)
    protected_kem_priv_b64: Mapped[str | None] = mapped_column(Text, nullable=True)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    retired_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class VaultKeyRotationEventModel(Base, TimestampMixin):
    """Immutable audit trail of tenant key rotations and DEK rewrap counts."""

    __tablename__ = "vault_key_rotation_events"
    __table_args__ = (
        UniqueConstraint("tenant_id", "request_id", name="uq_vault_rotations_tenant_req"),
        ForeignKeyConstraint(
            ["tenant_id", "from_key_id"],
            ["vault_key_references.tenant_id", "vault_key_references.id"],
            ondelete="RESTRICT",
            name="fk_vault_rotations_from_key",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "to_key_id"],
            ["vault_key_references.tenant_id", "vault_key_references.id"],
            ondelete="RESTRICT",
            name="fk_vault_rotations_to_key",
        ),
        CheckConstraint("from_version >= 1 AND to_version > from_version", name="versions_ordered"),
        CheckConstraint("rewrapped_versions_count >= 0", name="rewrapped_non_neg"),
        Index("ix_vault_rotations_tenant_alias", "tenant_id", "key_alias"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    key_alias: Mapped[str] = mapped_column(String(128), nullable=False)
    from_key_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    to_key_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    from_version: Mapped[int] = mapped_column(Integer, nullable=False)
    to_version: Mapped[int] = mapped_column(Integer, nullable=False)
    rewrapped_versions_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)


class VaultFileModel(Base, TimestampMixin):
    """Logical tenant-isolated encrypted file record."""

    __tablename__ = "vault_files"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_vault_files_tenant_id"),
        UniqueConstraint("tenant_id", "request_id", name="uq_vault_files_tenant_req"),
        CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        CheckConstraint("char_length(btrim(filename)) > 0", name="filename_non_empty"),
        CheckConstraint("current_version_number >= 0", name="version_non_neg"),
        CheckConstraint(
            "status IN ('active', 'deleted', 'expired')",
            name="status_allowed",
        ),
        Index("ix_vault_files_tenant_status", "tenant_id", "status"),
        Index("ix_vault_files_tenant_created", "tenant_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    filename: Mapped[str] = mapped_column(String(180), nullable=False)
    content_type: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")
    current_version_number: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    retention_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)


class VaultFileVersionModel(Base, TimestampMixin):
    """Immutable cryptographic envelope & ciphertext metadata per file version."""

    __tablename__ = "vault_file_versions"
    __table_args__ = (
        UniqueConstraint("tenant_id", "file_id", "version_number", name="uq_vault_ver_file_num"),
        UniqueConstraint("tenant_id", "request_id", name="uq_vault_ver_tenant_req"),
        ForeignKeyConstraint(
            ["tenant_id", "file_id"],
            ["vault_files.tenant_id", "vault_files.id"],
            ondelete="RESTRICT",
            name="fk_vault_versions_tenant_file",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "key_reference_id"],
            ["vault_key_references.tenant_id", "vault_key_references.id"],
            ondelete="RESTRICT",
            name="fk_vault_versions_tenant_key",
        ),
        CheckConstraint("version_number >= 1", name="version_num_pos"),
        CheckConstraint("plaintext_size_bytes >= 0", name="pt_size_non_neg"),
        CheckConstraint("ciphertext_size_bytes >= 0", name="ct_size_non_neg"),
        CheckConstraint("chunk_size_bytes >= 1", name="chunk_size_pos"),
        CheckConstraint("chunk_count >= 1", name="chunk_count_pos"),
        CheckConstraint("char_length(plaintext_sha256) = 64", name="pt_sha_len"),
        CheckConstraint("char_length(ciphertext_sha256) = 64", name="ct_sha_len"),
        CheckConstraint(
            "status IN ('staging', 'completed', 'failed', 'deleted')",
            name="status_allowed",
        ),
        CheckConstraint(
            "protection_mode IN ('classical', 'hybrid', 'post_quantum', 'unknown')",
            name="protection_mode_allowed",
        ),
        CheckConstraint(
            "quantum_readiness IN ('quantum_safe', 'hybrid', 'quantum_vulnerable', 'unknown')",
            name="readiness_allowed",
        ),
        CheckConstraint(
            "policy_requirement IN ('classical_allowed', 'hybrid_required', 'pqc_required')",
            name="policy_req_allowed",
        ),
        Index("ix_vault_ver_tenant_file", "tenant_id", "file_id", "version_number"),
        Index("ix_vault_ver_tenant_key", "tenant_id", "key_reference_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    file_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="staging")
    storage_object_key: Mapped[str] = mapped_column(String(256), nullable=False)
    plaintext_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    ciphertext_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    plaintext_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    ciphertext_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    chunk_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    chunk_count: Mapped[int] = mapped_column(Integer, nullable=False)
    aead_algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    data_nonce_prefix: Mapped[bytes] = mapped_column(LargeBinary(8), nullable=False)
    key_reference_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    wrap_algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    kem_algorithm: Mapped[str | None] = mapped_column(String(64), nullable=True)
    wrapped_dek_b64: Mapped[str] = mapped_column(Text, nullable=False)
    kem_ciphertext_b64: Mapped[str | None] = mapped_column(Text, nullable=True)
    kdf_algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    kdf_salt_b64: Mapped[str] = mapped_column(String(128), nullable=False)
    protection_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    quantum_readiness: Mapped[str] = mapped_column(String(32), nullable=False)
    policy_requirement: Mapped[str] = mapped_column(String(32), nullable=False)
    crypto_provider_name: Mapped[str] = mapped_column(String(128), nullable=False)
    crypto_provider_version: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_metadata: Mapped[dict[str, Any]] = mapped_column(
        JSONB_VARIANT, nullable=False, default=dict
    )
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
