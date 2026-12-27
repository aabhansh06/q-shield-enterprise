"""SQLAlchemy 2.x persistence models for the Cryptographic Discovery and CBOM module."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import JSONB_VARIANT, Base, TimestampMixin


class DiscoveryTargetModel(Base, TimestampMixin):
    """Tenant-scoped authorized discovery target definitions."""

    __tablename__ = "discovery_targets"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "id",
            name="uq_discovery_targets_tenant_id_id",
        ),
        UniqueConstraint(
            "tenant_id",
            "target_type",
            "target_identifier",
            name="uq_discovery_targets_tenant_type_identifier",
        ),
        CheckConstraint(
            "char_length(btrim(tenant_id)) > 0",
            name="tenant_id_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(name)) > 0",
            name="name_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(target_type)) > 0",
            name="target_type_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(target_identifier)) > 0",
            name="target_identifier_non_empty",
        ),
        Index(
            "ix_discovery_targets_tenant_type_auth",
            "tenant_id",
            "target_type",
            "is_authorized",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    target_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_identifier: Mapped[str] = mapped_column(String(512), nullable=False)
    is_authorized: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    allow_private_network: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    authorized_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    authorized_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    target_metadata: Mapped[dict[str, Any]] = mapped_column(
        JSONB_VARIANT,
        nullable=False,
        default=dict,
    )


class DiscoveryJobModel(Base, TimestampMixin):
    """Tenant-scoped discovery execution jobs bound to an authorized target."""

    __tablename__ = "discovery_jobs"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "id",
            name="uq_discovery_jobs_tenant_id_id",
        ),
        UniqueConstraint(
            "tenant_id",
            "target_id",
            "request_id",
            name="uq_discovery_jobs_tenant_target_request_id",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "target_id"],
            ["discovery_targets.tenant_id", "discovery_targets.id"],
            ondelete="RESTRICT",
            name="fk_discovery_jobs_tenant_target",
        ),
        CheckConstraint(
            "char_length(btrim(tenant_id)) > 0",
            name="tenant_id_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(status)) > 0",
            name="status_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(trigger_type)) > 0",
            name="trigger_type_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(request_id)) > 0",
            name="request_id_non_empty",
        ),
        Index("ix_discovery_jobs_tenant_target", "tenant_id", "target_id"),
        Index("ix_discovery_jobs_tenant_status", "tenant_id", "status"),
        Index("ix_discovery_jobs_tenant_created", "tenant_id", "created_at"),
        Index(
            "uq_discovery_jobs_active_tenant_target",
            "tenant_id",
            "target_id",
            unique=True,
            postgresql_where=text("status IN ('pending', 'running')"),
            sqlite_where=text("status IN ('pending', 'running')"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    target_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    trigger_type: Mapped[str] = mapped_column(String(32), nullable=False)
    requested_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    error_summary: Mapped[str | None] = mapped_column(String(512), nullable=True)
    summary_counts: Mapped[dict[str, int]] = mapped_column(
        JSONB_VARIANT,
        nullable=False,
        default=dict,
    )

    target: Mapped[DiscoveryTargetModel] = relationship()


class CbomSnapshotModel(Base, TimestampMixin):
    """Tenant-scoped CycloneDX-compatible CBOM snapshot."""

    __tablename__ = "cbom_snapshots"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "id",
            name="uq_cbom_snapshots_tenant_id_id",
        ),
        UniqueConstraint(
            "tenant_id",
            "serial_number",
            name="uq_cbom_snapshots_tenant_serial",
        ),
        UniqueConstraint(
            "tenant_id",
            "target_id",
            "snapshot_version",
            name="uq_cbom_snapshots_tenant_target_version",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "target_id"],
            ["discovery_targets.tenant_id", "discovery_targets.id"],
            ondelete="RESTRICT",
            name="fk_cbom_snapshots_tenant_target",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "job_id"],
            ["discovery_jobs.tenant_id", "discovery_jobs.id"],
            ondelete="RESTRICT",
            name="fk_cbom_snapshots_tenant_job",
        ),
        CheckConstraint(
            "char_length(btrim(tenant_id)) > 0",
            name="tenant_id_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(bom_format)) > 0",
            name="bom_format_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(spec_version)) > 0",
            name="spec_version_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(serial_number)) > 0",
            name="serial_number_non_empty",
        ),
        CheckConstraint(
            "snapshot_version >= 1",
            name="snapshot_version_pos",
        ),
        CheckConstraint(
            "asset_count >= 0",
            name="asset_count_non_neg",
        ),
        Index("ix_cbom_snapshots_tenant_target", "tenant_id", "target_id"),
        Index("ix_cbom_snapshots_tenant_job", "tenant_id", "job_id"),
        Index("ix_cbom_snapshots_tenant_created", "tenant_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    target_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    job_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    bom_format: Mapped[str] = mapped_column(String(32), nullable=False, default="CycloneDX")
    spec_version: Mapped[str] = mapped_column(String(16), nullable=False, default="1.6")
    serial_number: Mapped[str] = mapped_column(String(128), nullable=False)
    snapshot_version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    asset_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    risk_summary: Mapped[dict[str, Any]] = mapped_column(
        JSONB_VARIANT,
        nullable=False,
        default=dict,
    )
    cbom_document: Mapped[dict[str, Any]] = mapped_column(
        JSONB_VARIANT,
        nullable=False,
        default=dict,
    )
    created_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)

    target: Mapped[DiscoveryTargetModel] = relationship()
    job: Mapped[DiscoveryJobModel | None] = relationship(overlaps="target")
    assets: Mapped[list[CryptoAssetModel]] = relationship(
        back_populates="snapshot",
        cascade="all, delete-orphan",
        overlaps="job,target",
    )


class CryptoAssetModel(Base, TimestampMixin):
    """Persisted non-secret cryptographic asset inventory entry owned by Discovery."""

    __tablename__ = "crypto_assets"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "id",
            name="uq_crypto_assets_tenant_id_id",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "snapshot_id"],
            ["cbom_snapshots.tenant_id", "cbom_snapshots.id"],
            ondelete="CASCADE",
            name="fk_crypto_assets_tenant_snapshot",
        ),
        CheckConstraint(
            "char_length(btrim(tenant_id)) > 0",
            name="tenant_id_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(asset_type)) > 0",
            name="asset_type_non_empty",
        ),
        CheckConstraint(
            "asset_type IN ('certificate', 'public_key', 'algorithm', 'protocol', 'library')",
            name="asset_type_allowed",
        ),
        CheckConstraint(
            "char_length(btrim(source_type)) > 0",
            name="source_type_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(source_location)) > 0",
            name="source_location_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(raw_algorithm_name)) > 0",
            name="raw_algorithm_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(normalized_algorithm)) > 0",
            name="normalized_alg_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(primitive_role)) > 0",
            name="primitive_role_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(cryptographic_mode)) > 0",
            name="crypto_mode_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(readiness)) > 0",
            name="readiness_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(severity)) > 0",
            name="severity_non_empty",
        ),
        CheckConstraint(
            "key_size_bits IS NULL OR key_size_bits > 0",
            name="key_size_bits_positive",
        ),
        CheckConstraint(
            "(is_inferred IS FALSE AND inference_basis IS NULL) OR "
            "(is_inferred IS TRUE AND inference_basis IS NOT NULL AND "
            "char_length(btrim(inference_basis)) > 0)",
            name="inference_consistent",
        ),
        Index("ix_crypto_assets_tenant_snapshot", "tenant_id", "snapshot_id"),
        Index("ix_crypto_assets_tenant_asset_type", "tenant_id", "asset_type"),
        Index("ix_crypto_assets_tenant_readiness", "tenant_id", "readiness"),
        Index("ix_crypto_assets_tenant_severity", "tenant_id", "severity"),
        Index("ix_crypto_assets_tenant_crypto_mode", "tenant_id", "cryptographic_mode"),
        Index("ix_crypto_assets_normalized_algorithm", "normalized_algorithm"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    snapshot_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    asset_type: Mapped[str] = mapped_column(String(32), nullable=False)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False)
    source_location: Mapped[str] = mapped_column(String(512), nullable=False)
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(UTC),
        nullable=False,
    )
    is_inferred: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    inference_basis: Mapped[str | None] = mapped_column(String(256), nullable=True)

    raw_algorithm_name: Mapped[str] = mapped_column(String(128), nullable=False)
    oid_or_iana_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    key_size_bits: Mapped[int | None] = mapped_column(Integer, nullable=True)
    curve_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    signature_scheme: Mapped[str | None] = mapped_column(String(64), nullable=True)
    signature_oid: Mapped[str | None] = mapped_column(String(128), nullable=True)
    tls_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    cipher_suite: Mapped[str | None] = mapped_column(String(128), nullable=True)
    provider_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    provider_version: Mapped[str | None] = mapped_column(String(64), nullable=True)

    cert_subject: Mapped[str | None] = mapped_column(String(512), nullable=True)
    cert_issuer: Mapped[str | None] = mapped_column(String(512), nullable=True)
    cert_serial_number: Mapped[str | None] = mapped_column(String(128), nullable=True)
    cert_not_before: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cert_not_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cert_sha256_fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)

    package_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    package_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    package_ecosystem: Mapped[str | None] = mapped_column(String(32), nullable=True)

    normalized_algorithm: Mapped[str] = mapped_column(String(128), nullable=False)
    algorithm_family: Mapped[str | None] = mapped_column(String(64), nullable=True)
    primitive_role: Mapped[str] = mapped_column(String(64), nullable=False)
    cryptographic_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    parameter_set: Mapped[str | None] = mapped_column(String(64), nullable=True)
    readiness: Mapped[str] = mapped_column(String(32), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    recommended_replacement: Mapped[str | None] = mapped_column(String(256), nullable=True)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    assessment_policy_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    evidence_metadata: Mapped[dict[str, Any]] = mapped_column(
        JSONB_VARIANT,
        nullable=False,
        default=dict,
    )

    snapshot: Mapped[CbomSnapshotModel] = relationship(
        back_populates="assets",
        overlaps="job,target",
    )
