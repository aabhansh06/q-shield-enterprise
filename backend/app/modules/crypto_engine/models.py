"""SQLAlchemy 2.x persistence models for the Crypto Engine module."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    ForeignKey,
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


class CryptoAlgorithmModel(Base, TimestampMixin):
    """Persisted declarative catalog of cryptographic algorithm parameter sets."""

    __tablename__ = "crypto_algorithm_catalog"
    __table_args__ = (
        CheckConstraint(
            "key_size_bits IS NULL OR key_size_bits > 0",
            name="key_size_bits_positive",
        ),
        CheckConstraint(
            "char_length(btrim(parameter_set)) > 0",
            name="parameter_set_non_empty",
        ),
        CheckConstraint(
            "tls_named_group_id IS NULL OR char_length(btrim(tls_named_group_id)) > 0",
            name="tls_named_group_non_empty",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    algorithm_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    parameter_set: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    standard_reference: Mapped[str] = mapped_column(String(256), nullable=False)
    primitive_role: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    cryptographic_mode: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    standardization_status: Mapped[str] = mapped_column(String(32), nullable=False)
    security_purpose: Mapped[str] = mapped_column(Text, nullable=False)
    oid: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    signature_oids: Mapped[list[str]] = mapped_column(
        JSONB_VARIANT,
        nullable=False,
        default=list,
    )
    curve_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    curve_oid: Mapped[str | None] = mapped_column(String(128), nullable=True)
    tls_named_group_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    key_size_bits: Mapped[int | None] = mapped_column(Integer, nullable=True)
    aliases: Mapped[list[str]] = mapped_column(
        JSONB_VARIANT,
        nullable=False,
        default=list,
    )


class CryptoAssessmentPolicyModel(Base, TimestampMixin):
    """Tenant-scoped, versioned declarative assessment policies."""

    __tablename__ = "crypto_assessment_policies"
    __table_args__ = (
        UniqueConstraint("tenant_id", "policy_name", "policy_version"),
        UniqueConstraint(
            "tenant_id",
            "id",
            name="uq_crypto_assessment_policies_tenant_id_id",
        ),
        CheckConstraint(
            "char_length(btrim(tenant_id)) > 0",
            name="tenant_id_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(policy_name)) > 0",
            name="policy_name_non_empty",
        ),
        CheckConstraint(
            "char_length(btrim(policy_version)) > 0",
            name="policy_version_non_empty",
        ),
        Index(
            "ix_crypto_assessment_policies_tenant_name_active",
            "tenant_id",
            "policy_name",
            "is_active",
        ),
        Index(
            "uq_crypto_assessment_policies_active_tenant_name",
            "tenant_id",
            "policy_name",
            unique=True,
            postgresql_where=text("is_active IS TRUE"),
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    policy_name: Mapped[str] = mapped_column(String(128), nullable=False)
    policy_version: Mapped[str] = mapped_column(String(64), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    policy_config: Mapped[dict[str, Any]] = mapped_column(JSONB_VARIANT, nullable=False)
    created_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)


class CryptoAssessmentRecordModel(Base, TimestampMixin):
    """Persisted cryptographic assessment findings and sanitized metadata."""

    __tablename__ = "crypto_assessment_records"
    __table_args__ = (
        CheckConstraint(
            "input_key_size_bits IS NULL OR input_key_size_bits > 0",
            name="input_key_size_bits_positive",
        ),
        CheckConstraint(
            "char_length(btrim(tenant_id)) > 0",
            name="tenant_id_non_empty",
        ),
        CheckConstraint(
            "parameter_set IS NULL OR char_length(btrim(parameter_set)) > 0",
            name="parameter_set_non_empty",
        ),
        CheckConstraint(
            "tls_named_group_id IS NULL OR char_length(btrim(tls_named_group_id)) > 0",
            name="tls_named_group_non_empty",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "policy_id"],
            ["crypto_assessment_policies.tenant_id", "crypto_assessment_policies.id"],
            ondelete="RESTRICT",
            name="fk_crypto_assessment_records_tenant_policy",
        ),
        Index("ix_crypto_assessment_records_tenant_created", "tenant_id", "created_at"),
        Index("ix_crypto_assessment_records_tenant_readiness", "tenant_id", "readiness"),
        Index("ix_crypto_assessment_records_tenant_policy", "tenant_id", "policy_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    policy_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid,
        nullable=True,
        index=True,
    )
    algorithm_catalog_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid,
        ForeignKey("crypto_algorithm_catalog.id", ondelete="RESTRICT"),
        nullable=True,
        index=True,
    )
    request_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)

    input_algorithm_name: Mapped[str] = mapped_column(String(128), nullable=False)
    input_usage_context: Mapped[str] = mapped_column(String(64), nullable=False)
    input_key_size_bits: Mapped[int | None] = mapped_column(Integer, nullable=True)

    normalized_algorithm: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    algorithm_family: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    primitive_role: Mapped[str] = mapped_column(String(64), nullable=False)
    cryptographic_mode: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    parameter_set: Mapped[str | None] = mapped_column(String(64), nullable=True)

    oid_or_iana_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    curve_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    curve_oid: Mapped[str | None] = mapped_column(String(128), nullable=True)
    tls_named_group_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    signature_scheme: Mapped[str | None] = mapped_column(String(64), nullable=True)
    signature_oid: Mapped[str | None] = mapped_column(String(128), nullable=True)

    provider_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    provider_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    readiness: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    recommended_replacement: Mapped[str | None] = mapped_column(String(256), nullable=True)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_metadata: Mapped[dict[str, Any]] = mapped_column(
        JSONB_VARIANT,
        nullable=False,
        default=dict,
    )

    policy: Mapped[CryptoAssessmentPolicyModel | None] = relationship()
    algorithm: Mapped[CryptoAlgorithmModel | None] = relationship()
