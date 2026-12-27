"""SQLAlchemy 2.x persistence models for Enterprise Secure Communications Engine."""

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


class CommunicationConversationModel(Base, TimestampMixin):
    """Tenant-isolated encrypted conversation header and retention/policy contract."""

    __tablename__ = "communication_conversations"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_comm_conv_tenant_id"),
        UniqueConstraint("tenant_id", "request_id", name="uq_comm_conv_tenant_req"),
        CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        CheckConstraint("char_length(btrim(title)) > 0", name="title_non_empty"),
        CheckConstraint("status IN ('active', 'archived')", name="status_allowed"),
        CheckConstraint(
            "policy_requirement IN ('classical_allowed', 'hybrid_required', 'pqc_required')",
            name="policy_req_allowed",
        ),
        Index("ix_comm_conv_tenant_status", "tenant_id", "status"),
        Index("ix_comm_conv_tenant_created", "tenant_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(180), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")
    policy_requirement: Mapped[str] = mapped_column(
        String(32), nullable=False, default="classical_allowed"
    )
    retention_days: Mapped[int | None] = mapped_column(Integer, nullable=True)
    retention_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)


class CommunicationParticipantModel(Base, TimestampMixin):
    """Authenticated tenant participant membership and authorization role per conversation."""

    __tablename__ = "communication_participants"
    __table_args__ = (
        UniqueConstraint("tenant_id", "conversation_id", "actor_id", name="uq_comm_part_actor"),
        ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["communication_conversations.tenant_id", "communication_conversations.id"],
            ondelete="RESTRICT",
            name="fk_comm_part_tenant_conv",
        ),
        CheckConstraint("char_length(btrim(actor_id)) > 0", name="actor_id_non_empty"),
        CheckConstraint("role IN ('owner', 'member', 'viewer')", name="role_allowed"),
        CheckConstraint("status IN ('active', 'removed')", name="status_allowed"),
        Index("ix_comm_part_tenant_actor", "tenant_id", "actor_id", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    conversation_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    actor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="member")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")
    added_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    removed_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    removed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class CommunicationSessionModel(Base, TimestampMixin):
    """Tenant-isolated cryptographic session epoch metadata and wrapped session key.

    Never persists raw private asymmetric/KEM keys or plaintext message contents.
    """

    __tablename__ = "communication_sessions"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_comm_sess_tenant_id"),
        UniqueConstraint("tenant_id", "request_id", name="uq_comm_sess_tenant_req"),
        UniqueConstraint(
            "tenant_id", "conversation_id", "key_epoch", name="uq_comm_sess_conv_epoch"
        ),
        ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["communication_conversations.tenant_id", "communication_conversations.id"],
            ondelete="RESTRICT",
            name="fk_comm_sess_tenant_conv",
        ),
        CheckConstraint("key_epoch >= 1", name="key_epoch_pos"),
        CheckConstraint("next_sequence_number >= 1", name="next_seq_pos"),
        CheckConstraint(
            "status IN ('active', 'rotated', 'expired', 'revoked')",
            name="status_allowed",
        ),
        CheckConstraint(
            "(is_active IS FALSE) OR (status = 'active')", name="active_matches_status"
        ),
        CheckConstraint(
            "protection_mode IN ('classical', 'hybrid', 'post_quantum')",
            name="protection_mode_allowed",
        ),
        CheckConstraint(
            "quantum_readiness IN ('quantum_safe', 'hybrid', 'quantum_vulnerable', 'unknown')",
            name="readiness_allowed",
        ),
        Index(
            "uq_comm_sessions_active_conv",
            "tenant_id",
            "conversation_id",
            unique=True,
            sqlite_where=text("is_active = 1"),
            postgresql_where=text("is_active IS TRUE"),
        ),
        Index("ix_comm_sess_tenant_conv", "tenant_id", "conversation_id", "key_epoch"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    conversation_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    key_epoch: Mapped[int] = mapped_column(Integer, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")
    protection_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    quantum_readiness: Mapped[str] = mapped_column(String(32), nullable=False)
    policy_requirement: Mapped[str] = mapped_column(String(32), nullable=False)
    key_exchange_algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    aead_algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    kdf_algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    provider_name: Mapped[str] = mapped_column(String(128), nullable=False)
    provider_version: Mapped[str] = mapped_column(String(64), nullable=False)
    initiator_public_key_b64: Mapped[str] = mapped_column(Text, nullable=False)
    responder_public_key_b64: Mapped[str] = mapped_column(Text, nullable=False)
    kem_ciphertext_b64: Mapped[str | None] = mapped_column(Text, nullable=True)
    public_key_fingerprint_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    kdf_salt_b64: Mapped[str] = mapped_column(String(128), nullable=False)
    wrapped_session_key_b64: Mapped[str] = mapped_column(Text, nullable=False)
    nonce_prefix: Mapped[bytes] = mapped_column(LargeBinary(8), nullable=False)
    next_sequence_number: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revocation_reason: Mapped[str | None] = mapped_column(String(180), nullable=True)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)


class CommunicationMessageModel(Base, TimestampMixin):
    """Encrypted, replay-protected message record (stores ciphertext and AAD hashes only)."""

    __tablename__ = "communication_messages"
    __table_args__ = (
        UniqueConstraint("tenant_id", "request_id", name="uq_comm_msg_tenant_req"),
        UniqueConstraint("tenant_id", "session_id", "sequence_number", name="uq_comm_msg_sess_seq"),
        UniqueConstraint(
            "tenant_id", "conversation_id", "client_message_id", name="uq_comm_msg_client_id"
        ),
        ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["communication_conversations.tenant_id", "communication_conversations.id"],
            ondelete="RESTRICT",
            name="fk_comm_msg_tenant_conv",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "session_id"],
            ["communication_sessions.tenant_id", "communication_sessions.id"],
            ondelete="RESTRICT",
            name="fk_comm_msg_tenant_sess",
        ),
        CheckConstraint("sequence_number >= 1", name="seq_pos"),
        CheckConstraint("key_epoch >= 1", name="epoch_pos"),
        CheckConstraint("char_length(ciphertext_sha256) = 64", name="ct_sha_len"),
        CheckConstraint("char_length(plaintext_sha256) = 64", name="pt_sha_len"),
        CheckConstraint("char_length(aad_sha256) = 64", name="aad_sha_len"),
        CheckConstraint(
            "delivery_status IN ('sent', 'delivered', 'acknowledged')",
            name="delivery_status_allowed",
        ),
        CheckConstraint(
            "protection_mode IN ('classical', 'hybrid', 'post_quantum')",
            name="protection_mode_allowed",
        ),
        CheckConstraint(
            "quantum_readiness IN ('quantum_safe', 'hybrid', 'quantum_vulnerable', 'unknown')",
            name="readiness_allowed",
        ),
        Index("ix_comm_msg_tenant_conv_created", "tenant_id", "conversation_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    conversation_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    session_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    key_epoch: Mapped[int] = mapped_column(Integer, nullable=False)
    sequence_number: Mapped[int] = mapped_column(Integer, nullable=False)
    sender_actor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    content_type: Mapped[str] = mapped_column(String(64), nullable=False)
    ciphertext_b64: Mapped[str] = mapped_column(Text, nullable=False)
    nonce: Mapped[bytes] = mapped_column(LargeBinary(12), nullable=False)
    ciphertext_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    plaintext_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    aad_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    protection_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    quantum_readiness: Mapped[str] = mapped_column(String(32), nullable=False)
    key_exchange_algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    aead_algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    delivery_status: Mapped[str] = mapped_column(String(32), nullable=False, default="sent")
    acknowledged_acks: Mapped[dict[str, Any]] = mapped_column(
        JSONB_VARIANT, nullable=False, default=dict
    )
    acknowledged_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    acknowledged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    client_message_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)


class CommunicationKeyEventModel(Base, TimestampMixin):
    """Immutable audit trail for session key establishment, rotation, and revocation."""

    __tablename__ = "communication_key_events"
    __table_args__ = (
        UniqueConstraint("tenant_id", "request_id", name="uq_comm_kev_tenant_req"),
        ForeignKeyConstraint(
            ["tenant_id", "conversation_id"],
            ["communication_conversations.tenant_id", "communication_conversations.id"],
            ondelete="RESTRICT",
            name="fk_comm_kev_tenant_conv",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "session_id"],
            ["communication_sessions.tenant_id", "communication_sessions.id"],
            ondelete="RESTRICT",
            name="fk_comm_kev_tenant_sess",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "from_session_id"],
            ["communication_sessions.tenant_id", "communication_sessions.id"],
            ondelete="RESTRICT",
            name="fk_comm_kev_from_sess",
        ),
        CheckConstraint(
            "event_type IN ('established', 'rotated', 'revoked', 'expired')",
            name="event_type_allowed",
        ),
        Index("ix_comm_kev_tenant_conv", "tenant_id", "conversation_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    conversation_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    session_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    from_session_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    event_type: Mapped[str] = mapped_column(String(32), nullable=False)
    protection_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    key_exchange_algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    aead_algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    kdf_algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    provider_name: Mapped[str] = mapped_column(String(128), nullable=False)
    provider_version: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_metadata: Mapped[dict[str, Any]] = mapped_column(
        JSONB_VARIANT, nullable=False, default=dict
    )
