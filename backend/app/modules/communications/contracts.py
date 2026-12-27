"""Public contracts, validated DTOs, and ports for the Secure Communications Engine."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.errors import ValidationDomainError
from app.core.sanitization import (
    ensure_no_secret_patterns,
    sanitize_evidence_metadata,
    validate_identifier,
    validate_optional_identifier,
)
from app.domain.types import CryptographicMode, QuantumReadinessStatus

MAX_COMM_TITLE_LENGTH = 180
MAX_COMM_MESSAGE_BYTES = 64 * 1024  # 64 KiB bounded plaintext message size
MAX_COMM_RETENTION_DAYS = 3650


def _clean_ident(value: str, *, field_name: str, max_length: int) -> str:
    try:
        return validate_identifier(value, field_name=field_name, max_length=max_length)
    except ValidationDomainError as exc:
        raise ValueError(exc.message) from exc


def _clean_opt_ident(value: str | None, *, field_name: str, max_length: int) -> str | None:
    try:
        return validate_optional_identifier(value, field_name=field_name, max_length=max_length)
    except ValidationDomainError as exc:
        raise ValueError(exc.message) from exc


class CommPolicyRequirement(StrEnum):
    """Anti-downgrade cryptographic policy gate enforced on session establishment & rotation."""

    CLASSICAL_ALLOWED = "classical_allowed"
    HYBRID_REQUIRED = "hybrid_required"
    PQC_REQUIRED = "pqc_required"


class ConversationStatus(StrEnum):
    """Lifecycle states of a tenant-isolated secure conversation."""

    ACTIVE = "active"
    ARCHIVED = "archived"


class ParticipantRole(StrEnum):
    """Conversation membership authorization roles."""

    OWNER = "owner"
    MEMBER = "member"
    VIEWER = "viewer"


class ParticipantStatus(StrEnum):
    """Membership status preserving audit lineage for removed participants."""

    ACTIVE = "active"
    REMOVED = "removed"


class CommSessionStatus(StrEnum):
    """Cryptographic session lifecycle states."""

    ACTIVE = "active"
    ROTATED = "rotated"
    EXPIRED = "expired"
    REVOKED = "revoked"


class MessageDeliveryStatus(StrEnum):
    """Authenticated delivery and acknowledgement tracking states."""

    SENT = "sent"
    DELIVERED = "delivered"
    ACKNOWLEDGED = "acknowledged"


class MessageDecryptionStatus(StrEnum):
    """Explicit server-verified decryption outcome for returned messages."""

    VERIFIED = "verified"
    REVOKED_SESSION = "revoked_session"


class CommKeyEventType(StrEnum):
    """Immutable key-lifecycle event categories."""

    ESTABLISHED = "established"
    ROTATED = "rotated"
    REVOKED = "revoked"
    EXPIRED = "expired"


class CommunicationCryptoCapabilities(BaseModel):
    """Probed runtime cryptographic & ML-KEM-768 provider status (never fabricated)."""

    model_config = ConfigDict(frozen=True)

    cryptography_version: str
    openssl_version: str
    aes_256_gcm_supported: bool
    hkdf_sha256_supported: bool
    x25519_supported: bool
    ml_kem_768_supported: bool
    hybrid_x25519_mlkem768_supported: bool
    pqc_kem_provider_name: str | None = None
    pqc_kem_provider_version: str | None = None
    security_model: str = "server_mediated_session_aead"
    end_to_end_client_keys_managed: bool = False


class CreateConversationRequest(BaseModel):
    """Request to create a tenant-isolated secure conversation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    title: str = Field(min_length=1, max_length=MAX_COMM_TITLE_LENGTH)
    policy_requirement: CommPolicyRequirement = CommPolicyRequirement.CLASSICAL_ALLOWED
    retention_days: int | None = Field(default=None, ge=1, le=MAX_COMM_RETENTION_DAYS)
    initial_participant_actor_ids: list[str] = Field(default_factory=list, max_length=50)
    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("title")
    @classmethod
    def _validate_title(cls, value: str) -> str:
        return _clean_ident(value, field_name="title", max_length=MAX_COMM_TITLE_LENGTH)

    @field_validator("initial_participant_actor_ids")
    @classmethod
    def _validate_participants(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        seen: set[str] = set()
        for item in value:
            ident = _clean_ident(item, field_name="participant_actor_id", max_length=128)
            if ident not in seen:
                seen.add(ident)
                cleaned.append(ident)
        return cleaned

    @field_validator("request_id")
    @classmethod
    def _validate_req_id(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="request_id", max_length=64)


class AddParticipantRequest(BaseModel):
    """Request to add or reactivate an authenticated tenant participant."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    actor_id: str = Field(min_length=1, max_length=128)
    role: ParticipantRole = ParticipantRole.MEMBER
    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("actor_id")
    @classmethod
    def _validate_actor(cls, value: str) -> str:
        return _clean_ident(value, field_name="actor_id", max_length=128)

    @field_validator("request_id")
    @classmethod
    def _validate_req_id(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="request_id", max_length=64)


class EstablishSessionRequest(BaseModel):
    """Request to establish or rotate a conversation session key."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    protection_mode: CryptographicMode = CryptographicMode.CLASSICAL
    key_exchange_algorithm: str | None = Field(default=None, min_length=1, max_length=64)
    ttl_seconds: int = Field(default=86_400, ge=60, le=30 * 86_400)
    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("key_exchange_algorithm")
    @classmethod
    def _validate_kex(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="key_exchange_algorithm", max_length=64)

    @field_validator("request_id")
    @classmethod
    def _validate_req_id(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="request_id", max_length=64)

    @model_validator(mode="after")
    def _validate_mode_and_kex(self) -> EstablishSessionRequest:
        if self.protection_mode == CryptographicMode.UNKNOWN:
            raise ValueError("protection_mode cannot be 'unknown'.")
        if (
            self.protection_mode == CryptographicMode.CLASSICAL
            and self.key_exchange_algorithm is not None
            and self.key_exchange_algorithm.upper() not in {"X25519", "ECDH-X25519"}
        ):
            raise ValueError(
                "Classical mode only permits X25519 key agreement, not PQC/hybrid KEM algorithms."
            )
        return self


class RevokeSessionRequest(BaseModel):
    """Request to immediately revoke an active or rotated cryptographic session."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    reason: str = Field(default="operator_revocation", min_length=1, max_length=180)
    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("reason")
    @classmethod
    def _validate_reason(cls, value: str) -> str:
        return _clean_ident(value, field_name="reason", max_length=180)

    @field_validator("request_id")
    @classmethod
    def _validate_req_id(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="request_id", max_length=64)


class SendEncryptedMessageRequest(BaseModel):
    """Plaintext message submission encrypted immediately before persistence."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    body: str = Field(min_length=1, max_length=MAX_COMM_MESSAGE_BYTES)
    content_type: str = Field(default="text/plain", min_length=1, max_length=64)
    client_message_id: str | None = Field(default=None, min_length=1, max_length=64)
    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("body")
    @classmethod
    def _validate_body(cls, value: str) -> str:
        encoded = value.encode("utf-8")
        if not encoded or len(encoded) > MAX_COMM_MESSAGE_BYTES:
            raise ValueError(
                f"Message body must be between 1 and {MAX_COMM_MESSAGE_BYTES} UTF-8 bytes."
            )
        # Private keys/secrets must never be sent or stored as message payloads in this platform.
        try:
            ensure_no_secret_patterns(value, field_label="communications.message_body")
        except ValidationDomainError as exc:
            raise ValueError(exc.message) from exc
        return value

    @field_validator("content_type")
    @classmethod
    def _validate_content_type(cls, value: str) -> str:
        return _clean_ident(value, field_name="content_type", max_length=64)

    @field_validator("client_message_id", "request_id")
    @classmethod
    def _validate_ids(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="request_or_client_id", max_length=64)


class AcknowledgeMessageRequest(BaseModel):
    """Request recording an authenticated participant delivery acknowledgement."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("request_id")
    @classmethod
    def _validate_req_id(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="request_id", max_length=64)


class ParticipantSummary(BaseModel):
    """Public metadata for a conversation participant."""

    model_config = ConfigDict(frozen=True)

    participant_id: UUID
    conversation_id: UUID
    tenant_id: str
    actor_id: str
    role: ParticipantRole
    status: ParticipantStatus
    added_by_actor_id: str | None = None
    removed_by_actor_id: str | None = None
    joined_at: datetime
    removed_at: datetime | None = None


class CommSessionSummary(BaseModel):
    """Sanitized cryptographic session metadata (never includes private keys or wrapped DEKs)."""

    model_config = ConfigDict(frozen=True)

    session_id: UUID
    conversation_id: UUID
    tenant_id: str
    key_epoch: int = Field(ge=1)
    is_active: bool
    status: CommSessionStatus
    protection_mode: CryptographicMode
    quantum_readiness: QuantumReadinessStatus
    policy_requirement: CommPolicyRequirement
    key_exchange_algorithm: str
    aead_algorithm: str
    kdf_algorithm: str
    provider_name: str
    provider_version: str
    public_key_fingerprint_sha256: str
    next_sequence_number: int = Field(ge=1)
    expires_at: datetime
    revoked_at: datetime | None = None
    revocation_reason: str | None = None
    created_by_actor_id: str | None = None
    created_at: datetime


class CommKeyEventSummary(BaseModel):
    """Immutable key-establishment, rotation, revocation, or expiration audit record."""

    model_config = ConfigDict(frozen=True)

    event_id: UUID
    tenant_id: str
    conversation_id: UUID
    session_id: UUID
    from_session_id: UUID | None = None
    event_type: CommKeyEventType
    protection_mode: CryptographicMode
    key_exchange_algorithm: str
    aead_algorithm: str
    kdf_algorithm: str
    provider_name: str
    provider_version: str
    actor_id: str | None = None
    request_id: str
    evidence_metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime

    @field_validator("evidence_metadata")
    @classmethod
    def _sanitize_evidence(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            return sanitize_evidence_metadata(value, field_label="communications.evidence_metadata")
        except ValidationDomainError as exc:
            raise ValueError(exc.message) from exc


class CommMessageSummary(BaseModel):
    """Authenticated message view (plaintext verified via AEAD on active/rotated sessions only)."""

    model_config = ConfigDict(frozen=True)

    message_id: UUID
    conversation_id: UUID
    tenant_id: str
    session_id: UUID
    key_epoch: int = Field(ge=1)
    sequence_number: int = Field(ge=1)
    sender_actor_id: str
    content_type: str
    body: str | None = None
    decryption_status: MessageDecryptionStatus
    protection_mode: CryptographicMode
    quantum_readiness: QuantumReadinessStatus
    key_exchange_algorithm: str
    aead_algorithm: str
    ciphertext_sha256: str = Field(min_length=64, max_length=64)
    plaintext_sha256: str = Field(min_length=64, max_length=64)
    delivery_status: MessageDeliveryStatus
    acknowledged_acks: dict[str, str] = Field(default_factory=dict)
    acknowledged_by_actor_id: str | None = None
    acknowledged_at: datetime | None = None
    client_message_id: str | None = None
    request_id: str
    created_at: datetime


class ConversationSummary(BaseModel):
    """Tenant-isolated conversation overview + active session posture."""

    model_config = ConfigDict(frozen=True)

    conversation_id: UUID
    tenant_id: str
    title: str
    status: ConversationStatus
    policy_requirement: CommPolicyRequirement
    retention_days: int | None = None
    retention_expires_at: datetime | None = None
    archived_at: datetime | None = None
    participant_count: int = Field(ge=0)
    active_session: CommSessionSummary | None = None
    created_by_actor_id: str | None = None
    created_at: datetime
    updated_at: datetime


class HybridKeyEstablishmentResult(BaseModel):
    """Key establishment envelope material (ephemeral public metadata + wrapped session key)."""

    model_config = ConfigDict(frozen=True)

    protection_mode: CryptographicMode
    quantum_readiness: QuantumReadinessStatus
    key_exchange_algorithm: str
    aead_algorithm: str
    kdf_algorithm: str
    provider_name: str
    provider_version: str
    initiator_public_key_b64: str
    responder_public_key_b64: str
    kem_ciphertext_b64: str | None = None
    public_key_fingerprint_sha256: str
    kdf_salt_b64: str
    wrapped_session_key_b64: str


class KeyEstablishmentProvider(Protocol):
    """Pluggable hybrid/PQC key-establishment boundary (ML-KEM-768 + X25519 + HKDF-SHA-256)."""

    def get_capabilities(self) -> CommunicationCryptoCapabilities: ...

    def establish_session_key(
        self,
        *,
        tenant_id: str,
        conversation_id: UUID,
        session_id: UUID,
        key_epoch: int,
        policy_requirement: CommPolicyRequirement,
        requested_mode: CryptographicMode,
        requested_kex: str | None,
    ) -> HybridKeyEstablishmentResult: ...

    def unwrap_session_key(
        self,
        *,
        tenant_id: str,
        conversation_id: UUID,
        session_id: UUID,
        key_epoch: int,
        protection_mode: CryptographicMode,
        key_exchange_algorithm: str,
        wrapped_session_key_b64: str,
    ) -> bytes: ...


class CommunicationsPostureSummary(BaseModel):
    """Sanitized tenant Secure Communications protection and capability posture."""

    model_config = ConfigDict(frozen=True)

    total_conversations: int = Field(ge=0)
    active_conversations: int = Field(ge=0)
    archived_conversations: int = Field(ge=0)
    active_sessions: int = Field(ge=0)
    revoked_sessions: int = Field(ge=0)
    total_messages: int = Field(ge=0)
    sessions_by_mode: dict[str, int] = Field(default_factory=dict)
    ml_kem_768_supported: bool
    hybrid_x25519_mlkem768_supported: bool
    security_model: str


class CommunicationsPort(Protocol):
    """Public cross-module interface exposed by Secure Communications."""

    def get_capabilities(self) -> CommunicationCryptoCapabilities: ...

    def get_conversation(
        self,
        *,
        conversation_id: UUID,
        tenant_id: str,
        actor_id: str,
    ) -> ConversationSummary: ...

    def get_posture_summary(
        self,
        *,
        tenant_id: str,
        session: Any = None,
    ) -> CommunicationsPostureSummary: ...
