"""Public contracts, DTOs, and port boundaries for the Crypto-Agile Secure File Vault."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from contextlib import AbstractContextManager
from datetime import datetime
from enum import StrEnum
from typing import IO, Any, Protocol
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

VAULT_CHUNK_SIZE_BYTES = 65_536  # 64 KiB streaming AEAD chunk size
DEFAULT_VAULT_MAX_FILE_BYTES = 8 * 1024 * 1024  # 8 MiB max file payload
MAX_VAULT_RETENTION_DAYS = 3650
MAX_VAULT_FILENAME_LENGTH = 180

_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


def validate_vault_filename(value: str) -> str:
    """Strictly sanitize user-supplied filenames against traversal, injection, and secrets."""
    if not isinstance(value, str):
        raise ValueError("filename must be a string.")
    cleaned = value.strip()
    if not cleaned or len(cleaned) > MAX_VAULT_FILENAME_LENGTH:
        raise ValueError(f"filename must be between 1 and {MAX_VAULT_FILENAME_LENGTH} characters.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("filename must not contain control characters.")
    if "/" in cleaned or "\\" in cleaned or "\x00" in cleaned:
        raise ValueError("filename must not contain path separators or traversal components.")
    if cleaned in {".", ".."} or ".." in cleaned or cleaned.startswith("."):
        raise ValueError("filename contains forbidden relative or hidden path markers.")
    if (
        ":" in cleaned
        or "*" in cleaned
        or "?" in cleaned
        or "<" in cleaned
        or ">" in cleaned
        or '"' in cleaned
        or ";" in cleaned
    ):
        raise ValueError("filename contains disallowed characters.")
    stem = cleaned.split(".")[0].upper()
    if stem in _WINDOWS_RESERVED_NAMES:
        raise ValueError("filename uses a reserved OS device name.")
    try:
        ensure_no_secret_patterns(cleaned, field_label="vault.filename")
    except ValidationDomainError as exc:
        raise ValueError(exc.message) from exc
    return cleaned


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


class KeyBackendType(StrEnum):
    """Explicit key-encryption key (KEK) storage/provider backends."""

    ENV_MASTER_KEY = "env_master_key"
    AWS_KMS = "aws_kms"
    HASHICORP_VAULT = "hashicorp_vault"
    PKCS11_HSM = "pkcs11_hsm"


class KeyStatus(StrEnum):
    """Key reference lifecycle states."""

    ACTIVE = "active"
    ROTATED = "rotated"
    RETIRED = "retired"


class VaultPolicyRequirement(StrEnum):
    """Cryptographic protection policy gate enforced on upload/rotation."""

    CLASSICAL_ALLOWED = "classical_allowed"
    HYBRID_REQUIRED = "hybrid_required"
    PQC_REQUIRED = "pqc_required"


class VaultFileStatus(StrEnum):
    """Logical file record states."""

    ACTIVE = "active"
    DELETED = "deleted"
    EXPIRED = "expired"


class VaultVersionStatus(StrEnum):
    """Upload & ciphertext version lifecycle states."""

    STAGING = "staging"
    COMPLETED = "completed"
    FAILED = "failed"
    DELETED = "deleted"


class IntegrityCheckStatus(StrEnum):
    """Result of ciphertext + AEAD authentication-tag + key verification."""

    VERIFIED = "verified"
    CORRUPTED = "corrupted"
    KEY_UNAVAILABLE = "key_unavailable"
    MISSING_OBJECT = "missing_object"


class VaultCryptoCapabilities(BaseModel):
    """Probed runtime cryptographic capabilities (never assumed or hardcoded)."""

    model_config = ConfigDict(frozen=True)

    cryptography_version: str
    openssl_version: str
    aes_256_gcm_supported: bool
    hkdf_sha256_supported: bool
    aes_kwp_supported: bool
    x25519_supported: bool
    ml_kem_768_supported: bool
    hybrid_x25519_mlkem768_supported: bool
    pqc_kem_provider_name: str | None = None
    pqc_kem_provider_version: str | None = None


class CreateVaultKeyRequest(BaseModel):
    """Request to register/provision a tenant-scoped Vault KEK reference."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    key_alias: str = Field(min_length=1, max_length=128)
    backend_type: KeyBackendType = KeyBackendType.ENV_MASTER_KEY
    protection_mode: CryptographicMode = CryptographicMode.CLASSICAL
    kem_algorithm: str | None = Field(default=None, min_length=1, max_length=64)
    external_key_uri: str | None = Field(default=None, min_length=1, max_length=512)
    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("key_alias")
    @classmethod
    def _validate_alias(cls, value: str) -> str:
        return _clean_ident(value, field_name="key_alias", max_length=128)

    @field_validator("kem_algorithm")
    @classmethod
    def _validate_kem(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="kem_algorithm", max_length=64)

    @field_validator("external_key_uri")
    @classmethod
    def _validate_uri(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="external_key_uri", max_length=512)

    @field_validator("request_id")
    @classmethod
    def _validate_req_id(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="request_id", max_length=64)

    @model_validator(mode="after")
    def _validate_mode_and_kem_compatibility(self) -> CreateVaultKeyRequest:
        if self.protection_mode == CryptographicMode.CLASSICAL and self.kem_algorithm is not None:
            raise ValueError(
                "kem_algorithm cannot be specified when protection_mode is 'classical'."
            )
        return self


class RotateVaultKeyRequest(BaseModel):
    """Request to rotate a tenant Vault KEK version safely without silent downgrade."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    protection_mode: CryptographicMode | None = None
    kem_algorithm: str | None = Field(default=None, min_length=1, max_length=64)
    rewrap_existing_versions: bool = False
    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("kem_algorithm")
    @classmethod
    def _validate_kem(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="kem_algorithm", max_length=64)

    @field_validator("request_id")
    @classmethod
    def _validate_req_id(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="request_id", max_length=64)

    @model_validator(mode="after")
    def _validate_rotation_mode_and_kem(self) -> RotateVaultKeyRequest:
        if self.protection_mode == CryptographicMode.CLASSICAL and self.kem_algorithm is not None:
            raise ValueError(
                "kem_algorithm cannot be specified when protection_mode is 'classical'."
            )
        return self


class VaultKeyReferenceSummary(BaseModel):
    """Public metadata for a tenant KEK reference (never contains private or raw keys)."""

    model_config = ConfigDict(frozen=True)

    key_id: UUID
    tenant_id: str
    key_alias: str
    key_version: int = Field(ge=1)
    is_active: bool
    status: KeyStatus
    backend_type: KeyBackendType
    protection_mode: CryptographicMode
    wrap_algorithm: str
    kem_algorithm: str | None = None
    provider_name: str
    provider_version: str
    external_key_uri: str | None = None
    public_key_fingerprint_sha256: str | None = None
    dependent_version_count: int = Field(default=0, ge=0)
    created_by_actor_id: str | None = None
    created_at: datetime
    retired_at: datetime | None = None


class VaultKeyRotationSummary(BaseModel):
    """Outcome record for a key rotation and optional re-wrapping workflow."""

    model_config = ConfigDict(frozen=True)

    rotation_id: UUID
    tenant_id: str
    key_alias: str
    from_key_id: UUID
    to_key_id: UUID
    from_version: int = Field(ge=1)
    to_version: int = Field(ge=2)
    rewrapped_versions_count: int = Field(ge=0)
    new_key: VaultKeyReferenceSummary
    rotated_at: datetime


class VaultFileUploadMetadata(BaseModel):
    """Validated metadata accompanying a streaming encrypted Vault upload."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    filename: str = Field(min_length=1, max_length=MAX_VAULT_FILENAME_LENGTH)
    content_type: str = Field(default="application/octet-stream", min_length=1, max_length=128)
    key_alias: str = Field(default="default-vault-kek", min_length=1, max_length=128)
    policy_requirement: VaultPolicyRequirement = VaultPolicyRequirement.CLASSICAL_ALLOWED
    retention_days: int | None = Field(default=None, ge=1, le=MAX_VAULT_RETENTION_DAYS)
    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("filename")
    @classmethod
    def _validate_filename(cls, value: str) -> str:
        return validate_vault_filename(value)

    @field_validator("content_type")
    @classmethod
    def _validate_content_type(cls, value: str) -> str:
        return _clean_ident(value, field_name="content_type", max_length=128)

    @field_validator("key_alias")
    @classmethod
    def _validate_alias(cls, value: str) -> str:
        return _clean_ident(value, field_name="key_alias", max_length=128)

    @field_validator("request_id")
    @classmethod
    def _validate_req_id(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="request_id", max_length=64)


class VaultFileVersionSummary(BaseModel):
    """Sanitized metadata & cryptographic evidence for one immutable file version."""

    model_config = ConfigDict(frozen=True)

    version_id: UUID
    file_id: UUID
    tenant_id: str
    version_number: int = Field(ge=1)
    status: VaultVersionStatus
    plaintext_size_bytes: int = Field(ge=0)
    ciphertext_size_bytes: int = Field(ge=0)
    plaintext_sha256: str = Field(min_length=64, max_length=64)
    ciphertext_sha256: str = Field(min_length=64, max_length=64)
    chunk_size_bytes: int = Field(ge=1)
    chunk_count: int = Field(ge=1)
    aead_algorithm: str
    wrap_algorithm: str
    kem_algorithm: str | None = None
    kdf_algorithm: str
    protection_mode: CryptographicMode
    quantum_readiness: QuantumReadinessStatus
    policy_requirement: VaultPolicyRequirement
    key_reference_id: UUID
    key_version: int = Field(ge=1)
    crypto_provider_name: str
    crypto_provider_version: str
    evidence_metadata: dict[str, Any] = Field(default_factory=dict)
    created_by_actor_id: str | None = None
    request_id: str
    created_at: datetime

    @field_validator("evidence_metadata")
    @classmethod
    def _sanitize_evidence(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            return sanitize_evidence_metadata(value, field_label="vault.evidence_metadata")
        except ValidationDomainError as exc:
            raise ValueError(exc.message) from exc


class VaultFileSummary(BaseModel):
    """Sanitized file metadata + active encrypted version summary (no filesystem paths)."""

    model_config = ConfigDict(frozen=True)

    file_id: UUID
    tenant_id: str
    filename: str
    content_type: str
    status: VaultFileStatus
    current_version_number: int = Field(ge=0)
    retention_expires_at: datetime | None = None
    created_by_actor_id: str | None = None
    created_at: datetime
    updated_at: datetime
    deleted_at: datetime | None = None
    active_version: VaultFileVersionSummary | None = None


class VaultIntegrityVerificationResult(BaseModel):
    """Outcome of independent ciphertext digest & chunked AEAD tag verification."""

    model_config = ConfigDict(frozen=True)

    file_id: UUID
    version_id: UUID
    version_number: int = Field(ge=1)
    status: IntegrityCheckStatus
    ciphertext_digest_matched: bool
    aead_tags_verified: bool
    plaintext_digest_matched: bool
    verified_chunks: int = Field(ge=0)
    detail: str
    verified_at: datetime


class VaultRewrapResult(BaseModel):
    """Result of re-wrapping an existing file version DEK to the current active KEK."""

    model_config = ConfigDict(frozen=True)

    file_id: UUID
    version_id: UUID
    previous_key_id: UUID
    new_key_id: UUID
    new_key_version: int = Field(ge=1)
    protection_mode: CryptographicMode
    quantum_readiness: QuantumReadinessStatus
    rewrapped_at: datetime


class VaultDecryptedDownload(BaseModel):
    """Streamed plaintext download envelope carrying verified chunk iterator."""

    model_config = ConfigDict(frozen=True, arbitrary_types_allowed=True)

    file: VaultFileSummary
    version: VaultFileVersionSummary
    plaintext_chunks: Iterator[bytes]


class PqcKemBackend(Protocol):
    """Explicit capability & encapsulation boundary for approved NIST FIPS 203 ML-KEM-768."""

    @property
    def provider_name(self) -> str: ...

    @property
    def provider_version(self) -> str: ...

    def supports_ml_kem_768(self) -> bool: ...

    def generate_keypair_ml_kem_768(self) -> tuple[bytes, bytes]:
        """Return ``(encapsulation_public_key_bytes, key_handle_or_secret_ref)``."""
        ...

    def encapsulate_ml_kem_768(self, public_key: bytes) -> tuple[bytes, bytes]:
        """Return ``(kem_ciphertext_bytes, shared_secret_bytes)``."""
        ...

    def decapsulate_ml_kem_768(self, private_key_ref: bytes, ciphertext: bytes) -> bytes:
        """Return 32-byte ``shared_secret_bytes``."""
        ...


class VaultStoragePort(Protocol):
    """Binary ciphertext storage adapter port (never receives plaintext)."""

    def open_staged_writer(self, *, staging_key: str) -> AbstractContextManager[IO[bytes]]: ...

    def write_staged_chunks(
        self,
        *,
        staging_key: str,
        chunks: Iterable[bytes],
    ) -> int: ...

    def promote_staged(self, *, staging_key: str, final_key: str) -> None: ...

    def abort_staged(self, *, staging_key: str) -> None: ...

    def open_ciphertext_chunks(self, *, object_key: str, chunk_size: int) -> Iterator[bytes]: ...

    def delete_object(self, *, object_key: str) -> bool: ...


class KeyManagementPort(Protocol):
    """Explicit KEK/DEK key-wrapping and lifecycle abstraction."""

    def get_capabilities(self) -> VaultCryptoCapabilities: ...

    def generate_key_material(
        self,
        *,
        tenant_id: str,
        key_id: UUID,
        key_version: int,
        backend_type: KeyBackendType,
        protection_mode: CryptographicMode,
        kem_algorithm: str | None,
    ) -> dict[str, Any]: ...

    def wrap_dek(
        self,
        *,
        tenant_id: str,
        key_ref: VaultKeyReferenceSummary,
        dek: bytes,
        aad: bytes,
        public_key_b64: str | None = None,
    ) -> dict[str, Any]: ...

    def unwrap_dek(
        self,
        *,
        tenant_id: str,
        key_ref: VaultKeyReferenceSummary,
        wrapped_payload: dict[str, Any],
        aad: bytes,
    ) -> bytes: ...


class VaultPostureSummary(BaseModel):
    """Sanitized tenant Vault security, storage quota, and key-lifecycle telemetry."""

    model_config = ConfigDict(frozen=True)

    total_keys: int = Field(ge=0)
    active_keys: int = Field(ge=0)
    deprecated_keys: int = Field(ge=0)
    retired_keys: int = Field(ge=0)
    deprecated_keys_with_dependents: int = Field(ge=0)
    active_files: int = Field(ge=0)
    total_ciphertext_bytes: int = Field(ge=0)
    files_by_mode: dict[str, int] = Field(default_factory=dict)
    pqc_or_hybrid_files_count: int = Field(ge=0)
    classical_files_count: int = Field(ge=0)


class VaultPort(Protocol):
    """Public cross-module interface exposed by the Secure File Vault."""

    def get_capabilities(self) -> VaultCryptoCapabilities: ...

    def get_file(
        self,
        *,
        file_id: UUID,
        tenant_id: str,
    ) -> VaultFileSummary: ...

    def get_posture_summary(
        self,
        *,
        tenant_id: str,
        session: Any = None,
    ) -> VaultPostureSummary: ...
