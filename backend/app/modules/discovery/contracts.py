"""Public contracts for the Cryptographic Discovery and CBOM module."""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal, Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.errors import ValidationDomainError
from app.core.sanitization import (
    DEFAULT_MAX_EVIDENCE_COLLECTION_ITEMS,
    ensure_no_secret_patterns,
    sanitize_evidence_metadata,
    validate_identifier,
)
from app.domain.types import (
    CorrelationContext,
    CryptographicMode,
    PrimitiveRole,
    QuantumReadinessStatus,
    RiskSeverity,
)

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_CERT_SERIAL_HEX_RE = re.compile(r"^[0-9a-fA-F]{1,128}$")

# Shared scalability and resource-protection bounds for Discovery snapshots and CBOM documents.
# Sized so ~5,000 CBOM components (~35-45 JSON nodes each, ~4 MiB serialized) fit cleanly within
# the 5 MiB raw import budget while blocking deep recursion and unbounded inventory expansion.
MAX_CBOM_DOCUMENT_DEPTH = 24
MAX_CBOM_COLLECTION_ITEMS = 5_000
MAX_CBOM_TOTAL_NODES = 250_000
MAX_CBOM_EXPORT_BYTES = 8 * 1024 * 1024

FORBIDDEN_CRYPTO_MATERIAL_TYPES: frozenset[str] = frozenset(
    {
        "private-key",
        "secret-key",
        "shared-secret",
        "seed",
        "key",
        "password",
        "token",
    }
)

_CBOM_ASSET_LINK_KEYS: frozenset[str] = frozenset(
    {"workload_refs", "service_refs", "related_asset_refs"}
)
_CBOM_DOCUMENT_CONTEXT_KEYS: frozenset[str] = frozenset(
    {
        "metadata_component",
        "metadata_properties",
        "services",
        "service_dependencies",
        "workload_components",
    }
)


def reject_forbidden_crypto_material(node: Any, *, depth: int = 0, max_depth: int = 24) -> None:
    """Recursively reject forbidden key/secret material blocks anywhere inside a CBOM structure."""
    if depth > max_depth:
        raise ValidationDomainError(f"CBOM document exceeds maximum nesting depth ({max_depth}).")
    if isinstance(node, Mapping):
        mat_props = node.get("relatedCryptoMaterialProperties")
        if isinstance(mat_props, Mapping):
            mat_type = str(mat_props.get("type", "")).strip().lower()
            if mat_type in FORBIDDEN_CRYPTO_MATERIAL_TYPES or "value" in mat_props:
                raise ValidationDomainError(
                    "Private/secret cryptographic key material is forbidden in CBOM documents."
                )
        for value in node.values():
            reject_forbidden_crypto_material(value, depth=depth + 1, max_depth=max_depth)
    elif isinstance(node, list | tuple):
        for item in node:
            reject_forbidden_crypto_material(item, depth=depth + 1, max_depth=max_depth)


def sanitize_cbom_document_context(
    value: Mapping[str, Any],
    *,
    field_label: str = "cbom_document_context",
) -> dict[str, Any]:
    """Sanitize shared CBOM document-level context under bounded CBOM resource limits."""
    unknown_keys = set(value.keys()) - _CBOM_DOCUMENT_CONTEXT_KEYS
    if unknown_keys:
        raise ValidationDomainError(f"{field_label} contains unsupported context keys.")
    reject_forbidden_crypto_material(value, max_depth=MAX_CBOM_DOCUMENT_DEPTH)
    return sanitize_evidence_metadata(
        value,
        field_label=field_label,
        max_depth=MAX_CBOM_DOCUMENT_DEPTH,
        max_items=MAX_CBOM_COLLECTION_ITEMS,
        max_total_nodes=MAX_CBOM_TOTAL_NODES,
    )


def sanitize_discovery_asset_evidence_metadata(
    value: Mapping[str, Any],
    *,
    field_label: str = "evidence_metadata",
) -> dict[str, Any]:
    """Sanitize asset evidence while bounding CBOM asset reference lists cleanly.

    Generic evidence fields and non-CBOM assets keep the strict core limits
    (depth 16, 256 items, 2048 nodes). Only flat 1..128 char identifier-reference
    arrays (`workload_refs`, `service_refs`, `related_asset_refs`) on CBOM-imported
    assets are permitted up to `MAX_CBOM_COLLECTION_ITEMS` entries.
    """
    if value.get("imported_from_cbom") is True:
        large_link_keys = [
            key
            for key in _CBOM_ASSET_LINK_KEYS
            if isinstance(value.get(key), list)
            and len(value[key]) > DEFAULT_MAX_EVIDENCE_COLLECTION_ITEMS
        ]
        if large_link_keys:
            remainder = {k: v for k, v in value.items() if k not in large_link_keys}
            cleaned = sanitize_evidence_metadata(remainder, field_label=field_label)
            for key in large_link_keys:
                raw_refs = value[key]
                if len(raw_refs) > MAX_CBOM_COLLECTION_ITEMS:
                    raise ValidationDomainError(
                        f"{field_label}.{key} exceeds maximum item count "
                        f"({MAX_CBOM_COLLECTION_ITEMS})."
                    )
                cleaned_refs: list[str] = []
                for item in raw_refs:
                    if not isinstance(item, str):
                        raise ValidationDomainError(
                            f"{field_label}.{key} entries must be non-empty strings."
                        )
                    cleaned_refs.append(
                        validate_identifier(
                            item,
                            field_name=f"{field_label}.{key}",
                            max_length=128,
                        )
                    )
                cleaned[key] = cleaned_refs
            return cleaned
    return sanitize_evidence_metadata(value, field_label=field_label)


def _validate_non_blank(value: str, *, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(f"{field_name} must be non-empty and free of control characters.")
    try:
        ensure_no_secret_patterns(cleaned, field_label=field_name)
    except ValidationDomainError as exc:
        raise ValueError(exc.message) from exc
    return cleaned


def _validate_optional_non_blank(value: str | None, *, field_name: str) -> str | None:
    if value is None:
        return None
    return _validate_non_blank(value, field_name=field_name)


class DiscoveryTargetType(StrEnum):
    """Supported authorized discovery target categories."""

    TLS_ENDPOINT = "tls_endpoint"
    X509_ARTIFACT = "x509_artifact"
    TLS_CONFIG = "tls_config"
    DEPENDENCY_MANIFEST = "dependency_manifest"
    CBOM_IMPORT = "cbom_import"


class DiscoveryJobStatus(StrEnum):
    """Lifecycle states of a discovery scan job."""

    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class DiscoveryTriggerType(StrEnum):
    """How a discovery job was initiated."""

    MANUAL = "manual"
    SCHEDULED = "scheduled"
    IMPORT = "import"


class CryptoAssetType(StrEnum):
    """Permitted non-secret cryptographic asset classifications (never private keys)."""

    CERTIFICATE = "certificate"
    PUBLIC_KEY = "public_key"
    ALGORITHM = "algorithm"
    PROTOCOL = "protocol"
    LIBRARY = "library"


class DiscoveryTargetCreate(BaseModel):
    """Validated input for registering a discovery target."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = Field(min_length=1, max_length=128)
    target_type: DiscoveryTargetType
    target_identifier: str = Field(min_length=1, max_length=512)
    is_authorized: bool = False
    allow_private_network: bool = False
    target_metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("name", "target_identifier")
    @classmethod
    def _validate_text_fields(cls, value: str, info: Any) -> str:
        return _validate_non_blank(value, field_name=str(info.field_name))

    @field_validator("target_metadata")
    @classmethod
    def _validate_metadata(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            return sanitize_evidence_metadata(value, field_label="target_metadata")
        except ValidationDomainError as exc:
            raise ValueError(exc.message) from exc


class DiscoveryTarget(BaseModel):
    """Persisted authorized discovery target metadata."""

    model_config = ConfigDict(frozen=True)

    target_id: UUID
    tenant_id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=128)
    target_type: DiscoveryTargetType
    target_identifier: str = Field(min_length=1, max_length=512)
    is_authorized: bool
    allow_private_network: bool = False
    authorized_by_actor_id: str | None = Field(default=None, max_length=128)
    authorized_at: datetime | None = None
    target_metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime


class DiscoveryJob(BaseModel):
    """Persisted discovery job execution metadata."""

    model_config = ConfigDict(frozen=True)

    job_id: UUID
    tenant_id: str = Field(min_length=1, max_length=128)
    target_id: UUID
    status: DiscoveryJobStatus
    trigger_type: DiscoveryTriggerType
    requested_by_actor_id: str | None = Field(default=None, max_length=128)
    request_id: str = Field(min_length=1, max_length=64)
    started_at: datetime | None = None
    completed_at: datetime | None = None
    error_summary: str | None = Field(default=None, max_length=512)
    summary_counts: dict[str, int] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime


class DiscoveredAssetCreate(BaseModel):
    """Validated discovered asset record prior to persistence.

    Strictly separates observed cryptographic facts from inferred capabilities
    and Crypto Engine risk evaluation outputs.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    asset_type: CryptoAssetType
    source_type: str = Field(min_length=1, max_length=64)
    source_location: str = Field(min_length=1, max_length=512)
    observed_at: datetime
    is_inferred: bool = False
    inference_basis: str | None = Field(default=None, min_length=1, max_length=256)

    raw_algorithm_name: str = Field(min_length=1, max_length=128)
    oid_or_iana_id: str | None = Field(default=None, min_length=1, max_length=128)
    key_size_bits: int | None = Field(default=None, ge=1)
    curve_name: str | None = Field(default=None, min_length=1, max_length=64)
    signature_scheme: str | None = Field(default=None, min_length=1, max_length=64)
    signature_oid: str | None = Field(default=None, min_length=1, max_length=128)
    tls_version: str | None = Field(default=None, min_length=1, max_length=32)
    cipher_suite: str | None = Field(default=None, min_length=1, max_length=128)
    provider_name: str | None = Field(default=None, min_length=1, max_length=64)
    provider_version: str | None = Field(default=None, min_length=1, max_length=64)

    cert_subject: str | None = Field(default=None, min_length=1, max_length=512)
    cert_issuer: str | None = Field(default=None, min_length=1, max_length=512)
    cert_serial_number: str | None = Field(default=None, min_length=1, max_length=128)
    cert_not_before: datetime | None = None
    cert_not_after: datetime | None = None
    cert_sha256_fingerprint: str | None = Field(default=None, min_length=64, max_length=64)

    package_name: str | None = Field(default=None, min_length=1, max_length=256)
    package_version: str | None = Field(default=None, min_length=1, max_length=64)
    package_ecosystem: str | None = Field(default=None, min_length=1, max_length=32)

    normalized_algorithm: str = Field(min_length=1, max_length=128)
    algorithm_family: str | None = Field(default=None, min_length=1, max_length=64)
    primitive_role: PrimitiveRole = PrimitiveRole.OTHER
    cryptographic_mode: CryptographicMode = CryptographicMode.UNKNOWN
    parameter_set: str | None = Field(default=None, min_length=1, max_length=64)
    readiness: QuantumReadinessStatus = QuantumReadinessStatus.UNKNOWN
    severity: RiskSeverity = RiskSeverity.MEDIUM
    recommended_replacement: str | None = Field(default=None, max_length=256)
    rationale: str = Field(min_length=1)
    assessment_policy_id: UUID | None = None
    evidence_metadata: dict[str, Any] = Field(default_factory=dict)
    cbom_document_context: dict[str, Any] | None = Field(default=None, exclude=True)

    @field_validator(
        "source_type",
        "source_location",
        "raw_algorithm_name",
        "normalized_algorithm",
    )
    @classmethod
    def _validate_required_strings(cls, value: str, info: Any) -> str:
        return _validate_non_blank(value, field_name=str(info.field_name))

    @field_validator(
        "inference_basis",
        "oid_or_iana_id",
        "curve_name",
        "signature_scheme",
        "signature_oid",
        "tls_version",
        "cipher_suite",
        "provider_name",
        "provider_version",
        "cert_subject",
        "cert_issuer",
        "cert_serial_number",
        "package_name",
        "package_version",
        "package_ecosystem",
        "algorithm_family",
        "parameter_set",
    )
    @classmethod
    def _validate_optional_strings(cls, value: str | None, info: Any) -> str | None:
        return _validate_optional_non_blank(value, field_name=str(info.field_name))

    @field_validator("cert_serial_number")
    @classmethod
    def _validate_serial_number(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not _CERT_SERIAL_HEX_RE.fullmatch(cleaned):
            raise ValueError("cert_serial_number must be a 1..128 character hexadecimal string.")
        return cleaned.lower()

    @field_validator("cert_sha256_fingerprint")
    @classmethod
    def _validate_fingerprint(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not _SHA256_HEX_RE.fullmatch(value):
            raise ValueError("cert_sha256_fingerprint must be a 64-character hex SHA-256 digest.")
        return value.lower()

    @field_validator("evidence_metadata")
    @classmethod
    def _validate_evidence(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            return sanitize_discovery_asset_evidence_metadata(
                value, field_label="evidence_metadata"
            )
        except ValidationDomainError as exc:
            raise ValueError(exc.message) from exc

    @field_validator("cbom_document_context")
    @classmethod
    def _validate_cbom_document_context(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return None
        try:
            return sanitize_cbom_document_context(value, field_label="cbom_document_context")
        except ValidationDomainError as exc:
            raise ValueError(exc.message) from exc

    @model_validator(mode="after")
    def _validate_inference_consistency(self) -> DiscoveredAssetCreate:
        if self.is_inferred and self.inference_basis is None:
            raise ValueError("inference_basis is required when is_inferred is True.")
        if not self.is_inferred and self.inference_basis is not None:
            raise ValueError("inference_basis must be omitted when is_inferred is False.")
        return self


class DiscoveredAsset(BaseModel):
    """Persisted cryptographic asset record with provenance and assessment metadata."""

    model_config = ConfigDict(frozen=True)

    asset_id: UUID
    tenant_id: str = Field(min_length=1, max_length=128)
    snapshot_id: UUID
    asset_type: CryptoAssetType
    source_type: str = Field(min_length=1, max_length=64)
    source_location: str = Field(min_length=1, max_length=512)
    observed_at: datetime
    is_inferred: bool
    inference_basis: str | None = None

    raw_algorithm_name: str
    oid_or_iana_id: str | None = None
    key_size_bits: int | None = None
    curve_name: str | None = None
    signature_scheme: str | None = None
    signature_oid: str | None = None
    tls_version: str | None = None
    cipher_suite: str | None = None
    provider_name: str | None = None
    provider_version: str | None = None

    cert_subject: str | None = None
    cert_issuer: str | None = None
    cert_serial_number: str | None = None
    cert_not_before: datetime | None = None
    cert_not_after: datetime | None = None
    cert_sha256_fingerprint: str | None = None

    package_name: str | None = None
    package_version: str | None = None
    package_ecosystem: str | None = None

    normalized_algorithm: str
    algorithm_family: str | None = None
    primitive_role: PrimitiveRole
    cryptographic_mode: CryptographicMode
    parameter_set: str | None = None
    readiness: QuantumReadinessStatus
    severity: RiskSeverity
    recommended_replacement: str | None = None
    rationale: str
    assessment_policy_id: UUID | None = None
    evidence_metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime


class CbomSnapshotMetadata(BaseModel):
    """Lightweight tenant-scoped CBOM snapshot metadata without embedded assets or CBOM body."""

    model_config = ConfigDict(frozen=True)

    snapshot_id: UUID
    tenant_id: str = Field(min_length=1, max_length=128)
    target_id: UUID
    job_id: UUID | None = None
    bom_format: Literal["CycloneDX"] = "CycloneDX"
    spec_version: Literal["1.6"] = "1.6"
    serial_number: str = Field(min_length=1, max_length=128)
    snapshot_version: int = Field(ge=1)
    asset_count: int = Field(ge=0)
    risk_summary: dict[str, Any] = Field(default_factory=dict)
    created_by_actor_id: str | None = Field(default=None, max_length=128)
    created_at: datetime
    updated_at: datetime


class CbomSnapshot(BaseModel):
    """Persisted CycloneDX-compatible CBOM snapshot and inventory aggregates."""

    model_config = ConfigDict(frozen=True)

    snapshot_id: UUID
    tenant_id: str = Field(min_length=1, max_length=128)
    target_id: UUID
    job_id: UUID | None = None
    bom_format: Literal["CycloneDX"] = "CycloneDX"
    spec_version: Literal["1.6"] = "1.6"
    serial_number: str = Field(min_length=1, max_length=128)
    snapshot_version: int = Field(ge=1)
    asset_count: int = Field(ge=0)
    risk_summary: dict[str, Any] = Field(default_factory=dict)
    cbom_document: dict[str, Any] = Field(default_factory=dict)
    created_by_actor_id: str | None = Field(default=None, max_length=128)
    assets: tuple[DiscoveredAsset, ...] = ()
    created_at: datetime
    updated_at: datetime


class CbomAssetSummary(BaseModel):
    """Read-only summary of a discovered cryptographic asset."""

    model_config = ConfigDict(frozen=True)

    asset_id: UUID
    location: str = Field(min_length=1, max_length=512)
    algorithm_name: str = Field(min_length=1, max_length=128)
    readiness: QuantumReadinessStatus


class CbomSnapshotSummary(BaseModel):
    """Read-only summary of a CBOM inventory snapshot."""

    model_config = ConfigDict(frozen=True)

    snapshot_id: UUID
    target_identifier: str
    created_at: datetime
    assets: tuple[CbomAssetSummary, ...]


class DiscoveryPort(Protocol):
    """Public query boundary for CBOM snapshots owned by Discovery."""

    def get_snapshot(
        self,
        snapshot_id: UUID,
        *,
        context: CorrelationContext,
    ) -> CbomSnapshotSummary | None: ...
