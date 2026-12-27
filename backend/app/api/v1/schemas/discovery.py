"""Request and response schemas for Discovery REST API endpoints."""

from __future__ import annotations

import base64
import binascii
from collections.abc import Mapping
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.errors import ValidationDomainError
from app.core.sanitization import (
    DEFAULT_MAX_EVIDENCE_COLLECTION_ITEMS,
    DEFAULT_MAX_EVIDENCE_DEPTH,
    DEFAULT_MAX_EVIDENCE_TOTAL_NODES,
    sanitize_evidence_metadata,
    validate_identifier,
    validate_optional_identifier,
)
from app.modules.discovery import (
    MAX_CBOM_COLLECTION_ITEMS,
    MAX_CBOM_DOCUMENT_DEPTH,
    MAX_CBOM_TOTAL_NODES,
    CbomSnapshotMetadata,
    DiscoveredAsset,
    DiscoveryJob,
    DiscoveryTarget,
    DiscoveryTargetType,
    DiscoveryTriggerType,
)
from app.modules.discovery.adapters.base import (
    DEFAULT_MAX_CBOM_BYTES,
    DEFAULT_MAX_TLS_CONFIG_BYTES,
    check_mapping_payload_size,
)


class CreateDiscoveryTargetRequest(BaseModel):
    """API request payload for registering a new discovery target."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = Field(
        min_length=1,
        max_length=128,
        description="Human-readable label for the discovery target.",
    )
    target_type: DiscoveryTargetType = Field(
        description="Category of target to inventory.",
    )
    target_identifier: str = Field(
        min_length=1,
        max_length=512,
        description="Logical target identifier (e.g. service URI, repo slug, or asset key).",
    )
    target_metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Structured non-sensitive metadata describing the target.",
    )

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        try:
            return validate_identifier(value, field_name="name", max_length=128)
        except ValidationDomainError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("target_identifier")
    @classmethod
    def _validate_target_identifier(cls, value: str) -> str:
        try:
            return validate_identifier(value, field_name="target_identifier", max_length=512)
        except ValidationDomainError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("target_metadata")
    @classmethod
    def _validate_target_metadata(cls, value: dict[str, Any]) -> dict[str, Any]:
        try:
            return sanitize_evidence_metadata(value, field_label="target_metadata")
        except ValidationDomainError as exc:
            raise ValueError(str(exc)) from exc


class UpdateDiscoveryTargetRequest(BaseModel):
    """API request payload for updating mutable discovery target metadata."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str | None = Field(
        default=None,
        min_length=1,
        max_length=128,
        description="Updated human-readable label for the discovery target.",
    )
    target_metadata: dict[str, Any] | None = Field(
        default=None,
        description="Replacement non-sensitive metadata for the target.",
    )

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str | None) -> str | None:
        try:
            return validate_optional_identifier(value, field_name="name", max_length=128)
        except ValidationDomainError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("target_metadata")
    @classmethod
    def _validate_target_metadata(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return None
        try:
            return sanitize_evidence_metadata(value, field_label="target_metadata")
        except ValidationDomainError as exc:
            raise ValueError(str(exc)) from exc

    @model_validator(mode="after")
    def _require_at_least_one_field(self) -> UpdateDiscoveryTargetRequest:
        if self.name is None and self.target_metadata is None:
            raise ValueError("At least one of 'name' or 'target_metadata' must be provided.")
        return self


class SetTargetAuthorizationRequest(BaseModel):
    """API request payload for updating explicit target discovery authorization."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    is_authorized: bool = Field(
        description="Explicit authorization state for discovery operations on this target.",
    )


class DiscoveryTargetListResponse(BaseModel):
    """Paginated tenant-scoped discovery target listing."""

    model_config = ConfigDict(frozen=True)

    items: list[DiscoveryTarget]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


_MAX_RAW_TEXT_PAYLOAD_BYTES = 5 * 1024 * 1024
_MAX_BASE64_PAYLOAD_CHARS = 8 * 1024 * 1024


class SubmitOfflineDiscoveryJobRequest(BaseModel):
    """API request payload for synchronous offline discovery execution on an authorized target."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source_kind: DiscoveryTargetType = Field(
        description="Offline discovery source category (tls_endpoint is rejected).",
    )
    source_location: str = Field(
        min_length=1,
        max_length=512,
        description="Logical artifact path or source identifier.",
    )
    payload: str | dict[str, Any] = Field(
        description=(
            "Offline artifact payload (PEM text, base64 DER bytes, config, manifest, or CBOM JSON)."
        ),
    )
    payload_encoding: Literal["utf-8", "base64"] = Field(
        default="utf-8",
        description="Encoding of string payloads; 'base64' decodes binary X.509 DER payloads.",
    )
    trigger_type: DiscoveryTriggerType = Field(
        default=DiscoveryTriggerType.MANUAL,
        description="Trigger mechanism for the discovery run.",
    )
    observed_at: datetime | None = Field(
        default=None,
        description="Optional observation timestamp.",
    )
    request_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=64,
        description=(
            "Optional idempotency/correlation identifier for duplicate submission protection."
        ),
    )

    @field_validator("source_kind")
    @classmethod
    def _reject_live_tls_endpoint(cls, value: DiscoveryTargetType) -> DiscoveryTargetType:
        if value == DiscoveryTargetType.TLS_ENDPOINT:
            raise ValueError(
                "Live TLS endpoint probing is not supported in offline discovery mode."
            )
        return value

    @field_validator("source_location")
    @classmethod
    def _validate_source_location(cls, value: str) -> str:
        try:
            return validate_identifier(value, field_name="source_location", max_length=512)
        except ValidationDomainError as exc:
            raise ValueError(str(exc)) from exc

    @field_validator("request_id")
    @classmethod
    def _validate_request_id(cls, value: str | None) -> str | None:
        try:
            return validate_optional_identifier(value, field_name="request_id", max_length=64)
        except ValidationDomainError as exc:
            raise ValueError(str(exc)) from exc

    @model_validator(mode="after")
    def _validate_payload_envelope(self) -> SubmitOfflineDiscoveryJobRequest:
        if self.payload_encoding == "base64":
            if not isinstance(self.payload, str) or not self.payload.strip():
                raise ValueError("Base64-encoded payload must be a non-empty string.")
            if len(self.payload) > _MAX_BASE64_PAYLOAD_CHARS:
                raise ValueError(
                    "Base64 discovery payload exceeds maximum allowed size "
                    f"({_MAX_BASE64_PAYLOAD_CHARS} chars)."
                )
        elif isinstance(self.payload, str):
            if len(self.payload.encode("utf-8")) > _MAX_RAW_TEXT_PAYLOAD_BYTES:
                raise ValueError(
                    "Discovery payload exceeds maximum allowed size "
                    f"({_MAX_RAW_TEXT_PAYLOAD_BYTES} bytes)."
                )
        elif isinstance(self.payload, Mapping):
            if self.source_kind == DiscoveryTargetType.CBOM_IMPORT:
                try:
                    check_mapping_payload_size(
                        self.payload,
                        max_bytes=DEFAULT_MAX_CBOM_BYTES,
                        max_depth=MAX_CBOM_DOCUMENT_DEPTH,
                        max_items=MAX_CBOM_COLLECTION_ITEMS,
                        max_total_nodes=MAX_CBOM_TOTAL_NODES,
                        source_label=self.source_location,
                    )
                except ValidationDomainError as exc:
                    raise ValueError(exc.message) from exc
            elif self.source_kind == DiscoveryTargetType.TLS_CONFIG:
                try:
                    check_mapping_payload_size(
                        self.payload,
                        max_bytes=DEFAULT_MAX_TLS_CONFIG_BYTES,
                        max_depth=DEFAULT_MAX_EVIDENCE_DEPTH,
                        max_items=DEFAULT_MAX_EVIDENCE_COLLECTION_ITEMS,
                        max_total_nodes=DEFAULT_MAX_EVIDENCE_TOTAL_NODES,
                        source_label=self.source_location,
                    )
                except ValidationDomainError as exc:
                    raise ValueError(exc.message) from exc
            else:
                raise ValueError(
                    f"Discovery source_kind '{self.source_kind.value}' requires a string payload."
                )
        return self

    def decode_payload(self) -> str | bytes | dict[str, Any]:
        """Return bounded string, decoded DER bytes, or dict payload for offline discovery."""
        if self.payload_encoding == "base64":
            if not isinstance(self.payload, str):
                raise ValidationDomainError("Base64-encoded payload must be a string.")
            if len(self.payload) > _MAX_BASE64_PAYLOAD_CHARS:
                raise ValidationDomainError(
                    "Base64 discovery payload exceeds maximum allowed size "
                    f"({_MAX_BASE64_PAYLOAD_CHARS} chars)."
                )
            try:
                return base64.b64decode(self.payload.encode("ascii"), validate=True)
            except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
                raise ValidationDomainError("Malformed base64 discovery payload.") from exc
        if (
            isinstance(self.payload, str)
            and len(self.payload.encode("utf-8")) > _MAX_RAW_TEXT_PAYLOAD_BYTES
        ):
            raise ValidationDomainError(
                "Discovery payload exceeds maximum allowed size "
                f"({_MAX_RAW_TEXT_PAYLOAD_BYTES} bytes)."
            )
        return self.payload


class DiscoveryJobListResponse(BaseModel):
    """Paginated tenant-scoped discovery job listing."""

    model_config = ConfigDict(frozen=True)

    items: list[DiscoveryJob]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class CbomSnapshotListResponse(BaseModel):
    """Paginated tenant-scoped CBOM snapshot metadata listing."""

    model_config = ConfigDict(frozen=True)

    items: list[CbomSnapshotMetadata]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class CryptoAssetListResponse(BaseModel):
    """Paginated tenant-scoped discovered cryptographic asset inventory."""

    model_config = ConfigDict(frozen=True)

    items: list[DiscoveredAsset]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)
