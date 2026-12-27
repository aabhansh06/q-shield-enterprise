"""Base adapter contracts and shared factual observation DTOs for offline discovery."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from datetime import datetime
from typing import Any, Protocol

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.errors import ValidationDomainError
from app.core.logging import (
    PEM_PRIVATE_KEY_END_MARKER_PATTERN,
    PEM_PRIVATE_KEY_MARKER_PATTERN,
    PEM_PRIVATE_KEY_PATTERN,
)
from app.core.sanitization import (
    ensure_bounded_int,
    ensure_finite_float,
    ensure_no_secret_patterns,
)
from app.domain.types import PrimitiveRole
from app.modules.discovery.contracts import (
    FORBIDDEN_CRYPTO_MATERIAL_TYPES,
    CryptoAssetType,
    reject_forbidden_crypto_material,
    sanitize_cbom_document_context,
    sanitize_discovery_asset_evidence_metadata,
)

# Explicit bounded raw-input limits for offline adapters (separate from 8 KB evidence field limits).
DEFAULT_MAX_X509_BYTES = 1 * 1024 * 1024  # 1 MiB
DEFAULT_MAX_TLS_CONFIG_BYTES = 1 * 1024 * 1024  # 1 MiB
DEFAULT_MAX_MANIFEST_BYTES = 2 * 1024 * 1024  # 2 MiB
DEFAULT_MAX_CBOM_BYTES = 5 * 1024 * 1024  # 5 MiB

_CERT_SERIAL_HEX_RE = re.compile(r"^[0-9a-fA-F]{1,128}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")

__all__ = [
    "FORBIDDEN_CRYPTO_MATERIAL_TYPES",
    "reject_forbidden_crypto_material",
]


def check_raw_payload_size(
    payload: str | bytes,
    *,
    max_bytes: int,
    source_label: str,
) -> int:
    """Enforce bounded raw input size in UTF-8/byte length prior to parsing."""
    ensure_no_secret_patterns(source_label, field_label="source_location")
    byte_len = len(payload) if isinstance(payload, bytes) else len(payload.encode("utf-8"))
    if byte_len > max_bytes:
        raise ValidationDomainError(
            f"Discovery input '{source_label}' exceeds maximum allowed size ({max_bytes} bytes)."
        )
    return byte_len


def check_mapping_payload_size(
    payload: Mapping[Any, Any],
    *,
    max_bytes: int,
    max_depth: int,
    max_items: int,
    max_total_nodes: int,
    source_label: str,
) -> int:
    """Deterministically measure and bound a Mapping payload without executing custom __str__."""
    ensure_no_secret_patterns(source_label, field_label="source_location")
    byte_count = [0]
    node_count = [0]
    active_ids: set[int] = set()

    def _add_bytes(delta: int) -> None:
        byte_count[0] += delta
        if byte_count[0] > max_bytes:
            raise ValidationDomainError(
                f"Discovery input '{source_label}' exceeds maximum allowed size "
                f"({max_bytes} bytes)."
            )

    def _walk(node: Any, depth: int) -> None:
        if depth > max_depth:
            raise ValidationDomainError(
                f"Discovery input '{source_label}' exceeds maximum nesting depth ({max_depth})."
            )
        node_count[0] += 1
        if node_count[0] > max_total_nodes:
            raise ValidationDomainError(
                f"Discovery input '{source_label}' exceeds maximum total element count "
                f"({max_total_nodes})."
            )

        if isinstance(node, Mapping):
            obj_id = id(node)
            if obj_id in active_ids:
                raise ValidationDomainError(
                    f"Circular reference detected in discovery input '{source_label}'."
                )
            if len(node) > max_items:
                raise ValidationDomainError(
                    f"Discovery input '{source_label}' mapping exceeds maximum entry count "
                    f"({max_items})."
                )
            active_ids.add(obj_id)
            try:
                _add_bytes(2 + max(0, len(node) - 1))
                for key, val in node.items():
                    if not isinstance(key, str):
                        raise ValidationDomainError(
                            f"Mapping keys must be strings in discovery input '{source_label}'."
                        )
                    if len(key) + 3 > max_bytes - byte_count[0]:
                        _add_bytes(len(key) + 3)
                    _add_bytes(len(json.dumps(key, ensure_ascii=False).encode("utf-8")) + 1)
                    _walk(val, depth + 1)
            finally:
                active_ids.remove(obj_id)
            return

        if isinstance(node, list | tuple):
            obj_id = id(node)
            if obj_id in active_ids:
                raise ValidationDomainError(
                    f"Circular reference detected in discovery input '{source_label}'."
                )
            if len(node) > max_items:
                raise ValidationDomainError(
                    f"Discovery input '{source_label}' list exceeds maximum item count "
                    f"({max_items})."
                )
            active_ids.add(obj_id)
            try:
                _add_bytes(2 + max(0, len(node) - 1))
                for item in node:
                    _walk(item, depth + 1)
            finally:
                active_ids.remove(obj_id)
            return

        if isinstance(node, str):
            if len(node) + 2 > max_bytes - byte_count[0]:
                _add_bytes(len(node) + 2)
            _add_bytes(len(json.dumps(node, ensure_ascii=False).encode("utf-8")))
            return

        if node is None:
            _add_bytes(4)
            return

        if isinstance(node, bool):
            _add_bytes(4 if node else 5)
            return

        if isinstance(node, int):
            ensure_bounded_int(node, field_label=source_label)
            _add_bytes(len(str(node)))
            return

        if isinstance(node, float):
            ensure_finite_float(node, field_label=source_label)
            _add_bytes(len(repr(node)))
            return

        raise ValidationDomainError(
            f"Unsupported object type in discovery mapping input '{source_label}'."
        )

    _walk(payload, 0)
    return byte_count[0]


def decode_utf8_payload(raw: bytes, *, source_label: str) -> str:
    """Decode UTF-8 bytes strictly, converting decode failures into ValidationDomainError."""
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValidationDomainError(
            f"Invalid UTF-8 encoding in discovery input '{source_label}'."
        ) from exc


def ensure_no_private_key_material(raw_text: str, *, source_label: str) -> None:
    """Reject any input containing complete or truncated PEM private-key markers."""
    if (
        PEM_PRIVATE_KEY_PATTERN.search(raw_text)
        or PEM_PRIVATE_KEY_MARKER_PATTERN.search(raw_text)
        or PEM_PRIVATE_KEY_END_MARKER_PATTERN.search(raw_text)
    ):
        raise ValidationDomainError(
            f"Private key material is forbidden in discovery input '{source_label}'."
        )


class RawObservedAsset(BaseModel):
    """Factual adapter observation prior to Crypto Engine normalization and evaluation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    bom_ref: str | None = Field(default=None, min_length=1, max_length=128)
    related_refs: tuple[str, ...] = ()

    asset_type: CryptoAssetType
    source_type: str = Field(min_length=1, max_length=64)
    source_location: str = Field(min_length=1, max_length=512)
    observed_at: datetime
    is_inferred: bool = False
    inference_basis: str | None = Field(default=None, min_length=1, max_length=256)

    raw_algorithm_name: str = Field(min_length=1, max_length=128)
    usage_context: str = Field(min_length=1, max_length=64)
    primitive_role: PrimitiveRole | None = None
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

    evidence_metadata: dict[str, Any] = Field(default_factory=dict)
    cbom_document_context: dict[str, Any] | None = Field(default=None, exclude=True)

    @field_validator(
        "source_type",
        "source_location",
        "raw_algorithm_name",
        "usage_context",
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
    )
    @classmethod
    def _validate_no_secret_strings(cls, value: str | None, info: Any) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError(f"{info.field_name} must be non-empty and free of control characters.")
        try:
            ensure_no_secret_patterns(cleaned, field_label=str(info.field_name))
        except ValidationDomainError as exc:
            raise ValueError(exc.message) from exc
        return cleaned

    @field_validator("cert_serial_number")
    @classmethod
    def _validate_cert_serial(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not _CERT_SERIAL_HEX_RE.fullmatch(cleaned):
            raise ValueError("cert_serial_number must be a 1..128 character hexadecimal string.")
        return cleaned.lower()

    @field_validator("cert_sha256_fingerprint")
    @classmethod
    def _validate_cert_sha256_fingerprint(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not SHA256_HEX_RE.fullmatch(cleaned):
            raise ValueError(
                "cert_sha256_fingerprint must be a 64-character hexadecimal SHA-256 string."
            )
        return cleaned.lower()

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
    def _validate_inference(self) -> RawObservedAsset:
        if self.is_inferred and (self.inference_basis is None or not self.inference_basis.strip()):
            raise ValueError("inference_basis is required when is_inferred is True.")
        if not self.is_inferred and self.inference_basis is not None:
            raise ValueError("inference_basis must be None when is_inferred is False.")
        return self


class DiscoveryAdapter(Protocol):
    """Protocol implemented by offline discovery adapters."""

    def discover(
        self,
        payload: Any,
        *,
        source_location: str,
        observed_at: datetime | None = None,
    ) -> list[RawObservedAsset]: ...
