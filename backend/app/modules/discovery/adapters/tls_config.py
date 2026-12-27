"""Offline TLS configuration parser for structured inputs, Nginx, OpenSSL, and Envoy."""

from __future__ import annotations

import re
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from app.core.errors import ValidationDomainError
from app.core.sanitization import (
    DEFAULT_MAX_EVIDENCE_COLLECTION_ITEMS,
    DEFAULT_MAX_EVIDENCE_DEPTH,
    DEFAULT_MAX_EVIDENCE_TOTAL_NODES,
    ensure_no_secret_patterns,
    parse_strict_json,
    sanitize_evidence_metadata,
    validate_identifier,
    validate_optional_identifier,
)
from app.domain.types import PrimitiveRole
from app.modules.discovery.adapters.base import (
    DEFAULT_MAX_TLS_CONFIG_BYTES,
    RawObservedAsset,
    check_mapping_payload_size,
    check_raw_payload_size,
    ensure_no_private_key_material,
)
from app.modules.discovery.contracts import CryptoAssetType

_NGINX_PROTOCOLS_RE = re.compile(r"(?i)\bssl_protocols\s+([^;]+);")
_NGINX_CIPHERS_RE = re.compile(r"(?i)\bssl_ciphers\s+['\"]?([^;'\"]+)['\"]?;")
_NGINX_CURVE_RE = re.compile(r"(?i)\bssl_ecdh_curve\s+['\"]?([^;'\"]+)['\"]?;")

_OPENSSL_KV_RE = re.compile(
    r"(?im)^\s*(MinProtocol|MaxProtocol|CipherString|Ciphersuites|Groups|Curves)\s*=\s*(.+?)\s*$"
)

_CIPHER_COMPONENT_MAP: dict[str, tuple[str, str, PrimitiveRole]] = {
    "TLS_AES_256_GCM_SHA384": ("AES-256-GCM", "bulk_encryption", PrimitiveRole.SYMMETRIC_AEAD),
    "AES256-GCM-SHA384": ("AES-256-GCM", "bulk_encryption", PrimitiveRole.SYMMETRIC_AEAD),
    "ECDHE-ECDSA-AES256-GCM-SHA384": (
        "AES-256-GCM",
        "bulk_encryption",
        PrimitiveRole.SYMMETRIC_AEAD,
    ),
    "ECDHE-RSA-AES256-GCM-SHA384": (
        "AES-256-GCM",
        "bulk_encryption",
        PrimitiveRole.SYMMETRIC_AEAD,
    ),
}


class TlsConfigAdapter:
    """Offline parser for structured TLS configs, Nginx, OpenSSL, and Envoy JSON snippets."""

    def __init__(self, *, max_input_bytes: int = DEFAULT_MAX_TLS_CONFIG_BYTES) -> None:
        if max_input_bytes < 1:
            raise ValidationDomainError("max_input_bytes must be >= 1.")
        self._max_input_bytes = max_input_bytes

    def discover(
        self,
        payload: Mapping[str, Any] | str,
        *,
        source_location: str,
        observed_at: datetime | None = None,
    ) -> list[RawObservedAsset]:
        """Extract explicit TLS config facts and labeled inferred cipher associations."""
        clean_location = validate_identifier(
            source_location, field_name="source_location", max_length=512
        )
        timestamp = observed_at if observed_at is not None else datetime.now(UTC)

        if isinstance(payload, str):
            check_raw_payload_size(
                payload, max_bytes=self._max_input_bytes, source_label=clean_location
            )
            ensure_no_private_key_material(payload, source_label=clean_location)
            stripped = payload.strip()
            if not stripped:
                raise ValidationDomainError(f"Empty TLS configuration in '{clean_location}'.")
            if stripped.startswith("{"):
                parsed = parse_strict_json(
                    stripped,
                    error_message=f"Malformed JSON TLS configuration in '{clean_location}'.",
                )
                if not isinstance(parsed, dict):
                    raise ValidationDomainError(
                        "Structured TLS configuration must be a JSON object."
                    )
                sanitized = sanitize_evidence_metadata(parsed, field_label="tls_config")
                return self._from_mapping(
                    sanitized, source_location=clean_location, observed_at=timestamp
                )
            ensure_no_secret_patterns(stripped, field_label="tls_config")
            return self._from_text(stripped, source_location=clean_location, observed_at=timestamp)

        if isinstance(payload, Mapping):
            check_mapping_payload_size(
                payload,
                max_bytes=self._max_input_bytes,
                max_depth=DEFAULT_MAX_EVIDENCE_DEPTH,
                max_items=DEFAULT_MAX_EVIDENCE_COLLECTION_ITEMS,
                max_total_nodes=DEFAULT_MAX_EVIDENCE_TOTAL_NODES,
                source_label=clean_location,
            )
            sanitized = sanitize_evidence_metadata(dict(payload), field_label="tls_config")
            return self._from_mapping(
                sanitized, source_location=clean_location, observed_at=timestamp
            )

        raise ValidationDomainError("TLS configuration payload must be a mapping or text.")

    def _from_mapping(
        self,
        data: Mapping[str, Any],
        *,
        source_location: str,
        observed_at: datetime,
    ) -> list[RawObservedAsset]:
        # Support flat structured schema and Envoy common_tls_context.tls_params style.
        tls_params = self._unwrap_envoy_tls_params(data)
        protocols = self._collect_str_list(
            tls_params.get("protocols")
            or tls_params.get("tls_versions")
            or _extract_envoy_versions(tls_params)
        )
        ciphers = self._collect_str_list(
            tls_params.get("cipher_suites") or tls_params.get("ciphers")
        )
        groups = self._collect_str_list(
            tls_params.get("named_groups")
            or tls_params.get("ecdh_curves")
            or tls_params.get("groups")
        )
        provider_name = _validate_opt_meta_str(
            tls_params.get("provider_name"), field_name="provider_name", max_length=64
        )
        provider_version = _validate_opt_meta_str(
            tls_params.get("provider_version"), field_name="provider_version", max_length=64
        )
        raw_format = _validate_opt_meta_str(data.get("format"), field_name="format", max_length=64)
        config_format = raw_format or (
            "envoy_tls_config" if tls_params is not data else "structured_tls_config"
        )

        if not protocols and not ciphers and not groups:
            raise ValidationDomainError(
                f"No supported TLS protocols, ciphers, or groups found in '{source_location}'."
            )
        return self._emit_observations(
            source_type=config_format,
            source_location=source_location,
            observed_at=observed_at,
            protocols=protocols,
            ciphers=ciphers,
            groups=groups,
            provider_name=provider_name,
            provider_version=provider_version,
        )

    def _unwrap_envoy_tls_params(self, data: Mapping[str, Any]) -> Mapping[str, Any]:
        common_ctx = data.get("common_tls_context")
        if isinstance(common_ctx, Mapping):
            nested_params = common_ctx.get("tls_params")
            if isinstance(nested_params, Mapping):
                return {str(k): v for k, v in nested_params.items()}
        top_params = data.get("tls_params")
        if isinstance(top_params, Mapping):
            return {str(k): v for k, v in top_params.items()}
        return data

    def _collect_str_list(self, raw: Any) -> list[str]:
        if raw is None:
            return []
        if isinstance(raw, str):
            return [part.strip() for part in re.split(r"[\s,:]+", raw) if part.strip()]
        if isinstance(raw, list | tuple):
            items: list[str] = []
            for entry in raw:
                if not isinstance(entry, str) or not entry.strip():
                    raise ValidationDomainError("TLS config entries must be non-empty strings.")
                items.append(entry.strip())
            return items
        raise ValidationDomainError("TLS config protocol/cipher/group values must be strings.")

    def _from_text(
        self,
        text: str,
        *,
        source_location: str,
        observed_at: datetime,
    ) -> list[RawObservedAsset]:
        protocols: list[str] = []
        ciphers: list[str] = []
        groups: list[str] = []
        source_type = "tls_config"

        for m in _NGINX_PROTOCOLS_RE.finditer(text):
            source_type = "nginx_tls_config"
            protocols.extend(part.strip() for part in m.group(1).split() if part.strip())
        for m in _NGINX_CIPHERS_RE.finditer(text):
            source_type = "nginx_tls_config"
            ciphers.extend(part.strip() for part in m.group(1).split(":") if part.strip())
        for m in _NGINX_CURVE_RE.finditer(text):
            source_type = "nginx_tls_config"
            groups.extend(part.strip() for part in m.group(1).split(":") if part.strip())

        for m in _OPENSSL_KV_RE.finditer(text):
            source_type = "openssl_tls_config"
            key = m.group(1).lower()
            val = m.group(2).strip()
            if key in {"minprotocol", "maxprotocol"}:
                protocols.append(f"{m.group(1)}={val}")
            elif key in {"cipherstring", "ciphersuites"}:
                ciphers.extend(part.strip() for part in val.split(":") if part.strip())
            elif key in {"groups", "curves"}:
                groups.extend(part.strip() for part in val.split(":") if part.strip())

        if not protocols and not ciphers and not groups:
            raise ValidationDomainError(
                f"No supported Nginx or OpenSSL TLS directives found in '{source_location}'."
            )
        return self._emit_observations(
            source_type=source_type,
            source_location=source_location,
            observed_at=observed_at,
            protocols=protocols,
            ciphers=ciphers,
            groups=groups,
            provider_name=None,
            provider_version=None,
        )

    def _emit_observations(
        self,
        *,
        source_type: str,
        source_location: str,
        observed_at: datetime,
        protocols: list[str],
        ciphers: list[str],
        groups: list[str],
        provider_name: str | None,
        provider_version: str | None,
    ) -> list[RawObservedAsset]:
        clean_source_type = validate_identifier(
            source_type, field_name="source_type", max_length=64
        )
        clean_protocols = [
            validate_identifier(proto, field_name="tls_version", max_length=32)
            for proto in protocols
        ]
        clean_ciphers = [
            validate_identifier(cipher, field_name="cipher_suite", max_length=128)
            for cipher in ciphers
        ]
        clean_groups = [
            validate_identifier(group, field_name="named_group", max_length=128) for group in groups
        ]
        observations: list[RawObservedAsset] = []
        primary_tls_version = clean_protocols[0] if clean_protocols else None

        for proto in clean_protocols:
            observations.append(
                RawObservedAsset(
                    asset_type=CryptoAssetType.PROTOCOL,
                    source_type=clean_source_type,
                    source_location=source_location,
                    observed_at=observed_at,
                    is_inferred=False,
                    raw_algorithm_name=proto,
                    usage_context="tls_protocol_policy",
                    tls_version=proto,
                    provider_name=provider_name,
                    provider_version=provider_version,
                    evidence_metadata={"directive": "protocol", "configured_value": proto},
                )
            )

        for cipher in clean_ciphers:
            observations.append(
                RawObservedAsset(
                    asset_type=CryptoAssetType.PROTOCOL,
                    source_type=clean_source_type,
                    source_location=source_location,
                    observed_at=observed_at,
                    is_inferred=False,
                    raw_algorithm_name=cipher,
                    usage_context="tls_cipher_suite",
                    tls_version=primary_tls_version,
                    cipher_suite=cipher,
                    provider_name=provider_name,
                    provider_version=provider_version,
                    evidence_metadata={"directive": "cipher_suite", "configured_value": cipher},
                )
            )
            mapped = _CIPHER_COMPONENT_MAP.get(cipher.upper())
            if mapped is not None:
                alg_name, usage, role = mapped
                observations.append(
                    RawObservedAsset(
                        asset_type=CryptoAssetType.ALGORITHM,
                        source_type=clean_source_type,
                        source_location=source_location,
                        observed_at=observed_at,
                        is_inferred=True,
                        inference_basis=f"tls_config_cipher_suite:{cipher}",
                        raw_algorithm_name=alg_name,
                        usage_context=usage,
                        primitive_role=role,
                        tls_version=primary_tls_version,
                        cipher_suite=cipher,
                        provider_name=provider_name,
                        provider_version=provider_version,
                        evidence_metadata={"inferred_from_cipher_suite": cipher},
                    )
                )

        for group in clean_groups:
            observations.append(
                RawObservedAsset(
                    asset_type=CryptoAssetType.ALGORITHM,
                    source_type=clean_source_type,
                    source_location=source_location,
                    observed_at=observed_at,
                    is_inferred=False,
                    raw_algorithm_name=group,
                    usage_context="tls_key_exchange",
                    tls_version=primary_tls_version,
                    provider_name=provider_name,
                    provider_version=provider_version,
                    evidence_metadata={"directive": "named_group", "configured_value": group},
                )
            )

        return observations


def _extract_envoy_versions(tls_params: Mapping[str, Any]) -> list[str]:
    versions: list[str] = []
    for key in ("tls_minimum_protocol_version", "tls_maximum_protocol_version"):
        val = tls_params.get(key)
        if isinstance(val, str) and val.strip():
            versions.append(val.strip())
    return versions


def _validate_opt_meta_str(value: Any, *, field_name: str, max_length: int) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValidationDomainError(f"{field_name} must be a non-empty string.")
    return validate_optional_identifier(value, field_name=field_name, max_length=max_length)
