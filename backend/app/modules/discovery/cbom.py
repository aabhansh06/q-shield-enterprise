"""CycloneDX 1.6 CBOM models, official offline schema validator, and deterministic builder."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any, Literal, cast

from jsonschema import Draft7Validator, FormatChecker
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator
from referencing import Registry, Resource

from app.core.errors import ValidationDomainError
from app.core.sanitization import (
    MAX_EVIDENCE_KEY_LENGTH,
    MAX_EVIDENCE_STRING_LENGTH,
    ensure_no_secret_patterns,
    sanitize_evidence_metadata,
    validate_identifier,
)
from app.domain.types import CryptographicMode, PrimitiveRole, QuantumReadinessStatus, RiskSeverity
from app.modules.discovery.adapters.base import (
    FORBIDDEN_CRYPTO_MATERIAL_TYPES,
    ensure_no_private_key_material,
    reject_forbidden_crypto_material,
)
from app.modules.discovery.contracts import (
    MAX_CBOM_COLLECTION_ITEMS,
    MAX_CBOM_DOCUMENT_DEPTH,
    MAX_CBOM_TOTAL_NODES,
    CryptoAssetType,
    DiscoveredAsset,
    DiscoveredAssetCreate,
)

CycloneDxComponentType = Literal[
    "application",
    "framework",
    "library",
    "container",
    "platform",
    "operating-system",
    "device",
    "device-driver",
    "firmware",
    "file",
    "machine-learning-model",
    "data",
    "cryptographic-asset",
]

CycloneDxProtocolType = Literal[
    "tls",
    "ssh",
    "ipsec",
    "ike",
    "sstp",
    "wpa",
    "other",
    "unknown",
]

CycloneDxAlgorithmPrimitive = Literal[
    "drbg",
    "mac",
    "block-cipher",
    "stream-cipher",
    "signature",
    "hash",
    "pke",
    "xof",
    "kdf",
    "key-agree",
    "kem",
    "ae",
    "combiner",
    "other",
    "unknown",
]

_RFC4122_URN_UUID_RE = re.compile(
    r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
_QSHIELD_RESERVED_EXPORT_PROP_PREFIX = "qshield:"
_SCHEMA_DIR = Path(__file__).resolve().parent / "schemas" / "cyclonedx"
_DISCOVERY_TOOL_VERSION = "1.0.0"
_WORKLOAD_TYPES: frozenset[str] = frozenset(
    {
        "application",
        "framework",
        "container",
        "platform",
        "operating-system",
        "device",
        "device-driver",
        "firmware",
        "file",
        "machine-learning-model",
        "data",
    }
)
_UNKNOWN_ALG_PLACEHOLDERS: frozenset[str] = frozenset(
    {"unknown", "unknown_algorithm", "unspecified", "none", "null", "n/a"}
)

_ASSET_TO_CDX_TYPE: dict[
    CryptoAssetType, Literal["algorithm", "certificate", "protocol", "related-crypto-material"]
] = {
    CryptoAssetType.ALGORITHM: "algorithm",
    CryptoAssetType.CERTIFICATE: "certificate",
    CryptoAssetType.PROTOCOL: "protocol",
    CryptoAssetType.PUBLIC_KEY: "related-crypto-material",
}

_ROLE_TO_CDX_PRIMITIVE: dict[PrimitiveRole, CycloneDxAlgorithmPrimitive] = {
    PrimitiveRole.KEM: "kem",
    PrimitiveRole.KEY_AGREEMENT: "key-agree",
    PrimitiveRole.HYBRID_KEY_AGREEMENT: "key-agree",
    PrimitiveRole.DIGITAL_SIGNATURE: "signature",
    PrimitiveRole.SYMMETRIC_AEAD: "ae",
    PrimitiveRole.KDF: "kdf",
    PrimitiveRole.HASH: "hash",
    PrimitiveRole.KEY_TRANSPORT: "pke",
    PrimitiveRole.ASYMMETRIC_ENCRYPTION: "pke",
    PrimitiveRole.OTHER: "unknown",
}


def _validate_iso_datetime(value: str, *, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must not be empty.")
    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError as exc:
        raise ValueError(f"{field_name} must be a valid ISO-8601 date-time string.") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{field_name} must include a timezone offset or 'Z'.")
    return cleaned


def _build_format_checker() -> FormatChecker:
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_datetime(value: object) -> bool:
        if not isinstance(value, str):
            return True
        _validate_iso_datetime(value, field_name="date-time")
        return True

    return checker


@lru_cache(maxsize=1)
def get_cyclonedx_16_validator() -> Draft7Validator:
    """Load, verify checksums, and compile offline OWASP CycloneDX 1.6 JSON Schema validator."""
    manifest_path = _SCHEMA_DIR / "MANIFEST.json"
    if not manifest_path.is_file():
        raise ValidationDomainError("Vendored CycloneDX 1.6 schema manifest is missing.")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    files_meta = manifest.get("files")
    if not isinstance(files_meta, dict):
        raise ValidationDomainError("Vendored CycloneDX 1.6 schema manifest is malformed.")

    loaded: dict[str, dict[str, Any]] = {}
    for filename, meta in files_meta.items():
        schema_path = _SCHEMA_DIR / str(filename)
        if not schema_path.is_file():
            raise ValidationDomainError(f"Vendored CycloneDX 1.6 schema '{filename}' is missing.")
        raw_bytes = schema_path.read_bytes()
        expected_sha = str(meta.get("sha256", "")).lower()
        actual_sha = hashlib.sha256(raw_bytes).hexdigest().lower()
        if actual_sha != expected_sha:
            raise ValidationDomainError(
                f"Checksum verification failed for vendored CycloneDX schema '{filename}'."
            )
        loaded[str(filename)] = json.loads(raw_bytes.decode("utf-8"))

    bom_schema = loaded["bom-1.6.schema.json"]
    spdx_schema = loaded["spdx.schema.json"]
    jsf_schema = loaded["jsf-0.82.schema.json"]

    base_registry: Registry[Any] = Registry()
    registry = base_registry.with_resources(
        [
            ("http://cyclonedx.org/schema/bom-1.6.schema.json", Resource.from_contents(bom_schema)),
            ("http://cyclonedx.org/schema/spdx.schema.json", Resource.from_contents(spdx_schema)),
            (
                "http://cyclonedx.org/schema/jsf-0.82.schema.json",
                Resource.from_contents(jsf_schema),
            ),
            ("spdx.schema.json", Resource.from_contents(spdx_schema)),
            ("jsf-0.82.schema.json", Resource.from_contents(jsf_schema)),
        ]
    )
    return Draft7Validator(
        bom_schema,
        registry=registry,
        format_checker=_build_format_checker(),
    )


class CycloneDxProperty(BaseModel):
    """CycloneDX name/value metadata property (value is optional per CycloneDX 1.6)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = Field(min_length=1, max_length=MAX_EVIDENCE_KEY_LENGTH)
    value: str | None = Field(default=None, max_length=MAX_EVIDENCE_STRING_LENGTH)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        try:
            return validate_identifier(
                value, field_name="property.name", max_length=MAX_EVIDENCE_KEY_LENGTH
            )
        except ValidationDomainError as exc:
            raise ValueError(exc.message) from exc

    @field_validator("value")
    @classmethod
    def _validate_value(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if len(value) > MAX_EVIDENCE_STRING_LENGTH:
            raise ValueError(
                f"property.value exceeds maximum length ({MAX_EVIDENCE_STRING_LENGTH})."
            )
        try:
            ensure_no_secret_patterns(value, field_label="property.value")
        except ValidationDomainError as exc:
            raise ValueError(exc.message) from exc
        return value


class CycloneDxOccurrence(BaseModel):
    """CycloneDX evidence occurrence location."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    location: str = Field(min_length=1, max_length=512)


class CycloneDxEvidence(BaseModel):
    """CycloneDX component evidence container."""

    model_config = ConfigDict(frozen=True, extra="allow")

    occurrences: list[CycloneDxOccurrence] = Field(default_factory=list)


class CycloneDxAlgorithmProperties(BaseModel):
    """CycloneDX 1.6 algorithmProperties section."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    primitive: CycloneDxAlgorithmPrimitive
    parameterSetIdentifier: str | None = Field(default=None, min_length=1, max_length=128)
    curve: str | None = Field(default=None, min_length=1, max_length=64)
    executionEnvironment: str | None = Field(default=None, min_length=1, max_length=64)
    implementationPlatform: str | None = Field(default=None, min_length=1, max_length=64)
    certificationLevel: list[str] | None = None
    mode: str | None = Field(default=None, min_length=1, max_length=64)
    padding: str | None = Field(default=None, min_length=1, max_length=64)
    cryptoFunctions: list[str] | None = None
    classicalSecurityLevel: int | None = Field(default=None, ge=0)
    nistQuantumSecurityLevel: int | None = Field(default=None, ge=0, le=6)


class CycloneDxCertificateProperties(BaseModel):
    """CycloneDX 1.6 certificateProperties section (strictly non-secret)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    subjectName: str | None = Field(default=None, min_length=1, max_length=512)
    issuerName: str | None = Field(default=None, min_length=1, max_length=512)
    notValidBefore: str | None = Field(default=None, min_length=1, max_length=64)
    notValidAfter: str | None = Field(default=None, min_length=1, max_length=64)
    signatureAlgorithmRef: str | None = Field(default=None, min_length=1, max_length=128)
    subjectPublicKeyRef: str | None = Field(default=None, min_length=1, max_length=128)
    certificateFormat: str | None = Field(default=None, min_length=1, max_length=64)
    certificateExtension: str | None = Field(default=None, min_length=1, max_length=32)

    @field_validator("notValidBefore", "notValidAfter")
    @classmethod
    def _validate_dates(cls, value: str | None, info: Any) -> str | None:
        if value is None:
            return None
        return _validate_iso_datetime(value, field_name=str(info.field_name))


class CycloneDxRelatedCryptoMaterialProperties(BaseModel):
    """CycloneDX 1.6 relatedCryptoMaterialProperties (public keys only; values forbidden)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    type: Literal["public-key"] = "public-key"
    id: str | None = Field(default=None, min_length=1, max_length=128)
    state: (
        Literal[
            "pre-activation",
            "active",
            "suspended",
            "deactivated",
            "compromised",
            "destroyed",
        ]
        | None
    ) = None
    algorithmRef: str | None = Field(default=None, min_length=1, max_length=128)
    creationDate: str | None = Field(default=None, min_length=1, max_length=64)
    activationDate: str | None = Field(default=None, min_length=1, max_length=64)
    updateDate: str | None = Field(default=None, min_length=1, max_length=64)
    expirationDate: str | None = Field(default=None, min_length=1, max_length=64)
    size: int | None = Field(default=None, ge=1)
    format: str | None = Field(default=None, min_length=1, max_length=64)
    securedBy: dict[str, Any] | None = None

    @field_validator("type", mode="before")
    @classmethod
    def _reject_forbidden_material(cls, value: Any) -> str:
        raw = str(value).strip()
        if raw.lower() in FORBIDDEN_CRYPTO_MATERIAL_TYPES:
            raise ValueError(f"Forbidden cryptographic material type '{raw}'.")
        return raw


class CycloneDxCipherSuite(BaseModel):
    """CycloneDX 1.6 TLS cipher suite descriptor."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=128)
    algorithms: list[str] | None = None
    identifiers: list[str] | None = None


class CycloneDxProtocolProperties(BaseModel):
    """CycloneDX 1.6 protocolProperties section."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    type: CycloneDxProtocolType = "tls"
    version: str | None = Field(default=None, min_length=1, max_length=32)
    cipherSuites: list[CycloneDxCipherSuite] | None = None
    ikev2TransformTypes: dict[str, Any] | None = None
    cryptoRefArray: list[str] | None = None


class CycloneDxCryptoProperties(BaseModel):
    """CycloneDX 1.6 cryptoProperties block with strict per-assetType separation."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    assetType: Literal["algorithm", "certificate", "protocol", "related-crypto-material"]
    oid: str | None = Field(default=None, min_length=1, max_length=128)
    algorithmProperties: CycloneDxAlgorithmProperties | None = None
    certificateProperties: CycloneDxCertificateProperties | None = None
    relatedCryptoMaterialProperties: CycloneDxRelatedCryptoMaterialProperties | None = None
    protocolProperties: CycloneDxProtocolProperties | None = None

    @model_validator(mode="after")
    def _validate_asset_type_exclusivity(self) -> CycloneDxCryptoProperties:
        sub_blocks = {
            "algorithm": self.algorithmProperties,
            "certificate": self.certificateProperties,
            "related-crypto-material": self.relatedCryptoMaterialProperties,
            "protocol": self.protocolProperties,
        }
        for key, block in sub_blocks.items():
            if key != self.assetType and block is not None:
                raise ValueError(
                    f"cryptoProperties for assetType '{self.assetType}' must not contain "
                    f"'{key}' sub-properties."
                )
        return self


class CycloneDxComponent(BaseModel):
    """CycloneDX 1.6 component entry supporting cryptographic assets and workload components."""

    model_config = ConfigDict(frozen=True, extra="allow", populate_by_name=True)

    bom_ref: str | None = Field(default=None, alias="bom-ref", min_length=1, max_length=128)
    type: CycloneDxComponentType
    name: str = Field(min_length=1, max_length=256)
    version: str | None = Field(default=None, min_length=1, max_length=64)
    group: str | None = Field(default=None, min_length=1, max_length=256)
    description: str | None = None
    purl: str | None = None
    cpe: str | None = None
    cryptoProperties: CycloneDxCryptoProperties | None = None
    evidence: CycloneDxEvidence | None = None
    properties: list[CycloneDxProperty] = Field(default_factory=list)
    components: list[CycloneDxComponent] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_component_shape(self) -> CycloneDxComponent:
        if self.type == "cryptographic-asset":
            if self.cryptoProperties is None:
                raise ValueError("cryptographic-asset component requires cryptoProperties.")
            if not self.bom_ref:
                raise ValueError("cryptographic-asset component requires a non-empty bom-ref.")
        elif self.cryptoProperties is not None:
            raise ValueError(f"Component type '{self.type}' must not contain cryptoProperties.")
        return self


class CycloneDxDependency(BaseModel):
    """CycloneDX 1.6 component/service dependency and provides edges."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    ref: str = Field(min_length=1, max_length=128)
    dependsOn: list[str] = Field(default_factory=list)
    provides: list[str] | None = None

    @field_validator("dependsOn", "provides")
    @classmethod
    def _validate_ref_lists(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        seen: set[str] = set()
        cleaned: list[str] = []
        for entry in value:
            if not isinstance(entry, str) or not entry.strip() or len(entry.strip()) > 128:
                raise ValueError(
                    "Dependency target bom-ref must be a non-empty <= 128 char string."
                )
            norm = entry.strip()
            if norm in seen:
                raise ValueError("Dependency reference array must not contain duplicate bom-refs.")
            seen.add(norm)
            cleaned.append(norm)
        return cleaned


class CycloneDxTool(BaseModel):
    """Legacy pre-1.5 generating tool entry (accepted on import only)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    vendor: str | None = Field(default=None, min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=128)
    version: str = Field(min_length=1, max_length=64)


class CycloneDxToolsObject(BaseModel):
    """CycloneDX 1.6 metadata.tools container object."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    components: list[CycloneDxComponent] | None = None
    services: list[dict[str, Any]] | None = None


class CycloneDxMetadata(BaseModel):
    """CycloneDX 1.6 document metadata."""

    model_config = ConfigDict(frozen=True, extra="allow")

    timestamp: str | None = Field(default=None, min_length=1, max_length=64)
    tools: CycloneDxToolsObject | list[CycloneDxTool] | None = None
    component: CycloneDxComponent | None = None
    properties: list[CycloneDxProperty] = Field(default_factory=list)

    @field_validator("timestamp")
    @classmethod
    def _validate_ts(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return _validate_iso_datetime(value, field_name="metadata.timestamp")


class CycloneDxCbomDocument(BaseModel):
    """CycloneDX 1.6 Cryptographic Bill of Materials document with full graph verification."""

    model_config = ConfigDict(frozen=True, extra="allow", populate_by_name=True)

    schema_uri: str = Field(
        default="http://cyclonedx.org/schema/bom-1.6.schema.json",
        alias="$schema",
    )
    bomFormat: Literal["CycloneDX"] = "CycloneDX"
    specVersion: Literal["1.6"] = "1.6"
    serialNumber: str | None = Field(default=None, min_length=45, max_length=45)
    version: int = Field(default=1, ge=1)
    metadata: CycloneDxMetadata | None = None
    components: list[CycloneDxComponent] = Field(default_factory=list)
    services: list[dict[str, Any]] | None = None
    dependencies: list[CycloneDxDependency] = Field(default_factory=list)

    @field_validator("serialNumber")
    @classmethod
    def _validate_serial(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not _RFC4122_URN_UUID_RE.fullmatch(value):
            raise ValueError(
                "serialNumber must conform to RFC 4122 lowercase 'urn:uuid:<uuid>' format."
            )
        return value

    @model_validator(mode="after")
    def _validate_graph_integrity(self) -> CycloneDxCbomDocument:
        seen_refs: set[str] = set()
        graph_refs: set[str] = set()
        ref_asset_types: dict[str, str] = {}

        self._collect_component_refs(
            self.components,
            seen_refs=seen_refs,
            graph_refs=graph_refs,
            ref_asset_types=ref_asset_types,
        )
        if self.metadata is not None:
            if self.metadata.component is not None:
                self._collect_component_refs(
                    [self.metadata.component],
                    seen_refs=seen_refs,
                    graph_refs=graph_refs,
                    ref_asset_types=ref_asset_types,
                )
            if isinstance(self.metadata.tools, CycloneDxToolsObject):
                if self.metadata.tools.components:
                    self._collect_component_refs(
                        self.metadata.tools.components,
                        seen_refs=seen_refs,
                        graph_refs=None,
                        ref_asset_types=None,
                    )
                if self.metadata.tools.services:
                    self._collect_service_refs(
                        self.metadata.tools.services,
                        seen_refs=seen_refs,
                        graph_refs=None,
                    )
        if self.services:
            self._collect_service_refs(
                self.services,
                seen_refs=seen_refs,
                graph_refs=graph_refs,
            )

        for dep in self.dependencies:
            if dep.ref not in graph_refs:
                raise ValueError("Dependency ref does not match any component or service bom-ref.")
            for target_ref in dep.dependsOn:
                if target_ref == dep.ref:
                    raise ValueError("Dependency edge must not reference itself.")
                if target_ref not in graph_refs:
                    raise ValueError(
                        "Dependency target does not match any component or service bom-ref."
                    )
            for provided_ref in dep.provides or []:
                if provided_ref == dep.ref:
                    raise ValueError("Dependency provides must not reference itself.")
                if provided_ref not in graph_refs:
                    raise ValueError(
                        "Dependency provides target does not match any component or service "
                        "bom-ref."
                    )

        crypto_check_components = list(self.components)
        if self.metadata is not None and self.metadata.component is not None:
            crypto_check_components.append(self.metadata.component)
        self._validate_crypto_component_refs(
            crypto_check_components,
            seen_refs=graph_refs,
            ref_asset_types=ref_asset_types,
        )
        return self

    @classmethod
    def _collect_component_refs(
        cls,
        components: Sequence[CycloneDxComponent],
        *,
        seen_refs: set[str],
        graph_refs: set[str] | None,
        ref_asset_types: dict[str, str] | None,
    ) -> None:
        for comp in components:
            if comp.bom_ref is not None:
                if comp.bom_ref in seen_refs:
                    raise ValueError("Duplicate bom-ref detected in CBOM document.")
                seen_refs.add(comp.bom_ref)
                if graph_refs is not None:
                    graph_refs.add(comp.bom_ref)
                if ref_asset_types is not None and comp.cryptoProperties is not None:
                    ref_asset_types[comp.bom_ref] = comp.cryptoProperties.assetType
            if comp.components:
                cls._collect_component_refs(
                    comp.components,
                    seen_refs=seen_refs,
                    graph_refs=graph_refs,
                    ref_asset_types=ref_asset_types,
                )

    @classmethod
    def _collect_service_refs(
        cls,
        services: Sequence[dict[str, Any]],
        *,
        seen_refs: set[str],
        graph_refs: set[str] | None,
    ) -> None:
        for svc in services:
            raw_ref = svc.get("bom-ref")
            if raw_ref is not None:
                if not isinstance(raw_ref, str) or not raw_ref.strip():
                    raise ValueError("Service bom-ref must be a non-empty string.")
                clean_ref = raw_ref.strip()
                if clean_ref in seen_refs:
                    raise ValueError("Duplicate bom-ref detected in CBOM document.")
                seen_refs.add(clean_ref)
                if graph_refs is not None:
                    graph_refs.add(clean_ref)
            nested_services = svc.get("services")
            if isinstance(nested_services, list) and nested_services:
                dict_services = [item for item in nested_services if isinstance(item, dict)]
                if dict_services:
                    cls._collect_service_refs(
                        dict_services,
                        seen_refs=seen_refs,
                        graph_refs=graph_refs,
                    )

    @classmethod
    def _validate_crypto_component_refs(
        cls,
        components: Sequence[CycloneDxComponent],
        *,
        seen_refs: set[str],
        ref_asset_types: dict[str, str],
    ) -> None:
        for comp in components:
            cp = comp.cryptoProperties
            if cp is not None:
                if cp.certificateProperties is not None:
                    sig_ref = cp.certificateProperties.signatureAlgorithmRef
                    pk_ref = cp.certificateProperties.subjectPublicKeyRef
                    if sig_ref is not None and (
                        sig_ref not in seen_refs or ref_asset_types.get(sig_ref) != "algorithm"
                    ):
                        raise ValueError(
                            "certificateProperties.signatureAlgorithmRef does not match "
                            "any algorithm component."
                        )
                    if pk_ref is not None and (
                        pk_ref not in seen_refs
                        or ref_asset_types.get(pk_ref) != "related-crypto-material"
                    ):
                        raise ValueError(
                            "certificateProperties.subjectPublicKeyRef does not match "
                            "any public-key component."
                        )
                if cp.relatedCryptoMaterialProperties is not None:
                    alg_ref = cp.relatedCryptoMaterialProperties.algorithmRef
                    if alg_ref is not None and (
                        alg_ref not in seen_refs or ref_asset_types.get(alg_ref) != "algorithm"
                    ):
                        raise ValueError(
                            "relatedCryptoMaterialProperties.algorithmRef does not match "
                            "any algorithm component."
                        )
                if cp.protocolProperties is not None:
                    if cp.protocolProperties.cipherSuites:
                        for suite in cp.protocolProperties.cipherSuites:
                            for alg_ref in suite.algorithms or []:
                                if (
                                    alg_ref not in seen_refs
                                    or ref_asset_types.get(alg_ref) != "algorithm"
                                ):
                                    raise ValueError(
                                        "cipherSuite algorithm reference does not match "
                                        "any algorithm component."
                                    )
                    for ref in cp.protocolProperties.cryptoRefArray or []:
                        if ref not in seen_refs:
                            raise ValueError(
                                "protocolProperties.cryptoRefArray reference does not match "
                                "any component."
                            )
            if comp.components:
                cls._validate_crypto_component_refs(
                    comp.components,
                    seen_refs=seen_refs,
                    ref_asset_types=ref_asset_types,
                )


def compute_risk_summary(
    assets: Sequence[DiscoveredAssetCreate | DiscoveredAsset],
) -> dict[str, Any]:
    """Summarize observed vs inferred counts, readiness breakdown, and severity counts."""
    by_readiness: dict[str, int] = {status.value: 0 for status in QuantumReadinessStatus}
    by_severity: dict[str, int] = {sev.value: 0 for sev in RiskSeverity}
    by_mode: dict[str, int] = {mode.value: 0 for mode in CryptographicMode}
    by_asset_type: dict[str, int] = {asset_type.value: 0 for asset_type in CryptoAssetType}
    observed_count = 0
    inferred_count = 0

    for asset in assets:
        by_readiness[asset.readiness.value] = by_readiness.get(asset.readiness.value, 0) + 1
        by_severity[asset.severity.value] = by_severity.get(asset.severity.value, 0) + 1
        by_mode[asset.cryptographic_mode.value] = by_mode.get(asset.cryptographic_mode.value, 0) + 1
        by_asset_type[asset.asset_type.value] = by_asset_type.get(asset.asset_type.value, 0) + 1
        if asset.is_inferred:
            inferred_count += 1
        else:
            observed_count += 1

    return {
        "total_assets": len(assets),
        "observed_count": observed_count,
        "inferred_count": inferred_count,
        "by_readiness": by_readiness,
        "by_severity": by_severity,
        "by_mode": by_mode,
        "by_asset_type": by_asset_type,
    }


class CycloneDxCbomBuilder:
    """Deterministic builder converting normalized Discovery assets into CycloneDX 1.6 CBOM."""

    def __init__(
        self,
        *,
        max_items: int = MAX_CBOM_COLLECTION_ITEMS,
        max_total_nodes: int = MAX_CBOM_TOTAL_NODES,
    ) -> None:
        if max_items < 1 or max_items > MAX_CBOM_COLLECTION_ITEMS:
            raise ValidationDomainError(
                f"max_items must be between 1 and {MAX_CBOM_COLLECTION_ITEMS}."
            )
        if max_total_nodes < 1 or max_total_nodes > MAX_CBOM_TOTAL_NODES:
            raise ValidationDomainError(
                f"max_total_nodes must be between 1 and {MAX_CBOM_TOTAL_NODES}."
            )
        self._max_items = max_items
        self._max_total_nodes = max_total_nodes

    def build(
        self,
        assets: Sequence[DiscoveredAssetCreate | DiscoveredAsset],
        *,
        target_identifier: str,
        snapshot_version: int = 1,
        serial_number: str | None = None,
        generated_at: datetime | None = None,
    ) -> dict[str, Any]:
        """Build, sanitize, and validate a deterministic CycloneDX 1.6 CBOM JSON dict."""
        if len(assets) > self._max_items:
            raise ValidationDomainError(
                f"CBOM component count ({len(assets)}) exceeds maximum allowed ({self._max_items})."
            )
        timestamp = (generated_at or datetime.now(UTC)).astimezone(UTC).isoformat()

        sorted_inputs = sorted(assets, key=_sort_key)
        used_refs: set[str] = set()
        keyed_items: list[tuple[DiscoveredAssetCreate | DiscoveredAsset, str]] = []
        for index, asset in enumerate(sorted_inputs):
            candidate_ref = self._resolve_bom_ref(asset, index=index, used_refs=used_refs)
            used_refs.add(candidate_ref)
            keyed_items.append((asset, candidate_ref))

        ref_lookup: dict[str, str] = {}
        assigned_type_by_ref: dict[str, CryptoAssetType] = {}
        cipher_alg_refs: dict[tuple[str, str], list[str]] = {}
        for asset, assigned_ref in keyed_items:
            assigned_type_by_ref[assigned_ref] = asset.asset_type
            raw_ref = asset.evidence_metadata.get("asset_ref")
            if isinstance(raw_ref, str) and raw_ref.strip():
                ref_lookup[raw_ref.strip()] = assigned_ref
            if asset.asset_type == CryptoAssetType.ALGORITHM and asset.cipher_suite is not None:
                key = (asset.source_location, asset.cipher_suite)
                cipher_alg_refs.setdefault(key, []).append(assigned_ref)

        doc_ctx = self._prepare_document_context(sorted_inputs, used_refs=used_refs)
        doc_ref_lookup: dict[str, str] = doc_ctx["doc_ref_lookup"]
        full_ref_lookup = {**doc_ref_lookup, **ref_lookup}

        components: list[CycloneDxComponent] = []
        edge_acc: dict[str, tuple[set[str], set[str]]] = {}
        companion_by_key: dict[
            tuple[str, str | None, CycloneDxAlgorithmPrimitive, str | None, str | None],
            CycloneDxComponent,
        ] = {}

        for asset, bom_ref in keyed_items:
            resolved_related = self._resolve_related_refs(
                asset,
                own_ref=bom_ref,
                ref_lookup=full_ref_lookup,
            )
            resolved_provides = self._resolve_ref_list(
                asset.evidence_metadata.get("related_provides_refs"),
                own_ref=bom_ref,
                ref_lookup=full_ref_lookup,
            )
            matched_cipher_algs = (
                sorted(
                    {
                        ref
                        for ref in cipher_alg_refs.get(
                            (asset.source_location, asset.cipher_suite or ""), []
                        )
                        if ref != bom_ref
                    }
                )
                if asset.asset_type == CryptoAssetType.PROTOCOL and asset.cipher_suite
                else []
            )
            component, resolved_crypto_refs = self._build_component(
                asset,
                bom_ref=bom_ref,
                ref_lookup=full_ref_lookup,
                assigned_type_by_ref=assigned_type_by_ref,
                related_refs=resolved_related,
                cipher_alg_refs=matched_cipher_algs,
                companion_by_key=companion_by_key,
                used_refs=used_refs,
            )
            components.append(component)

            combined_deps = (
                set(resolved_related) | set(matched_cipher_algs) | set(resolved_crypto_refs)
            )
            if combined_deps or resolved_provides:
                deps_set, provs_set = edge_acc.setdefault(bom_ref, (set(), set()))
                deps_set.update(combined_deps)
                provs_set.update(resolved_provides)

        if companion_by_key:
            companion_components = sorted(
                companion_by_key.values(),
                key=lambda comp: (comp.name, comp.bom_ref or ""),
            )
            components.extend(companion_components)

        workload_components = self._build_workload_components_from_context(
            doc_ctx=doc_ctx,
            full_ref_lookup=full_ref_lookup,
            edge_acc=edge_acc,
        )
        if workload_components:
            components.extend(workload_components)

        metadata_component = self._build_metadata_component_from_context(
            doc_ctx=doc_ctx,
            full_ref_lookup=full_ref_lookup,
            edge_acc=edge_acc,
        )
        restored_services = self._build_services_from_context(
            doc_ctx=doc_ctx,
            full_ref_lookup=full_ref_lookup,
            edge_acc=edge_acc,
        )

        dependencies = [
            CycloneDxDependency(
                ref=edge_ref,
                dependsOn=sorted(deps_set),
                provides=sorted(provs_set) if provs_set else None,
            )
            for edge_ref, (deps_set, provs_set) in sorted(edge_acc.items())
            if deps_set or provs_set
        ]

        if len(components) > self._max_items:
            raise ValidationDomainError(
                f"CBOM component count ({len(components)}) exceeds maximum allowed "
                f"({self._max_items})."
            )

        all_serial_refs = [comp.bom_ref or "" for comp in components]
        if metadata_component is not None and metadata_component.bom_ref:
            all_serial_refs.append(metadata_component.bom_ref)
        resolved_serial = serial_number or self._deterministic_serial(
            target_identifier=target_identifier,
            snapshot_version=snapshot_version,
            component_refs=all_serial_refs,
        )

        metadata_props: list[CycloneDxProperty] = [
            CycloneDxProperty(
                name="qshield:target_identifier",
                value=target_identifier[:512],
            )
        ]
        _append_external_properties(
            metadata_props,
            doc_ctx["metadata_properties"],
        )

        document = CycloneDxCbomDocument(
            serialNumber=resolved_serial,
            version=snapshot_version,
            metadata=CycloneDxMetadata(
                timestamp=timestamp,
                tools=CycloneDxToolsObject(
                    components=[
                        CycloneDxComponent(
                            **{"bom-ref": "qshield-tool-discovery-1.0.0"},
                            type="application",
                            name="q-shield-discovery",
                            version=_DISCOVERY_TOOL_VERSION,
                        )
                    ]
                ),
                component=metadata_component,
                properties=metadata_props,
            ),
            components=components,
            services=restored_services,
            dependencies=dependencies,
        )
        payload = document.model_dump(by_alias=True, exclude_none=True)
        return validate_cyclonedx_cbom(
            payload,
            max_items=self._max_items,
            max_total_nodes=self._max_total_nodes,
        )

    @staticmethod
    def _resolve_ref_list(
        raw_refs: Any,
        *,
        own_ref: str,
        ref_lookup: dict[str, str],
    ) -> list[str]:
        if not isinstance(raw_refs, list | tuple):
            return []
        targets: set[str] = set()
        for rel in raw_refs:
            if isinstance(rel, str):
                mapped = ref_lookup.get(rel.strip())
                if mapped is not None and mapped != own_ref:
                    targets.add(mapped)
        return sorted(targets)

    @staticmethod
    def _resolve_related_refs(
        asset: DiscoveredAssetCreate | DiscoveredAsset,
        *,
        own_ref: str,
        ref_lookup: dict[str, str],
    ) -> list[str]:
        raw_related = asset.evidence_metadata.get("related_asset_refs")
        if not isinstance(raw_related, list):
            return []
        targets: set[str] = set()
        for rel in raw_related:
            if isinstance(rel, str):
                mapped = ref_lookup.get(rel.strip())
                if mapped is not None and mapped != own_ref:
                    targets.add(mapped)
        return sorted(targets)

    @staticmethod
    def _resolve_optional_ref(
        explicit_key: str,
        *,
        asset: DiscoveredAssetCreate | DiscoveredAsset,
        ref_lookup: dict[str, str],
        own_ref: str,
        related_refs: Sequence[str],
        assigned_type_by_ref: dict[str, CryptoAssetType],
        expected_type: CryptoAssetType,
    ) -> str | None:
        explicit = asset.evidence_metadata.get(explicit_key)
        if isinstance(explicit, str) and explicit.strip():
            mapped = ref_lookup.get(explicit.strip())
            if mapped is not None and mapped != own_ref:
                return mapped
        for rel in related_refs:
            if assigned_type_by_ref.get(rel) == expected_type and rel != own_ref:
                return rel
        return None

    @staticmethod
    def _resolve_bom_ref(
        asset: DiscoveredAssetCreate | DiscoveredAsset,
        *,
        index: int,
        used_refs: set[str],
    ) -> str:
        effective_source_type = (
            _opt_meta_str(asset.evidence_metadata, "original_source_type") or asset.source_type
        )
        fingerprint = hashlib.sha256(
            "|".join(
                [
                    asset.asset_type.value,
                    effective_source_type,
                    asset.source_location,
                    asset.normalized_algorithm,
                    asset.raw_algorithm_name,
                    asset.oid_or_iana_id or "",
                    str(asset.key_size_bits or ""),
                    asset.cert_sha256_fingerprint or "",
                    asset.package_name or "",
                    asset.package_version or "",
                    str(asset.is_inferred),
                    asset.inference_basis or "",
                ]
            ).encode("utf-8")
        ).hexdigest()[:20]
        base = f"qshield-{asset.asset_type.value}-{fingerprint}"[:128]
        if base not in used_refs:
            return base
        return f"{base[:118]}-{index}"

    @staticmethod
    def _deterministic_serial(
        *,
        target_identifier: str,
        snapshot_version: int,
        component_refs: Sequence[str],
    ) -> str:
        digest = hashlib.sha256(
            "|".join([target_identifier, str(snapshot_version), *component_refs]).encode("utf-8")
        ).digest()[:16]
        return f"urn:uuid:{uuid.UUID(bytes=digest, version=4)}"

    def _build_component(
        self,
        asset: DiscoveredAssetCreate | DiscoveredAsset,
        *,
        bom_ref: str,
        ref_lookup: dict[str, str],
        assigned_type_by_ref: dict[str, CryptoAssetType],
        related_refs: Sequence[str],
        cipher_alg_refs: Sequence[str],
        companion_by_key: dict[
            tuple[str, str | None, CycloneDxAlgorithmPrimitive, str | None, str | None],
            CycloneDxComponent,
        ],
        used_refs: set[str],
    ) -> tuple[CycloneDxComponent, list[str]]:
        props = self._build_qshield_properties(asset)
        evidence = CycloneDxEvidence(
            occurrences=[CycloneDxOccurrence(location=asset.source_location[:512])]
        )
        resolved_crypto_refs: list[str] = []

        if asset.asset_type == CryptoAssetType.LIBRARY:
            return (
                CycloneDxComponent(
                    **{"bom-ref": bom_ref},
                    type="library",
                    name=(asset.package_name or asset.normalized_algorithm)[:256],
                    version=asset.package_version,
                    group=_opt_meta_str(asset.evidence_metadata, "component_group"),
                    purl=_opt_meta_str(asset.evidence_metadata, "component_purl"),
                    cpe=_opt_meta_str(asset.evidence_metadata, "component_cpe"),
                    description=_opt_meta_str(asset.evidence_metadata, "component_description"),
                    evidence=evidence,
                    properties=props,
                ),
                resolved_crypto_refs,
            )

        cdx_asset_type = _ASSET_TO_CDX_TYPE[asset.asset_type]
        alg_props: CycloneDxAlgorithmProperties | None = None
        cert_props: CycloneDxCertificateProperties | None = None
        mat_props: CycloneDxRelatedCryptoMaterialProperties | None = None
        proto_props: CycloneDxProtocolProperties | None = None

        if asset.asset_type == CryptoAssetType.ALGORITHM:
            preserved_alg = asset.evidence_metadata.get("algorithm_properties")
            preserved_map = preserved_alg if isinstance(preserved_alg, dict) else {}
            primitive = _ROLE_TO_CDX_PRIMITIVE.get(asset.primitive_role, "unknown")
            if asset.primitive_role == PrimitiveRole.OTHER:
                preserved_prim = _opt_str_value(preserved_map.get("primitive"), 64)
                if preserved_prim in {
                    "drbg",
                    "mac",
                    "block-cipher",
                    "stream-cipher",
                    "signature",
                    "hash",
                    "pke",
                    "xof",
                    "kdf",
                    "key-agree",
                    "kem",
                    "ae",
                    "combiner",
                    "other",
                    "unknown",
                }:
                    primitive = preserved_prim  # type: ignore[assignment]
            param_id = asset.parameter_set or asset.normalized_algorithm
            classical_level = asset.evidence_metadata.get("classical_security_level")
            alg_props = CycloneDxAlgorithmProperties(
                primitive=primitive,
                parameterSetIdentifier=param_id[:128],
                curve=asset.curve_name,
                executionEnvironment=_opt_str_value(preserved_map.get("executionEnvironment"), 64),
                implementationPlatform=_opt_str_value(
                    preserved_map.get("implementationPlatform"), 64
                ),
                certificationLevel=_opt_str_list(preserved_map.get("certificationLevel")),
                mode=_opt_str_value(preserved_map.get("mode"), 64),
                padding=_opt_str_value(preserved_map.get("padding"), 64),
                cryptoFunctions=_opt_str_list(preserved_map.get("cryptoFunctions")),
                classicalSecurityLevel=(
                    classical_level
                    if isinstance(classical_level, int) and not isinstance(classical_level, bool)
                    else None
                ),
            )
        elif asset.asset_type == CryptoAssetType.CERTIFICATE:
            sig_alg_ref = self._resolve_optional_ref(
                "signature_algorithm_ref",
                asset=asset,
                ref_lookup=ref_lookup,
                own_ref=bom_ref,
                related_refs=related_refs,
                assigned_type_by_ref=assigned_type_by_ref,
                expected_type=CryptoAssetType.ALGORITHM,
            )
            if sig_alg_ref is None:
                sig_alg_ref = self._resolve_or_create_companion_algorithm(
                    asset,
                    kind="signature",
                    companion_by_key=companion_by_key,
                    used_refs=used_refs,
                )
            sub_pk_ref = self._resolve_optional_ref(
                "subject_public_key_ref",
                asset=asset,
                ref_lookup=ref_lookup,
                own_ref=bom_ref,
                related_refs=related_refs,
                assigned_type_by_ref=assigned_type_by_ref,
                expected_type=CryptoAssetType.PUBLIC_KEY,
            )
            if sig_alg_ref is not None:
                resolved_crypto_refs.append(sig_alg_ref)
            if sub_pk_ref is not None:
                resolved_crypto_refs.append(sub_pk_ref)
            cert_format = asset.evidence_metadata.get("certificate_format")
            resolved_format = (
                str(cert_format)[:64]
                if isinstance(cert_format, str) and cert_format.strip()
                else ("X.509" if asset.cert_subject or asset.cert_issuer else None)
            )
            cert_props = CycloneDxCertificateProperties(
                subjectName=asset.cert_subject,
                issuerName=asset.cert_issuer,
                notValidBefore=(
                    asset.cert_not_before.astimezone(UTC).isoformat()
                    if asset.cert_not_before is not None
                    else None
                ),
                notValidAfter=(
                    asset.cert_not_after.astimezone(UTC).isoformat()
                    if asset.cert_not_after is not None
                    else None
                ),
                signatureAlgorithmRef=sig_alg_ref,
                subjectPublicKeyRef=sub_pk_ref,
                certificateFormat=resolved_format,
            )
        elif asset.asset_type == CryptoAssetType.PUBLIC_KEY:
            alg_ref = self._resolve_optional_ref(
                "algorithm_ref",
                asset=asset,
                ref_lookup=ref_lookup,
                own_ref=bom_ref,
                related_refs=related_refs,
                assigned_type_by_ref=assigned_type_by_ref,
                expected_type=CryptoAssetType.ALGORITHM,
            )
            if alg_ref is None:
                alg_ref = self._resolve_or_create_companion_algorithm(
                    asset,
                    kind="public_key",
                    companion_by_key=companion_by_key,
                    used_refs=used_refs,
                )
            if alg_ref is not None:
                resolved_crypto_refs.append(alg_ref)
            mat_props = CycloneDxRelatedCryptoMaterialProperties(
                type="public-key",
                id=asset.cert_sha256_fingerprint,
                size=asset.key_size_bits,
                algorithmRef=alg_ref,
            )
        elif asset.asset_type == CryptoAssetType.PROTOCOL:
            raw_proto_type = asset.evidence_metadata.get("protocol_type")
            proto_type: CycloneDxProtocolType = (
                raw_proto_type
                if raw_proto_type
                in {"tls", "ssh", "ipsec", "ike", "sstp", "wpa", "other", "unknown"}
                else "tls"
            )
            suites = self._build_protocol_cipher_suites(
                asset,
                bom_ref=bom_ref,
                ref_lookup=ref_lookup,
                cipher_alg_refs=cipher_alg_refs,
            )
            mapped_proto_refs: list[str] = []
            raw_proto_refs = asset.evidence_metadata.get("protocol_crypto_ref_array")
            if isinstance(raw_proto_refs, list):
                for raw_ref in raw_proto_refs:
                    if isinstance(raw_ref, str) and raw_ref.strip():
                        mapped = ref_lookup.get(raw_ref.strip())
                        if (
                            mapped is not None
                            and mapped != bom_ref
                            and mapped not in mapped_proto_refs
                        ):
                            mapped_proto_refs.append(mapped)
            proto_props = CycloneDxProtocolProperties(
                type=proto_type,
                version=asset.tls_version,
                cipherSuites=suites,
                cryptoRefArray=sorted(mapped_proto_refs) if mapped_proto_refs else None,
            )

        crypto_props = CycloneDxCryptoProperties(
            assetType=cdx_asset_type,
            oid=asset.oid_or_iana_id,
            algorithmProperties=alg_props,
            certificateProperties=cert_props,
            relatedCryptoMaterialProperties=mat_props,
            protocolProperties=proto_props,
        )

        return (
            CycloneDxComponent(
                **{"bom-ref": bom_ref},
                type="cryptographic-asset",
                name=asset.normalized_algorithm[:256],
                cryptoProperties=crypto_props,
                evidence=evidence,
                properties=props,
            ),
            resolved_crypto_refs,
        )

    @classmethod
    def _resolve_or_create_companion_algorithm(
        cls,
        asset: DiscoveredAssetCreate | DiscoveredAsset,
        *,
        kind: Literal["signature", "public_key"],
        companion_by_key: dict[
            tuple[str, str | None, CycloneDxAlgorithmPrimitive, str | None, str | None],
            CycloneDxComponent,
        ],
        used_refs: set[str],
    ) -> str | None:
        """Create or reuse a deterministic companion algorithm component from factual asset data.

        Returns None when algorithm facts are missing or ambiguous so nothing is fabricated.
        """
        descriptor = cls._extract_companion_algorithm_descriptor(asset, kind=kind)
        if descriptor is None:
            return None

        name, oid, primitive, parameter_set, curve = descriptor
        existing = companion_by_key.get(descriptor)
        if existing is not None:
            return existing.bom_ref

        digest = hashlib.sha256(
            "|".join(part or "" for part in descriptor).encode("utf-8")
        ).hexdigest()[:20]
        candidate = f"qshield-cbom-alg-{digest}"[:128]
        if candidate in used_refs:
            suffix = 1
            while f"{candidate[:118]}-{suffix}" in used_refs:
                suffix += 1
            candidate = f"{candidate[:118]}-{suffix}"
        used_refs.add(candidate)

        comp_props = [
            CycloneDxProperty(name="qshield:component_role", value="companion_algorithm"),
            CycloneDxProperty(name="qshield:canonical_algorithm", value=name[:512]),
        ]
        if parameter_set is not None:
            comp_props.append(
                CycloneDxProperty(name="qshield:parameter_set", value=parameter_set[:512])
            )
        if curve is not None:
            comp_props.append(CycloneDxProperty(name="qshield:curve_name", value=curve[:512]))
        if oid is not None:
            comp_props.append(CycloneDxProperty(name="qshield:oid", value=oid[:512]))

        component = CycloneDxComponent(
            **{"bom-ref": candidate},
            type="cryptographic-asset",
            name=name[:256],
            cryptoProperties=CycloneDxCryptoProperties(
                assetType="algorithm",
                oid=oid,
                algorithmProperties=CycloneDxAlgorithmProperties(
                    primitive=primitive,
                    parameterSetIdentifier=parameter_set[:128] if parameter_set else None,
                    curve=curve,
                ),
            ),
            properties=comp_props,
        )
        companion_by_key[descriptor] = component
        return candidate

    @staticmethod
    def _extract_companion_algorithm_descriptor(
        asset: DiscoveredAssetCreate | DiscoveredAsset,
        *,
        kind: Literal["signature", "public_key"],
    ) -> tuple[str, str | None, CycloneDxAlgorithmPrimitive, str | None, str | None] | None:
        norm = asset.normalized_algorithm.strip()
        if not norm or norm.lower() in _UNKNOWN_ALG_PLACEHOLDERS:
            return None

        if kind == "signature":
            sig_oid = asset.signature_oid or asset.oid_or_iana_id
            sig_scheme_meta = _opt_meta_str(asset.evidence_metadata, "signature_scheme_name")
            has_verified_sig_fact = (
                asset.cryptographic_mode != CryptographicMode.UNKNOWN
                and (
                    norm != sig_oid
                    or asset.parameter_set is not None
                    or asset.signature_scheme is not None
                )
            ) or (
                sig_oid is not None
                and norm != sig_oid
                and (
                    asset.signature_scheme is not None
                    or asset.evidence_metadata.get("component") == "certificate_signature"
                    or norm.upper() in {"RSASSA-PKCS1-V1_5", "RSASSA-PSS"}
                )
            )
            if not has_verified_sig_fact:
                return None

            display_name = asset.signature_scheme or sig_scheme_meta or norm
            primitive: CycloneDxAlgorithmPrimitive = (
                _ROLE_TO_CDX_PRIMITIVE[asset.primitive_role]
                if asset.primitive_role != PrimitiveRole.OTHER
                else "signature"
            )
            # Never assign subject public-key curve or key-size parameters to signature algorithms.
            return (
                display_name,
                sig_oid,
                primitive,
                asset.parameter_set,
                None,
            )

        # Subject public-key algorithm: require engine-verified mode and concrete key parameters.
        if asset.cryptographic_mode == CryptographicMode.UNKNOWN:
            return None
        if asset.parameter_set is None and asset.curve_name is None and asset.key_size_bits is None:
            return None

        pk_oid = asset.oid_or_iana_id
        if pk_oid is not None and norm == pk_oid and asset.parameter_set is None:
            return None

        pk_primitive: CycloneDxAlgorithmPrimitive = _ROLE_TO_CDX_PRIMITIVE.get(
            asset.primitive_role, "unknown"
        )
        pk_param = asset.parameter_set or norm
        return (
            norm,
            pk_oid,
            pk_primitive,
            pk_param,
            asset.curve_name,
        )

    @staticmethod
    def _build_protocol_cipher_suites(
        asset: DiscoveredAssetCreate | DiscoveredAsset,
        *,
        bom_ref: str,
        ref_lookup: dict[str, str],
        cipher_alg_refs: Sequence[str],
    ) -> list[CycloneDxCipherSuite] | None:
        raw_suites = asset.evidence_metadata.get("cipher_suites")
        if isinstance(raw_suites, list) and raw_suites:
            built: list[CycloneDxCipherSuite] = []
            single_suite = len(raw_suites) == 1
            for suite_item in raw_suites:
                if not isinstance(suite_item, dict):
                    continue
                suite_name = _opt_str_value(suite_item.get("name"), 128)
                mapped_algs: list[str] = []
                raw_algs = suite_item.get("algorithms")
                if isinstance(raw_algs, list):
                    for raw_alg_ref in raw_algs:
                        if isinstance(raw_alg_ref, str) and raw_alg_ref.strip():
                            mapped = ref_lookup.get(raw_alg_ref.strip())
                            if (
                                mapped is not None
                                and mapped != bom_ref
                                and mapped not in mapped_algs
                            ):
                                mapped_algs.append(mapped)
                if not mapped_algs and single_suite and cipher_alg_refs:
                    mapped_algs = sorted(set(cipher_alg_refs))
                suite_ids = _opt_str_list(suite_item.get("identifiers"), max_len=128)
                if suite_name is not None or mapped_algs or suite_ids:
                    built.append(
                        CycloneDxCipherSuite(
                            name=suite_name,
                            algorithms=sorted(set(mapped_algs)) if mapped_algs else None,
                            identifiers=suite_ids,
                        )
                    )
            if built:
                return built

        if asset.cipher_suite is None:
            return None

        linked_algs = list(cipher_alg_refs)
        explicit_cipher_algs = asset.evidence_metadata.get("cipher_algorithm_refs")
        if isinstance(explicit_cipher_algs, list):
            for raw_ref in explicit_cipher_algs:
                if isinstance(raw_ref, str) and raw_ref.strip():
                    mapped = ref_lookup.get(raw_ref.strip())
                    if mapped is not None and mapped != bom_ref and mapped not in linked_algs:
                        linked_algs.append(mapped)
        return [
            CycloneDxCipherSuite(
                name=asset.cipher_suite,
                algorithms=sorted(set(linked_algs)) if linked_algs else None,
            )
        ]

    @classmethod
    def _prepare_document_context(
        cls,
        assets: Sequence[DiscoveredAssetCreate | DiscoveredAsset],
        *,
        used_refs: set[str],
    ) -> dict[str, Any]:
        workload_descriptors: dict[str, dict[str, Any]] = {}
        metadata_component_raw: dict[str, Any] | None = None
        metadata_properties: list[Any] = []
        services_raw: list[dict[str, Any]] = []
        service_deps_raw: list[dict[str, Any]] = []

        def _ingest_workloads(raw_workloads: Any) -> None:
            if not isinstance(raw_workloads, list):
                return
            for item in raw_workloads:
                if not isinstance(item, dict) or item.get("is_metadata_root"):
                    continue
                raw_ref = _opt_str_value(item.get("bom_ref"), 128)
                raw_type = _opt_str_value(item.get("type"), 64)
                raw_name = _opt_str_value(item.get("name"), 256)
                if raw_ref is None or raw_type not in _WORKLOAD_TYPES or raw_name is None:
                    continue
                existing = workload_descriptors.get(raw_ref)
                if existing is None:
                    raw_props = item.get("properties")
                    workload_descriptors[raw_ref] = {
                        "bom_ref": raw_ref,
                        "type": raw_type,
                        "name": raw_name,
                        "version": _opt_str_value(item.get("version"), 64),
                        "group": _opt_str_value(item.get("group"), 256),
                        "purl": _opt_str_value(item.get("purl"), 512),
                        "cpe": _opt_str_value(item.get("cpe"), 512),
                        "description": _opt_str_value(item.get("description"), 512),
                        "parent_ref": _opt_str_value(item.get("parent_ref"), 128),
                        "properties": (
                            list(raw_props)
                            if isinstance(raw_props, list)
                            else (dict(raw_props) if isinstance(raw_props, dict) else [])
                        ),
                        "depends_on": list(
                            _opt_str_list(item.get("depends_on"), max_len=128) or []
                        ),
                        "provides": list(_opt_str_list(item.get("provides"), max_len=128) or []),
                    }
                else:
                    for field_key in ("depends_on", "provides"):
                        extra = _opt_str_list(item.get(field_key), max_len=128) or []
                        seen_refs = set(existing[field_key])
                        for ref_val in extra:
                            if ref_val not in seen_refs:
                                seen_refs.add(ref_val)
                                existing[field_key].append(ref_val)

        for asset in assets:
            doc_ctx = getattr(asset, "cbom_document_context", None)
            if isinstance(doc_ctx, dict):
                if metadata_component_raw is None and isinstance(
                    doc_ctx.get("metadata_component"), dict
                ):
                    metadata_component_raw = dict(doc_ctx["metadata_component"])
                if not metadata_properties and isinstance(doc_ctx.get("metadata_properties"), list):
                    metadata_properties = list(doc_ctx["metadata_properties"])
                if not services_raw and isinstance(doc_ctx.get("services"), list):
                    services_raw = [dict(s) for s in doc_ctx["services"] if isinstance(s, dict)]
                if not service_deps_raw and isinstance(doc_ctx.get("service_dependencies"), list):
                    service_deps_raw = [
                        dict(d) for d in doc_ctx["service_dependencies"] if isinstance(d, dict)
                    ]
                _ingest_workloads(doc_ctx.get("workload_components"))

            meta = asset.evidence_metadata
            if metadata_component_raw is None and isinstance(
                meta.get("document_metadata_component"), dict
            ):
                metadata_component_raw = dict(meta["document_metadata_component"])
            if not metadata_properties and isinstance(
                meta.get("document_metadata_properties"), list
            ):
                metadata_properties = list(meta["document_metadata_properties"])
            if not services_raw and isinstance(meta.get("document_services"), list):
                services_raw = [dict(s) for s in meta["document_services"] if isinstance(s, dict)]
            if not service_deps_raw and isinstance(meta.get("document_service_dependencies"), list):
                service_deps_raw = [
                    dict(d) for d in meta["document_service_dependencies"] if isinstance(d, dict)
                ]
            _ingest_workloads(meta.get("workload_components"))

        doc_ref_lookup: dict[str, str] = {}

        def _allocate_ref(orig_ref: str, *, prefix: str) -> str:
            if orig_ref in doc_ref_lookup:
                return doc_ref_lookup[orig_ref]
            candidate = orig_ref
            if candidate in used_refs:
                digest = hashlib.sha256(orig_ref.encode("utf-8")).hexdigest()[:20]
                candidate = f"{prefix}-{digest}"[:128]
                suffix = 1
                while candidate in used_refs:
                    candidate = f"{prefix}-{digest[:12]}-{suffix}"
                    suffix += 1
            used_refs.add(candidate)
            doc_ref_lookup[orig_ref] = candidate
            return candidate

        def _reserve_meta_tree(node: dict[str, Any]) -> None:
            raw_ref = _opt_str_value(node.get("bom_ref") or node.get("bom-ref"), 128)
            if raw_ref is not None:
                _allocate_ref(raw_ref, prefix="qshield-root")
                workload_descriptors.pop(raw_ref, None)
            children = node.get("components")
            if isinstance(children, list):
                for child in children:
                    if isinstance(child, dict):
                        _reserve_meta_tree(child)

        if metadata_component_raw is not None:
            _reserve_meta_tree(metadata_component_raw)

        for orig_ref in sorted(workload_descriptors):
            _allocate_ref(orig_ref, prefix="qshield-workload")

        def _reserve_service_tree(svc: dict[str, Any]) -> None:
            raw_ref = _opt_str_value(svc.get("bom-ref") or svc.get("bom_ref"), 128)
            if raw_ref is not None:
                _allocate_ref(raw_ref, prefix="qshield-service")
            nested = svc.get("services")
            if isinstance(nested, list):
                for item in nested:
                    if isinstance(item, dict):
                        _reserve_service_tree(item)

        for svc in services_raw:
            _reserve_service_tree(svc)

        return {
            "workload_descriptors": workload_descriptors,
            "metadata_component_raw": metadata_component_raw,
            "metadata_properties": metadata_properties,
            "services_raw": services_raw,
            "service_deps_raw": service_deps_raw,
            "doc_ref_lookup": doc_ref_lookup,
        }

    @classmethod
    def _build_workload_components_from_context(
        cls,
        *,
        doc_ctx: dict[str, Any],
        full_ref_lookup: dict[str, str],
        edge_acc: dict[str, tuple[set[str], set[str]]],
    ) -> list[CycloneDxComponent]:
        descriptors: dict[str, dict[str, Any]] = doc_ctx["workload_descriptors"]
        if not descriptors:
            return []

        children_by_parent: dict[str, list[str]] = {}
        root_refs: list[str] = []
        for orig_ref, entry in descriptors.items():
            parent_ref = entry.get("parent_ref")
            if isinstance(parent_ref, str) and parent_ref in descriptors and parent_ref != orig_ref:
                children_by_parent.setdefault(parent_ref, []).append(orig_ref)
            else:
                root_refs.append(orig_ref)

        def _build_wl_node(orig_ref: str, *, visiting: set[str]) -> CycloneDxComponent:
            entry = descriptors[orig_ref]
            assigned_ref = full_ref_lookup[orig_ref]
            wl_props: list[CycloneDxProperty] = []
            _append_external_properties(wl_props, entry.get("properties"))

            child_nodes: list[CycloneDxComponent] = []
            if orig_ref not in visiting:
                next_visiting = visiting | {orig_ref}
                for child_ref in sorted(
                    children_by_parent.get(orig_ref, []),
                    key=lambda r: (descriptors[r]["type"], descriptors[r]["name"], r),
                ):
                    child_nodes.append(_build_wl_node(child_ref, visiting=next_visiting))

            comp_type: CycloneDxComponentType = entry["type"]
            return CycloneDxComponent(
                **{"bom-ref": assigned_ref},
                type=comp_type,
                name=entry["name"],
                version=entry.get("version"),
                group=entry.get("group"),
                purl=entry.get("purl"),
                cpe=entry.get("cpe"),
                description=entry.get("description"),
                properties=wl_props,
                components=child_nodes,
            )

        wl_components = [
            _build_wl_node(orig_ref, visiting=set())
            for orig_ref in sorted(
                root_refs,
                key=lambda r: (descriptors[r]["type"], descriptors[r]["name"], r),
            )
        ]

        for orig_ref in sorted(descriptors, key=lambda r: full_ref_lookup[r]):
            assigned_ref = full_ref_lookup[orig_ref]
            cls._record_mapped_edges(
                source_ref=assigned_ref,
                raw_depends_on=descriptors[orig_ref].get("depends_on"),
                raw_provides=descriptors[orig_ref].get("provides"),
                full_ref_lookup=full_ref_lookup,
                edge_acc=edge_acc,
            )
        return wl_components

    @classmethod
    def _build_metadata_component_from_context(
        cls,
        *,
        doc_ctx: dict[str, Any],
        full_ref_lookup: dict[str, str],
        edge_acc: dict[str, tuple[set[str], set[str]]],
    ) -> CycloneDxComponent | None:
        raw = doc_ctx.get("metadata_component_raw")
        if not isinstance(raw, dict):
            return None

        def _convert_node(node: dict[str, Any]) -> CycloneDxComponent | None:
            raw_type = _opt_str_value(node.get("type"), 64)
            raw_name = _opt_str_value(node.get("name"), 256)
            if raw_type not in _WORKLOAD_TYPES or raw_name is None:
                return None
            raw_ref = _opt_str_value(node.get("bom_ref") or node.get("bom-ref"), 128)
            assigned_ref = full_ref_lookup.get(raw_ref) if raw_ref is not None else None

            if assigned_ref is not None:
                cls._record_mapped_edges(
                    source_ref=assigned_ref,
                    raw_depends_on=node.get("depends_on"),
                    raw_provides=node.get("provides"),
                    full_ref_lookup=full_ref_lookup,
                    edge_acc=edge_acc,
                )

            node_props: list[CycloneDxProperty] = []
            _append_external_properties(node_props, node.get("properties"))

            child_components: list[CycloneDxComponent] = []
            raw_children = node.get("components")
            if isinstance(raw_children, list):
                for child in raw_children:
                    if isinstance(child, dict):
                        built_child = _convert_node(child)
                        if built_child is not None:
                            child_components.append(built_child)

            comp_type = cast(CycloneDxComponentType, raw_type)
            return CycloneDxComponent(
                **({"bom-ref": assigned_ref} if assigned_ref is not None else {}),
                type=comp_type,
                name=raw_name,
                version=_opt_str_value(node.get("version"), 64),
                group=_opt_str_value(node.get("group"), 256),
                purl=_opt_str_value(node.get("purl"), 512),
                cpe=_opt_str_value(node.get("cpe"), 512),
                description=_opt_str_value(node.get("description"), 512),
                properties=node_props,
                components=child_components,
            )

        return _convert_node(raw)

    @classmethod
    def _build_services_from_context(
        cls,
        *,
        doc_ctx: dict[str, Any],
        full_ref_lookup: dict[str, str],
        edge_acc: dict[str, tuple[set[str], set[str]]],
    ) -> list[dict[str, Any]] | None:
        services_raw: list[dict[str, Any]] = doc_ctx.get("services_raw") or []
        if not services_raw:
            return None

        def _convert_service(svc: dict[str, Any]) -> dict[str, Any]:
            cleaned: dict[str, Any] = {}
            raw_ref = _opt_str_value(svc.get("bom-ref") or svc.get("bom_ref"), 128)
            if raw_ref is not None:
                cleaned["bom-ref"] = full_ref_lookup.get(raw_ref, raw_ref)
            for key, value in svc.items():
                if key in {"bom-ref", "bom_ref"}:
                    continue
                if key == "properties":
                    props: list[CycloneDxProperty] = []
                    _append_external_properties(props, value)
                    if props:
                        cleaned["properties"] = [
                            p.model_dump(by_alias=True, exclude_none=True) for p in props
                        ]
                elif key == "services" and isinstance(value, list):
                    nested_list = [
                        _convert_service(item) for item in value if isinstance(item, dict)
                    ]
                    if nested_list:
                        cleaned["services"] = nested_list
                else:
                    cleaned[key] = value
            return cleaned

        built_services = [_convert_service(svc) for svc in services_raw]

        for dep_entry in doc_ctx.get("service_deps_raw") or []:
            raw_src = _opt_str_value(dep_entry.get("ref"), 128)
            if raw_src is None:
                continue
            mapped_src = full_ref_lookup.get(raw_src)
            if mapped_src is None:
                continue
            cls._record_mapped_edges(
                source_ref=mapped_src,
                raw_depends_on=dep_entry.get("depends_on"),
                raw_provides=dep_entry.get("provides"),
                full_ref_lookup=full_ref_lookup,
                edge_acc=edge_acc,
            )

        return built_services or None

    @staticmethod
    def _record_mapped_edges(
        *,
        source_ref: str,
        raw_depends_on: Any,
        raw_provides: Any,
        full_ref_lookup: dict[str, str],
        edge_acc: dict[str, tuple[set[str], set[str]]],
    ) -> None:
        mapped_deps: set[str] = set()
        if isinstance(raw_depends_on, list):
            for target_ref in raw_depends_on:
                if isinstance(target_ref, str) and target_ref.strip():
                    mapped = full_ref_lookup.get(target_ref.strip())
                    if mapped is not None and mapped != source_ref:
                        mapped_deps.add(mapped)
        mapped_provs: set[str] = set()
        if isinstance(raw_provides, list):
            for prov_ref in raw_provides:
                if isinstance(prov_ref, str) and prov_ref.strip():
                    mapped = full_ref_lookup.get(prov_ref.strip())
                    if mapped is not None and mapped != source_ref:
                        mapped_provs.add(mapped)
        if mapped_deps or mapped_provs:
            deps_set, provs_set = edge_acc.setdefault(source_ref, (set(), set()))
            deps_set.update(mapped_deps)
            provs_set.update(mapped_provs)

    @staticmethod
    def _build_qshield_properties(
        asset: DiscoveredAssetCreate | DiscoveredAsset,
    ) -> list[CycloneDxProperty]:
        pairs: list[tuple[str, str | None]] = [
            ("qshield:asset_type", asset.asset_type.value),
            ("qshield:source_type", asset.source_type),
            (
                "qshield:original_source_type",
                _opt_meta_str(asset.evidence_metadata, "original_source_type"),
            ),
            (
                "qshield:parent_component_ref",
                _opt_meta_str(asset.evidence_metadata, "parent_component_ref"),
            ),
            ("qshield:raw_algorithm_name", asset.raw_algorithm_name),
            ("qshield:is_inferred", "true" if asset.is_inferred else "false"),
            (
                "qshield:inference_basis",
                asset.inference_basis if asset.is_inferred else None,
            ),
            ("qshield:usage_context", _opt_meta_str(asset.evidence_metadata, "usage_context")),
            ("qshield:parameter_set", asset.parameter_set),
            ("qshield:curve_name", asset.curve_name),
            ("qshield:signature_scheme", asset.signature_scheme),
            ("qshield:signature_oid", asset.signature_oid),
            ("qshield:spki_oid", _opt_meta_str(asset.evidence_metadata, "spki_oid")),
            (
                "qshield:signature_scheme_name",
                _opt_meta_str(asset.evidence_metadata, "signature_scheme_name"),
            ),
            (
                "qshield:signature_digest",
                _opt_meta_str(asset.evidence_metadata, "signature_digest"),
            ),
            ("qshield:directive", _opt_meta_str(asset.evidence_metadata, "directive")),
            ("qshield:tls_version", asset.tls_version),
            ("qshield:cipher_suite", asset.cipher_suite),
            ("qshield:protocol_type", _opt_meta_str(asset.evidence_metadata, "protocol_type")),
            ("qshield:provider_name", asset.provider_name),
            ("qshield:provider_version", asset.provider_version),
            ("qshield:package_ecosystem", asset.package_ecosystem),
            ("qshield:cert_serial_number", asset.cert_serial_number),
            ("qshield:cert_sha256_fingerprint", asset.cert_sha256_fingerprint),
            (
                "qshield:key_size_bits",
                str(asset.key_size_bits) if asset.key_size_bits is not None else None,
            ),
            ("qshield:readiness", asset.readiness.value),
            ("qshield:severity", asset.severity.value),
            ("qshield:cryptographic_mode", asset.cryptographic_mode.value),
        ]
        if asset.asset_type == CryptoAssetType.PUBLIC_KEY:
            pairs.extend(
                [
                    ("qshield:cert_subject", asset.cert_subject),
                    ("qshield:cert_issuer", asset.cert_issuer),
                    (
                        "qshield:cert_not_before",
                        asset.cert_not_before.astimezone(UTC).isoformat()
                        if asset.cert_not_before is not None
                        else None,
                    ),
                    (
                        "qshield:cert_not_after",
                        asset.cert_not_after.astimezone(UTC).isoformat()
                        if asset.cert_not_after is not None
                        else None,
                    ),
                ]
            )
        props = [
            CycloneDxProperty(name=key, value=val[:512])
            for key, val in pairs
            if val is not None and val.strip()
        ]
        _append_external_properties(props, asset.evidence_metadata.get("imported_properties"))
        return props


def _append_external_properties(props: list[CycloneDxProperty], raw_ext: Any) -> None:
    """Append external CycloneDX properties with duplicates, absent values, and empty values."""
    if isinstance(raw_ext, list):
        for entry in raw_ext:
            if not isinstance(entry, dict):
                continue
            ext_name = entry.get("name")
            if not isinstance(ext_name, str) or not ext_name.strip():
                continue
            if ext_name.strip().startswith(_QSHIELD_RESERVED_EXPORT_PROP_PREFIX):
                continue
            has_value = "value" in entry and entry["value"] is not None
            ext_val = entry.get("value") if has_value else None
            if ext_val is not None and not isinstance(ext_val, str):
                continue
            props.append(_make_cyclonedx_property(ext_name, ext_val))
    elif isinstance(raw_ext, dict):
        for ext_name, ext_val in sorted(raw_ext.items()):
            if (
                isinstance(ext_name, str)
                and ext_name.strip()
                and not ext_name.strip().startswith(_QSHIELD_RESERVED_EXPORT_PROP_PREFIX)
                and (ext_val is None or isinstance(ext_val, str))
            ):
                props.append(_make_cyclonedx_property(ext_name, ext_val))


def _make_cyclonedx_property(name: str, value: str | None = None) -> CycloneDxProperty:
    clean_name = validate_identifier(
        name, field_name="property.name", max_length=MAX_EVIDENCE_KEY_LENGTH
    )
    if value is not None:
        if len(value) > MAX_EVIDENCE_STRING_LENGTH:
            raise ValidationDomainError(
                f"CBOM property value exceeds maximum length ({MAX_EVIDENCE_STRING_LENGTH})."
            )
        ensure_no_secret_patterns(value, field_label="property.value")
    return CycloneDxProperty(name=clean_name, value=value)


def _opt_str_value(value: Any, max_len: int) -> str | None:
    if isinstance(value, str):
        cleaned = value.strip()
        if cleaned:
            return cleaned[:max_len]
    return None


def _opt_str_list(value: Any, *, max_len: int = 64) -> list[str] | None:
    if not isinstance(value, list):
        return None
    items: list[str] = []
    for raw in value:
        if isinstance(raw, str) and raw.strip():
            cleaned = raw.strip()[:max_len]
            if cleaned not in items:
                items.append(cleaned)
    return items or None


def _opt_meta_str(metadata: dict[str, Any], key: str) -> str | None:
    raw = metadata.get(key)
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    return None


def _sort_key(asset: DiscoveredAssetCreate | DiscoveredAsset) -> tuple[Any, ...]:
    effective_source_type = (
        _opt_meta_str(asset.evidence_metadata, "original_source_type") or asset.source_type
    )
    return (
        asset.asset_type.value,
        effective_source_type,
        asset.source_location,
        asset.normalized_algorithm,
        asset.raw_algorithm_name,
        asset.oid_or_iana_id or "",
        asset.key_size_bits or 0,
        asset.cert_sha256_fingerprint or "",
        asset.package_name or "",
        asset.package_version or "",
        asset.is_inferred,
        asset.inference_basis or "",
    )


def validate_cyclonedx_cbom(
    document: dict[str, Any],
    *,
    max_depth: int = MAX_CBOM_DOCUMENT_DEPTH,
    max_items: int = MAX_CBOM_COLLECTION_ITEMS,
    max_total_nodes: int = MAX_CBOM_TOTAL_NODES,
) -> dict[str, Any]:
    """Validate CycloneDX 1.6 official schema, graph integrity, and secret/key hygiene."""
    if max_depth < 1 or max_depth > MAX_CBOM_DOCUMENT_DEPTH:
        raise ValidationDomainError(f"max_depth must be between 1 and {MAX_CBOM_DOCUMENT_DEPTH}.")
    if max_items < 1 or max_items > MAX_CBOM_COLLECTION_ITEMS:
        raise ValidationDomainError(f"max_items must be between 1 and {MAX_CBOM_COLLECTION_ITEMS}.")
    if max_total_nodes < 1 or max_total_nodes > MAX_CBOM_TOTAL_NODES:
        raise ValidationDomainError(
            f"max_total_nodes must be between 1 and {MAX_CBOM_TOTAL_NODES}."
        )
    reject_forbidden_crypto_material(document, max_depth=max_depth)
    sanitized = sanitize_evidence_metadata(
        document,
        field_label="cbom_document",
        max_depth=max_depth,
        max_items=max_items,
        max_total_nodes=max_total_nodes,
    )
    serialized = json.dumps(sanitized, sort_keys=True)
    ensure_no_private_key_material(serialized, source_label="cbom_document")

    official_validator = get_cyclonedx_16_validator()
    schema_errors = list(official_validator.iter_errors(sanitized))
    if schema_errors:
        formatted = "; ".join(_format_schema_error(err) for err in schema_errors[:5])
        raise ValidationDomainError(f"CycloneDX 1.6 schema validation failed: {formatted}")

    try:
        validated = CycloneDxCbomDocument.model_validate(sanitized)
    except ValidationError as exc:
        messages = "; ".join(str(err.get("msg", "validation error")) for err in exc.errors()[:5])
        raise ValidationDomainError(f"Invalid CycloneDX 1.6 CBOM document: {messages}") from exc
    return validated.model_dump(by_alias=True, exclude_none=True)


def _format_schema_error(err: Any) -> str:
    path_parts = [str(part) for part in err.absolute_path]
    path = ".".join(path_parts) if path_parts else "root"
    return f"at '{path}': {err.validator} constraint violated"
