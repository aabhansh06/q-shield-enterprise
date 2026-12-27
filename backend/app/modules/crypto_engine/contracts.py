"""Public contracts for the Cryptographic Engine module."""

from datetime import datetime
from typing import Any, Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.domain.types import (
    CryptographicMode,
    PrimitiveRole,
    QuantumReadinessStatus,
    RiskSeverity,
)


def _validate_optional_identifier(value: str | None) -> str | None:
    if value is None:
        return None
    if not value.strip() or any(ch in value for ch in ("\r", "\n", "\x00")):
        raise ValueError("Identifier must be non-empty and must not contain control characters.")
    return value


class AlgorithmAssessmentRequest(BaseModel):
    """Input describing an observed cryptographic primitive for classification."""

    model_config = ConfigDict(frozen=True)

    algorithm_name: str = Field(min_length=1, max_length=128)
    key_size_bits: int | None = Field(default=None, ge=1)
    usage_context: str = Field(min_length=1, max_length=64)
    primitive_role: PrimitiveRole | None = None
    cryptographic_mode: CryptographicMode | None = None
    parameter_set: str | None = Field(default=None, min_length=1, max_length=64)
    oid_or_iana_id: str | None = Field(default=None, min_length=1, max_length=128)
    curve_name: str | None = Field(default=None, min_length=1, max_length=64)
    signature_scheme: str | None = Field(default=None, min_length=1, max_length=64)
    provider_name: str | None = Field(default=None, min_length=1, max_length=64)
    provider_version: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("parameter_set")
    @classmethod
    def _validate_parameter_set(cls, value: str | None) -> str | None:
        return _validate_optional_identifier(value)


class AlgorithmAssessmentResult(BaseModel):
    """Primitive-level classification output produced by the Cryptographic Engine.

    Note: ``readiness == QuantumReadinessStatus.QUANTUM_SAFE`` reflects the
    assessed primitive/parameter set only and never implies full-system or
    protocol readiness without end-to-end key-establishment, PKI, and
    interoperability validation.
    """

    model_config = ConfigDict(frozen=True)

    normalized_algorithm: str = Field(min_length=1, max_length=128)
    readiness: QuantumReadinessStatus
    severity: RiskSeverity
    recommended_replacement: str | None = Field(default=None, max_length=256)
    rationale: str
    primitive_role: PrimitiveRole = PrimitiveRole.OTHER
    cryptographic_mode: CryptographicMode = CryptographicMode.UNKNOWN
    parameter_set: str | None = Field(default=None, min_length=1, max_length=64)
    oid_or_iana_id: str | None = Field(default=None, min_length=1, max_length=128)
    curve_name: str | None = Field(default=None, min_length=1, max_length=64)
    curve_oid: str | None = Field(default=None, min_length=1, max_length=128)
    tls_named_group_id: str | None = Field(default=None, min_length=1, max_length=32)
    signature_scheme: str | None = Field(default=None, min_length=1, max_length=64)
    signature_oid: str | None = Field(default=None, min_length=1, max_length=128)
    provider_name: str | None = Field(default=None, min_length=1, max_length=64)
    provider_version: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("parameter_set", "tls_named_group_id")
    @classmethod
    def _validate_bounded_identifiers(cls, value: str | None) -> str | None:
        return _validate_optional_identifier(value)


class PersistedAssessmentPolicy(BaseModel):
    """Persisted declarative policy version metadata."""

    model_config = ConfigDict(frozen=True)

    policy_id: UUID
    tenant_id: str
    policy_name: str
    policy_version: str
    is_active: bool
    policy_config: dict[str, Any]
    created_by_actor_id: str | None = None
    created_at: datetime
    updated_at: datetime


class PersistedCryptoAssessment(BaseModel):
    """Persisted cryptographic assessment record with full metadata."""

    model_config = ConfigDict(frozen=True)

    assessment_id: UUID
    tenant_id: str
    policy_id: UUID | None = None
    algorithm_catalog_id: UUID | None = None
    request_id: str
    actor_id: str | None = None
    input_algorithm_name: str
    input_usage_context: str
    input_key_size_bits: int | None = None
    result: AlgorithmAssessmentResult
    evidence_metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime


class CryptoEnginePort(Protocol):
    """Public service boundary for cryptographic classification and PQC policy."""

    def assess_algorithm(
        self, request: AlgorithmAssessmentRequest
    ) -> AlgorithmAssessmentResult: ...
