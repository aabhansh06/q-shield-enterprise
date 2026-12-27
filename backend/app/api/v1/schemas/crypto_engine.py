"""API v1 request and response schemas for the Crypto Engine endpoints."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.modules.crypto_engine import (
    AlgorithmAssessmentRequest,
    AlgorithmSpec,
    AssessmentPolicy,
    PersistedAssessmentPolicy,
    PersistedCryptoAssessment,
)


class CreateCryptoAssessmentRequest(AlgorithmAssessmentRequest):
    """HTTP payload for evaluating and persisting a cryptographic assessment.

    Inherits all validated primitive fields from ``AlgorithmAssessmentRequest``
    and forbids untrusted tenant or actor override fields.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    policy_id: UUID | None = Field(
        default=None,
        description="Optional tenant-owned policy ID; defaults to baseline policy when omitted.",
    )
    evidence_metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Non-secret supporting evidence metadata (private keys/tokens rejected).",
    )

    def to_assessment_request(self) -> AlgorithmAssessmentRequest:
        """Convert to the core domain AlgorithmAssessmentRequest contract."""
        return AlgorithmAssessmentRequest(
            algorithm_name=self.algorithm_name,
            key_size_bits=self.key_size_bits,
            usage_context=self.usage_context,
            primitive_role=self.primitive_role,
            cryptographic_mode=self.cryptographic_mode,
            parameter_set=self.parameter_set,
            oid_or_iana_id=self.oid_or_iana_id,
            curve_name=self.curve_name,
            signature_scheme=self.signature_scheme,
            provider_name=self.provider_name,
            provider_version=self.provider_version,
        )


class CreateAssessmentPolicyRequest(BaseModel):
    """HTTP payload for creating a versioned tenant assessment policy."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    policy: AssessmentPolicy
    activate: bool = Field(
        default=True,
        description="Activate this policy version for the tenant/policy_name.",
    )


class AssessmentListResponse(BaseModel):
    """Paginated tenant-scoped list of persisted cryptographic assessments."""

    model_config = ConfigDict(frozen=True)

    items: list[PersistedCryptoAssessment]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class PolicyListResponse(BaseModel):
    """Paginated tenant-scoped list of persisted assessment policy versions."""

    model_config = ConfigDict(frozen=True)

    items: list[PersistedAssessmentPolicy]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class AlgorithmCatalogResponse(BaseModel):
    """Supported cryptographic algorithm catalog entries."""

    model_config = ConfigDict(frozen=True)

    items: list[AlgorithmSpec]
    total: int = Field(ge=0)
