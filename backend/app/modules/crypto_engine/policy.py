"""Declarative assessment policies separated from factual algorithm metadata."""

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.domain.types import QuantumReadinessStatus, RiskSeverity


class AssessmentPolicy(BaseModel):
    """Configurable, versioned policy governing PQC risk classification."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    policy_version: str = Field(default="1.0.0", min_length=1, max_length=64)
    policy_name: str = Field(default="nist-pqc-baseline", min_length=1, max_length=128)

    @field_validator("policy_version", "policy_name")
    @classmethod
    def _validate_non_blank_identifier(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or any(ch in value for ch in ("\r", "\n", "\x00")):
            raise ValueError("Policy identifier must be non-empty and free of control chars.")
        return cleaned

    post_quantum_readiness: QuantumReadinessStatus = QuantumReadinessStatus.QUANTUM_SAFE
    post_quantum_severity: RiskSeverity = RiskSeverity.INFO

    hybrid_readiness: QuantumReadinessStatus = QuantumReadinessStatus.HYBRID
    hybrid_severity: RiskSeverity = RiskSeverity.LOW

    classical_asymmetric_readiness: QuantumReadinessStatus = (
        QuantumReadinessStatus.QUANTUM_VULNERABLE
    )
    classical_asymmetric_severity: RiskSeverity = RiskSeverity.HIGH

    symmetric_aead_standalone_readiness: QuantumReadinessStatus = QuantumReadinessStatus.UNKNOWN
    symmetric_aead_standalone_severity: RiskSeverity = RiskSeverity.INFO

    unknown_readiness: QuantumReadinessStatus = QuantumReadinessStatus.UNKNOWN
    unknown_severity: RiskSeverity = RiskSeverity.MEDIUM
    conflict_severity: RiskSeverity = RiskSeverity.HIGH

    x25519_replacement: str = Field(default="X25519MLKEM768", min_length=1, max_length=256)
    classical_signature_replacement: str = Field(default="ML-DSA-65", min_length=1, max_length=256)
    classical_key_transport_replacement: str = Field(
        default="ML-KEM-768", min_length=1, max_length=256
    )
    classical_rsa_generic_replacement: str = Field(
        default="ML-KEM-768 (key establishment) or ML-DSA-65 (signatures)",
        min_length=1,
        max_length=256,
    )

    kem_bulk_encryption_contexts: frozenset[str] = Field(
        default=frozenset({"bulk_encryption", "symmetric_encryption", "aead", "data_at_rest"}),
        max_length=64,
    )
    key_establishment_contexts: frozenset[str] = Field(
        default=frozenset(
            {
                "key_establishment",
                "key_exchange",
                "key_agreement",
                "tls_key_exchange",
                "kem",
                "key_wrapping",
            }
        ),
        max_length=64,
    )
    asymmetric_encryption_contexts: frozenset[str] = Field(
        default=frozenset({"key_transport", "asymmetric_encryption", "rsa_encryption"}),
        max_length=64,
    )
    signature_contexts: frozenset[str] = Field(
        default=frozenset(
            {
                "digital_signature",
                "artifact_signing",
                "certificate_signature",
                "root_ca_signature",
                "code_signing",
            }
        ),
        max_length=64,
    )

    @field_validator(
        "x25519_replacement",
        "classical_signature_replacement",
        "classical_key_transport_replacement",
        "classical_rsa_generic_replacement",
    )
    @classmethod
    def _validate_replacement_text(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned or any(ch in value for ch in ("\r", "\n", "\x00")):
            raise ValueError("Policy replacement text must be non-empty without control chars.")
        return cleaned

    @field_validator(
        "kem_bulk_encryption_contexts",
        "key_establishment_contexts",
        "asymmetric_encryption_contexts",
        "signature_contexts",
    )
    @classmethod
    def _validate_context_sets(cls, value: frozenset[str]) -> frozenset[str]:
        if len(value) > 64:
            raise ValueError("Policy usage context set must contain at most 64 entries.")
        for item in value:
            cleaned = item.strip()
            if not cleaned or len(cleaned) > 64 or any(ch in item for ch in ("\r", "\n", "\x00")):
                raise ValueError(
                    "Each policy usage context must be 1..64 chars without control chars."
                )
        return value


DEFAULT_ASSESSMENT_POLICY = AssessmentPolicy()
