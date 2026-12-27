"""Immutable shared-kernel identifiers and domain classifications."""

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class ModuleName(StrEnum):
    """Canonical bounded contexts within the Q-Shield modular monolith."""

    DISCOVERY = "discovery"
    CRYPTO_ENGINE = "crypto_engine"
    RISK_ENGINE = "risk_engine"
    MIGRATION_ENGINE = "migration_engine"
    REPORTING = "reporting"
    VAULT = "vault"
    COMMUNICATIONS = "communications"
    ADMINISTRATION = "administration"
    TLS_LAB = "tls_lab"
    VALIDATION = "validation"
    AUDIT = "audit"


class RiskSeverity(StrEnum):
    """Standardized risk severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class QuantumReadinessStatus(StrEnum):
    """Quantum-safety classification states."""

    QUANTUM_SAFE = "quantum_safe"
    HYBRID = "hybrid"
    QUANTUM_VULNERABLE = "quantum_vulnerable"
    UNKNOWN = "unknown"


class CryptographicMode(StrEnum):
    """Explicit classification of classical, hybrid, or post-quantum mode."""

    CLASSICAL = "classical"
    HYBRID = "hybrid"
    POST_QUANTUM = "post_quantum"
    UNKNOWN = "unknown"


class PrimitiveRole(StrEnum):
    """Functional role of a cryptographic primitive."""

    KEM = "kem"
    KEY_AGREEMENT = "key_agreement"
    HYBRID_KEY_AGREEMENT = "hybrid_key_agreement"
    KEY_TRANSPORT = "key_transport"
    ASYMMETRIC_ENCRYPTION = "asymmetric_encryption"
    DIGITAL_SIGNATURE = "digital_signature"
    SYMMETRIC_AEAD = "symmetric_aead"
    KDF = "kdf"
    HASH = "hash"
    OTHER = "other"


class CorrelationContext(BaseModel):
    """Cross-module tracing and actor attribution metadata."""

    model_config = ConfigDict(frozen=True)

    request_id: str = Field(min_length=1, max_length=64)
    actor_id: str | None = Field(default=None, max_length=128)
    tenant_id: str | None = Field(default=None, max_length=128)
