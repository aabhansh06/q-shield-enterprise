"""Integration tests for the CryptoEnginePort service boundary."""

import pytest

from app.domain.types import (
    CryptographicMode,
    PrimitiveRole,
    QuantumReadinessStatus,
    RiskSeverity,
)
from app.modules.crypto_engine import (
    AlgorithmAssessmentRequest,
    CryptoEnginePort,
    CryptoEngineService,
)

pytestmark = pytest.mark.integration


def test_crypto_engine_service_satisfies_port_and_preserves_evidence() -> None:
    port: CryptoEnginePort = CryptoEngineService()

    results = [
        port.assess_algorithm(
            AlgorithmAssessmentRequest(
                algorithm_name="ML-KEM",
                parameter_set="768",
                usage_context="key_establishment",
                provider_name="oqs-provider",
                provider_version="0.7.0",
            )
        ),
        port.assess_algorithm(
            AlgorithmAssessmentRequest(
                algorithm_name="ML-DSA",
                parameter_set="ML-DSA-87",
                usage_context="artifact_signing",
                provider_name="oqs-provider",
                provider_version="0.7.0",
            )
        ),
        port.assess_algorithm(
            AlgorithmAssessmentRequest(
                algorithm_name="SLH-DSA",
                parameter_set="SHAKE-128s",
                usage_context="root_ca_signature",
            )
        ),
        port.assess_algorithm(
            AlgorithmAssessmentRequest(
                algorithm_name="X25519MLKEM768",
                usage_context="tls_key_exchange",
                provider_name="OpenSSL",
                provider_version="3.5.0",
            )
        ),
        port.assess_algorithm(
            AlgorithmAssessmentRequest(
                algorithm_name="AES-256-GCM",
                key_size_bits=256,
                usage_context="bulk_encryption",
            )
        ),
    ]

    assert results[0].normalized_algorithm == "ML-KEM-768"
    assert results[0].readiness == QuantumReadinessStatus.QUANTUM_SAFE
    assert results[0].primitive_role == PrimitiveRole.KEM
    assert results[0].provider_name == "oqs-provider"

    assert results[1].normalized_algorithm == "ML-DSA-87"
    assert results[1].primitive_role == PrimitiveRole.DIGITAL_SIGNATURE

    assert results[2].normalized_algorithm == "SLH-DSA-SHAKE-128s"
    assert results[2].oid_or_iana_id == "2.16.840.1.101.3.4.3.26"

    assert results[3].cryptographic_mode == CryptographicMode.HYBRID
    assert results[3].readiness == QuantumReadinessStatus.HYBRID

    assert results[4].cryptographic_mode == CryptographicMode.CLASSICAL
    assert results[4].readiness == QuantumReadinessStatus.UNKNOWN
    assert results[4].severity == RiskSeverity.INFO
