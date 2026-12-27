"""Unit tests for crypto_engine and tls_lab module contracts."""

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.domain.types import (
    CryptographicMode,
    PrimitiveRole,
    QuantumReadinessStatus,
    RiskSeverity,
)
from app.modules.crypto_engine import (
    AlgorithmAssessmentRequest,
    AlgorithmAssessmentResult,
    AssessmentPolicy,
)
from app.modules.tls_lab import TlsHandshakeObservation, TlsProbeSpec

pytestmark = pytest.mark.unit


def test_crypto_engine_contracts_preserve_legacy_fields() -> None:
    req = AlgorithmAssessmentRequest(
        algorithm_name="RSA-2048",
        key_size_bits=2048,
        usage_context="tls_certificate",
    )
    assert req.primitive_role is None
    assert req.cryptographic_mode is None
    assert req.parameter_set is None
    assert req.oid_or_iana_id is None
    assert req.provider_name is None
    assert req.provider_version is None

    res = AlgorithmAssessmentResult(
        normalized_algorithm="RSA",
        readiness=QuantumReadinessStatus.QUANTUM_VULNERABLE,
        severity=RiskSeverity.HIGH,
        recommended_replacement="ML-DSA-65",
        rationale="Shor's algorithm breaks RSA.",
    )
    assert res.primitive_role == PrimitiveRole.OTHER
    assert res.cryptographic_mode == CryptographicMode.UNKNOWN


def test_crypto_engine_contracts_support_pqc_evidence_metadata() -> None:
    req = AlgorithmAssessmentRequest(
        algorithm_name="ML-KEM-768",
        key_size_bits=None,
        usage_context="key_establishment",
        primitive_role=PrimitiveRole.KEM,
        cryptographic_mode=CryptographicMode.POST_QUANTUM,
        parameter_set="ML-KEM-768",
        oid_or_iana_id="2.16.840.1.101.3.4.4.2",
        provider_name="oqs-provider",
        provider_version="0.7.0",
    )
    res = AlgorithmAssessmentResult(
        normalized_algorithm="ML-KEM-768",
        readiness=QuantumReadinessStatus.QUANTUM_SAFE,
        severity=RiskSeverity.INFO,
        recommended_replacement=None,
        rationale="FIPS 203 Category 3 KEM.",
        primitive_role=PrimitiveRole.KEM,
        cryptographic_mode=CryptographicMode.POST_QUANTUM,
        parameter_set="ML-KEM-768",
        oid_or_iana_id="2.16.840.1.101.3.4.4.2",
        provider_name="oqs-provider",
        provider_version="0.7.0",
    )
    assert req.primitive_role == PrimitiveRole.KEM
    assert res.cryptographic_mode == CryptographicMode.POST_QUANTUM
    assert res.oid_or_iana_id == "2.16.840.1.101.3.4.4.2"
    assert res.provider_name == "oqs-provider"

    with pytest.raises(ValidationError):
        res.parameter_set = "mutated"  # type: ignore[misc]


def test_tls_lab_contracts_preserve_legacy_fields_and_support_downgrade_evidence() -> None:
    legacy_spec = TlsProbeSpec(target_host="tls.example.com")
    assert legacy_spec.target_port == 443
    assert legacy_spec.expected_key_exchange_mode is None
    assert legacy_spec.offered_key_exchange_groups == ()

    legacy_obs = TlsHandshakeObservation(
        experiment_id=uuid4(),
        observed_at=datetime.now(UTC),
        target_host="tls.example.com",
        target_port=443,
        tls_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384",
        key_exchange_group="X25519",
        peer_verified=True,
    )
    assert legacy_obs.key_exchange_mode == CryptographicMode.UNKNOWN
    assert legacy_obs.downgrade_observed is False
    assert legacy_obs.certificate_signature_algorithm is None

    pqc_spec = TlsProbeSpec(
        target_host="tls.example.com",
        expected_key_exchange_mode=CryptographicMode.HYBRID,
        offered_key_exchange_groups=("X25519MLKEM768", "X25519"),
    )
    downgraded_obs = TlsHandshakeObservation(
        experiment_id=uuid4(),
        observed_at=datetime.now(UTC),
        target_host="tls.example.com",
        target_port=443,
        tls_version="TLSv1.3",
        cipher_suite="TLS_AES_256_GCM_SHA384",
        key_exchange_group="X25519",
        key_exchange_mode=CryptographicMode.CLASSICAL,
        key_exchange_iana_id="0x001d",
        certificate_signature_algorithm="ecdsa-with-SHA256",
        certificate_signature_oid="1.2.840.10045.4.3.2",
        peer_verified=True,
        downgrade_observed=True,
        downgrade_reason="Peer negotiated classical X25519 despite hybrid X25519MLKEM768 offer.",
        tls_provider_name="OpenSSL",
        tls_provider_version="3.5.0",
    )
    assert pqc_spec.expected_key_exchange_mode == CryptographicMode.HYBRID
    assert downgraded_obs.downgrade_observed is True
    assert downgraded_obs.certificate_signature_algorithm == "ecdsa-with-SHA256"
    assert downgraded_obs.tls_provider_name == "OpenSSL"


def test_crypto_engine_contracts_enforce_column_length_and_blank_boundaries() -> None:
    valid_req = AlgorithmAssessmentRequest(
        algorithm_name="ML-KEM-768",
        usage_context="key_establishment",
        parameter_set="P" * 64,
    )
    assert valid_req.parameter_set == "P" * 64

    with pytest.raises(ValidationError):
        AlgorithmAssessmentRequest(
            algorithm_name="ML-KEM-768",
            usage_context="key_establishment",
            parameter_set="P" * 65,
        )
    with pytest.raises(ValidationError):
        AlgorithmAssessmentRequest(
            algorithm_name="ML-KEM-768",
            usage_context="key_establishment",
            parameter_set="   ",
        )

    valid_res = AlgorithmAssessmentResult(
        normalized_algorithm="X25519MLKEM768",
        readiness=QuantumReadinessStatus.HYBRID,
        severity=RiskSeverity.LOW,
        rationale="Hybrid KEM",
        parameter_set="X" * 64,
        tls_named_group_id="0" * 32,
    )
    assert valid_res.tls_named_group_id == "0" * 32

    with pytest.raises(ValidationError):
        AlgorithmAssessmentResult(
            normalized_algorithm="X25519MLKEM768",
            readiness=QuantumReadinessStatus.HYBRID,
            severity=RiskSeverity.LOW,
            rationale="Hybrid KEM",
            parameter_set="X" * 65,
        )
    with pytest.raises(ValidationError):
        AlgorithmAssessmentResult(
            normalized_algorithm="X25519MLKEM768",
            readiness=QuantumReadinessStatus.HYBRID,
            severity=RiskSeverity.LOW,
            rationale="Hybrid KEM",
            tls_named_group_id="0" * 33,
        )
    with pytest.raises(ValidationError):
        AlgorithmAssessmentResult(
            normalized_algorithm="X25519MLKEM768",
            readiness=QuantumReadinessStatus.HYBRID,
            severity=RiskSeverity.LOW,
            rationale="Hybrid KEM",
            tls_named_group_id="   ",
        )

    with pytest.raises(ValidationError):
        AssessmentPolicy(policy_name="p" * 129)
    with pytest.raises(ValidationError):
        AssessmentPolicy(policy_version="v" * 65)
    with pytest.raises(ValidationError):
        AssessmentPolicy(policy_name="   ")
    with pytest.raises(ValidationError):
        AssessmentPolicy.model_validate(
            {
                "policy_name": "corp-pqc",
                "policy_version": "1.0.0",
                "unknown_field": "rejected",
            }
        )
    with pytest.raises(ValidationError):
        AssessmentPolicy(x25519_replacement="R" * 257)
    with pytest.raises(ValidationError):
        AssessmentPolicy(signature_contexts=frozenset(f"ctx-{i}" for i in range(65)))
