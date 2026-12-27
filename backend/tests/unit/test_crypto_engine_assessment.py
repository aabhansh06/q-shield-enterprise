"""Unit, security, and property-based tests for crypto_engine assessment."""

import string

import pytest
from hypothesis import given
from hypothesis import strategies as st

from app.domain.types import (
    CryptographicMode,
    PrimitiveRole,
    QuantumReadinessStatus,
    RiskSeverity,
)
from app.modules.crypto_engine import (
    AlgorithmAssessmentRequest,
    AssessmentPolicy,
    CryptoEngineService,
)

pytestmark = pytest.mark.unit


@pytest.fixture
def service() -> CryptoEngineService:
    return CryptoEngineService()


@pytest.mark.parametrize(
    ("algo_name", "usage", "expected_role", "expected_mode", "expected_readiness"),
    [
        (
            "ML-KEM-768",
            "key_establishment",
            PrimitiveRole.KEM,
            CryptographicMode.POST_QUANTUM,
            QuantumReadinessStatus.QUANTUM_SAFE,
        ),
        (
            "ML-DSA-65",
            "digital_signature",
            PrimitiveRole.DIGITAL_SIGNATURE,
            CryptographicMode.POST_QUANTUM,
            QuantumReadinessStatus.QUANTUM_SAFE,
        ),
        (
            "SLH-DSA-SHA2-128s",
            "root_ca_signature",
            PrimitiveRole.DIGITAL_SIGNATURE,
            CryptographicMode.POST_QUANTUM,
            QuantumReadinessStatus.QUANTUM_SAFE,
        ),
        (
            "X25519MLKEM768",
            "tls_key_exchange",
            PrimitiveRole.HYBRID_KEY_AGREEMENT,
            CryptographicMode.HYBRID,
            QuantumReadinessStatus.HYBRID,
        ),
        (
            "X25519",
            "tls_key_exchange",
            PrimitiveRole.KEY_AGREEMENT,
            CryptographicMode.CLASSICAL,
            QuantumReadinessStatus.QUANTUM_VULNERABLE,
        ),
    ],
)
def test_assess_algorithm_classifies_supported_primitives(
    service: CryptoEngineService,
    algo_name: str,
    usage: str,
    expected_role: PrimitiveRole,
    expected_mode: CryptographicMode,
    expected_readiness: QuantumReadinessStatus,
) -> None:
    req = AlgorithmAssessmentRequest(
        algorithm_name=algo_name,
        usage_context=usage,
        provider_name="OpenSSL",
        provider_version="3.5.0",
    )
    res = service.assess_algorithm(req)

    assert res.primitive_role == expected_role
    assert res.cryptographic_mode == expected_mode
    assert res.readiness == expected_readiness
    assert res.provider_name == "OpenSSL"
    assert res.provider_version == "3.5.0"
    assert res.oid_or_iana_id is not None
    assert res.parameter_set is not None


def test_aes_256_gcm_never_claims_quantum_safe_key_establishment(
    service: CryptoEngineService,
) -> None:
    bulk_res = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="aes_256_gcm",
            key_size_bits=256,
            usage_context="bulk_encryption",
        )
    )
    assert bulk_res.normalized_algorithm == "AES-256-GCM"
    assert bulk_res.primitive_role == PrimitiveRole.SYMMETRIC_AEAD
    assert bulk_res.cryptographic_mode == CryptographicMode.CLASSICAL
    assert bulk_res.readiness == QuantumReadinessStatus.UNKNOWN
    assert "key establishment" in bulk_res.rationale.lower()

    kex_res = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="AES-256-GCM",
            key_size_bits=256,
            usage_context="key_establishment",
        )
    )
    assert kex_res.readiness == QuantumReadinessStatus.UNKNOWN
    assert kex_res.severity == RiskSeverity.HIGH


def test_ml_kem_cannot_be_confused_with_bulk_encryption_or_signatures(
    service: CryptoEngineService,
) -> None:
    bulk_misuse = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="ML-KEM-768",
            usage_context="bulk_encryption",
        )
    )
    assert bulk_misuse.primitive_role == PrimitiveRole.KEM
    assert bulk_misuse.readiness == QuantumReadinessStatus.UNKNOWN
    assert bulk_misuse.severity == RiskSeverity.HIGH
    assert "kdf" in bulk_misuse.rationale.lower()

    role_conflict = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="ML-KEM-768",
            usage_context="digital_signature",
            primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
        )
    )
    assert role_conflict.readiness == QuantumReadinessStatus.UNKNOWN
    assert role_conflict.severity == RiskSeverity.HIGH


def test_x25519_never_classified_as_post_quantum_even_if_claimed_by_caller(
    service: CryptoEngineService,
) -> None:
    res = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="X25519",
            usage_context="tls_key_exchange",
            cryptographic_mode=CryptographicMode.POST_QUANTUM,
        )
    )
    assert res.cryptographic_mode == CryptographicMode.CLASSICAL
    assert res.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
    assert res.severity == RiskSeverity.HIGH
    assert res.recommended_replacement == "X25519MLKEM768"


def test_unknown_malformed_and_incomplete_inputs_fail_closed_to_unknown(
    service: CryptoEngineService,
) -> None:
    for bad_name in ("   ", "UNKNOWN-CIPHER-9000", "Kyber-768", "ML-KEM", "ML-DSA-999"):
        res = service.assess_algorithm(
            AlgorithmAssessmentRequest(
                algorithm_name=bad_name,
                usage_context="tls_key_exchange",
            )
        )
        assert res.readiness == QuantumReadinessStatus.UNKNOWN


def test_conflicting_oid_or_key_size_rejected_as_ambiguous(
    service: CryptoEngineService,
) -> None:
    oid_conflict = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="ML-KEM-768",
            usage_context="key_establishment",
            oid_or_iana_id="2.16.840.1.101.3.4.4.1",  # ML-KEM-512 OID!
        )
    )
    assert oid_conflict.readiness == QuantumReadinessStatus.UNKNOWN
    assert oid_conflict.severity == RiskSeverity.HIGH

    key_size_conflict = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="AES-256-GCM",
            key_size_bits=128,
            usage_context="bulk_encryption",
        )
    )
    assert key_size_conflict.readiness == QuantumReadinessStatus.UNKNOWN
    assert key_size_conflict.severity == RiskSeverity.HIGH

    unverified_oid = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="ML-KEM-768",
            usage_context="key_establishment",
            oid_or_iana_id="9.9.9.9.9",
        )
    )
    assert unverified_oid.readiness == QuantumReadinessStatus.UNKNOWN
    assert unverified_oid.severity == RiskSeverity.HIGH
    assert unverified_oid.oid_or_iana_id == "9.9.9.9.9"


def test_bare_family_with_invalid_or_conflicting_evidence_fails_closed(
    service: CryptoEngineService,
) -> None:
    invalid_param = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="ML-KEM",
            parameter_set="999",
            usage_context="key_establishment",
        )
    )
    assert invalid_param.readiness == QuantumReadinessStatus.UNKNOWN
    assert invalid_param.cryptographic_mode == CryptographicMode.UNKNOWN
    assert invalid_param.severity == RiskSeverity.HIGH

    conflicting_oid = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="ML-KEM",
            oid_or_iana_id="2.16.840.1.101.3.4.3.17",
            usage_context="key_establishment",
        )
    )
    assert conflicting_oid.readiness == QuantumReadinessStatus.UNKNOWN
    assert conflicting_oid.cryptographic_mode == CryptographicMode.UNKNOWN
    assert conflicting_oid.severity == RiskSeverity.HIGH


def test_key_agreement_and_hybrid_reject_bulk_encryption_and_signature_misuse(
    service: CryptoEngineService,
) -> None:
    for algo in ("X25519", "X25519MLKEM768"):
        for bad_context in ("bulk_encryption", "digital_signature"):
            res = service.assess_algorithm(
                AlgorithmAssessmentRequest(algorithm_name=algo, usage_context=bad_context)
            )
            assert res.readiness == QuantumReadinessStatus.UNKNOWN
            assert res.severity == RiskSeverity.HIGH


def test_x25519_accepts_both_rfc8410_oid_and_iana_group_id(
    service: CryptoEngineService,
) -> None:
    oid_res = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="X25519",
            oid_or_iana_id="1.3.101.110",
            usage_context="key_agreement",
        )
    )
    iana_res = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="X25519",
            oid_or_iana_id="0x1d",
            usage_context="tls_key_exchange",
        )
    )
    assert oid_res.oid_or_iana_id == "1.3.101.110"
    assert oid_res.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
    assert iana_res.oid_or_iana_id == "0x001d"
    assert iana_res.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE


def test_primitive_quantum_safe_rationale_disclaims_system_readiness(
    service: CryptoEngineService,
) -> None:
    res = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="ML-KEM-768",
            usage_context="key_establishment",
        )
    )
    assert res.readiness == QuantumReadinessStatus.QUANTUM_SAFE
    assert "primitive-level classification only" in res.rationale.lower()


def test_policy_is_configurable_separately_from_catalog() -> None:
    strict_policy = AssessmentPolicy(
        policy_version="2.0.0",
        policy_name="strict-pqc-only",
        hybrid_readiness=QuantumReadinessStatus.HYBRID,
        hybrid_severity=RiskSeverity.MEDIUM,
        x25519_replacement="ML-KEM-768",
    )
    strict_service = CryptoEngineService(policy=strict_policy)
    res = strict_service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="X25519MLKEM768",
            usage_context="tls_key_exchange",
        )
    )
    assert res.severity == RiskSeverity.MEDIUM

    x25519_res = strict_service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="X25519",
            usage_context="tls_key_exchange",
        )
    )
    assert x25519_res.recommended_replacement == "ML-KEM-768"


@pytest.mark.property
@given(
    raw=st.text(
        alphabet=string.ascii_letters + string.digits + "-_ .:/",
        min_size=1,
        max_size=64,
    )
)
def test_property_arbitrary_algorithm_names_never_crash_or_claim_false_pqc(raw: str) -> None:
    svc = CryptoEngineService()
    res = svc.assess_algorithm(
        AlgorithmAssessmentRequest(algorithm_name=raw, usage_context="unknown_context")
    )
    if res.cryptographic_mode == CryptographicMode.UNKNOWN:
        assert res.readiness == QuantumReadinessStatus.UNKNOWN
    if res.normalized_algorithm in {"AES-256-GCM", "X25519"}:
        assert res.readiness != QuantumReadinessStatus.QUANTUM_SAFE
