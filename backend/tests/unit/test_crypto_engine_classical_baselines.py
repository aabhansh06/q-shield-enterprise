"""TDD unit and property tests for RSA, ECDSA, and Ed25519 baselines."""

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
    lookup_algorithm,
    lookup_ec_curve,
    lookup_ecdsa_signature_scheme,
)

pytestmark = pytest.mark.unit


@pytest.fixture
def service() -> CryptoEngineService:
    return CryptoEngineService()


@pytest.mark.parametrize("key_bits", [2048, 3072, 4096])
def test_rsa_variants_distinguish_pss_pkcs1v15_oaep_and_generic(
    service: CryptoEngineService,
    key_bits: int,
) -> None:
    pss = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="RSASSA-PSS",
            key_size_bits=key_bits,
            usage_context="digital_signature",
        )
    )
    assert pss.normalized_algorithm == f"RSASSA-PSS-{key_bits}"
    assert pss.primitive_role == PrimitiveRole.DIGITAL_SIGNATURE
    assert pss.cryptographic_mode == CryptographicMode.CLASSICAL
    assert pss.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
    assert pss.oid_or_iana_id == "1.2.840.113549.1.1.10"

    pkcs1_sig = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name=f"RSA-{key_bits}",
            oid_or_iana_id="1.2.840.113549.1.1.11",
            usage_context="certificate_signature",
        )
    )
    assert pkcs1_sig.normalized_algorithm == f"RSASSA-PKCS1-v1_5-{key_bits}"
    assert pkcs1_sig.primitive_role == PrimitiveRole.DIGITAL_SIGNATURE
    assert pkcs1_sig.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
    assert pkcs1_sig.oid_or_iana_id == "1.2.840.113549.1.1.11"

    oaep = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="RSAES-OAEP",
            key_size_bits=key_bits,
            usage_context="key_transport",
        )
    )
    assert oaep.normalized_algorithm == f"RSAES-OAEP-{key_bits}"
    assert oaep.primitive_role == PrimitiveRole.KEY_TRANSPORT
    assert oaep.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
    assert oaep.oid_or_iana_id == "1.2.840.113549.1.1.7"

    legacy_enc = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name=f"RSAES-PKCS1-v1_5-{key_bits}",
            usage_context="asymmetric_encryption",
        )
    )
    assert legacy_enc.normalized_algorithm == f"RSAES-PKCS1-v1_5-{key_bits}"
    assert legacy_enc.primitive_role == PrimitiveRole.KEY_TRANSPORT
    assert legacy_enc.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
    assert "bleichenbacher" in legacy_enc.rationale.lower()

    generic_rsa = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name=f"RSA-{key_bits}",
            usage_context="tls_certificate",
        )
    )
    assert generic_rsa.normalized_algorithm == f"RSA-{key_bits}"
    assert generic_rsa.cryptographic_mode == CryptographicMode.CLASSICAL
    assert generic_rsa.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
    assert "padding" in generic_rsa.rationale.lower()


@pytest.mark.parametrize(
    ("curve", "key_bits", "sig_oid", "curve_oid", "iana_id"),
    [
        ("P-256", 256, "1.2.840.10045.4.3.2", "1.2.840.10045.3.1.7", "0x0017"),
        ("P-384", 384, "1.2.840.10045.4.3.3", "1.3.132.0.34", "0x0018"),
        ("P-521", 521, "1.2.840.10045.4.3.4", "1.3.132.0.35", "0x0019"),
    ],
)
def test_ecdsa_curves_and_oids_classified_as_classical_signatures(
    service: CryptoEngineService,
    curve: str,
    key_bits: int,
    sig_oid: str,
    curve_oid: str,
    iana_id: str,
) -> None:
    by_name = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="ECDSA",
            parameter_set=curve,
            usage_context="digital_signature",
        )
    )
    assert by_name.normalized_algorithm == f"ECDSA-{curve}"
    assert by_name.primitive_role == PrimitiveRole.DIGITAL_SIGNATURE
    assert by_name.cryptographic_mode == CryptographicMode.CLASSICAL
    assert by_name.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
    assert by_name.severity == RiskSeverity.HIGH

    by_sig_oid = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name=f"ECDSA-{curve}",
            oid_or_iana_id=sig_oid,
            key_size_bits=key_bits,
            usage_context="certificate_signature",
        )
    )
    assert by_sig_oid.oid_or_iana_id == sig_oid

    by_curve_oid = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name=f"ECDSA-{curve}",
            oid_or_iana_id=curve_oid,
            usage_context="digital_signature",
        )
    )
    assert by_curve_oid.oid_or_iana_id == curve_oid

    spec = lookup_algorithm(f"ECDSA-{curve}")
    assert spec is not None
    assert spec.iana_id == iana_id


def test_ed25519_classified_as_signature_and_never_confused_with_x25519(
    service: CryptoEngineService,
) -> None:
    res = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="Ed25519",
            oid_or_iana_id="1.3.101.112",
            usage_context="digital_signature",
        )
    )
    assert res.normalized_algorithm == "Ed25519"
    assert res.primitive_role == PrimitiveRole.DIGITAL_SIGNATURE
    assert res.cryptographic_mode == CryptographicMode.CLASSICAL
    assert res.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
    assert res.oid_or_iana_id == "1.3.101.112"

    # Conflicting X25519 OID on Ed25519 must fail closed.
    oid_conflict = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="Ed25519",
            oid_or_iana_id="1.3.101.110",
            usage_context="digital_signature",
        )
    )
    assert oid_conflict.readiness == QuantumReadinessStatus.UNKNOWN
    assert oid_conflict.severity == RiskSeverity.HIGH

    # Ed25519 used as key agreement must fail closed as primitive misuse.
    kex_misuse = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="Ed25519",
            usage_context="key_agreement",
        )
    )
    assert kex_misuse.readiness == QuantumReadinessStatus.UNKNOWN
    assert kex_misuse.severity == RiskSeverity.HIGH


def test_classical_usage_misuse_and_incomplete_inputs_fail_closed(
    service: CryptoEngineService,
) -> None:
    # RSA key transport must not be confused with symmetric bulk encryption or signatures.
    oaep_sig_misuse = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="RSAES-OAEP-2048",
            usage_context="digital_signature",
        )
    )
    assert oaep_sig_misuse.readiness == QuantumReadinessStatus.UNKNOWN
    assert oaep_sig_misuse.severity == RiskSeverity.HIGH

    pss_kex_misuse = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="RSASSA-PSS-2048",
            usage_context="key_transport",
        )
    )
    assert pss_kex_misuse.readiness == QuantumReadinessStatus.UNKNOWN
    assert pss_kex_misuse.severity == RiskSeverity.HIGH

    ecdsa_bulk_misuse = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="ECDSA-P-256",
            usage_context="bulk_encryption",
        )
    )
    assert ecdsa_bulk_misuse.readiness == QuantumReadinessStatus.UNKNOWN
    assert ecdsa_bulk_misuse.severity == RiskSeverity.HIGH

    # Bare RSA, RSA-PSS, sha256WithRSAEncryption, or ECDSA without key size / curve -> UNKNOWN.
    for incomplete in ("RSA", "RSA-PSS", "RSASSA-PKCS1-v1_5", "1.2.840.113549.1.1.11", "ECDSA"):
        res = service.assess_algorithm(
            AlgorithmAssessmentRequest(algorithm_name=incomplete, usage_context="digital_signature")
        )
        assert res.readiness == QuantumReadinessStatus.UNKNOWN

    # Unsupported weak RSA-1024 remains unknown fail-closed.
    weak_rsa = service.assess_algorithm(
        AlgorithmAssessmentRequest(algorithm_name="RSA-1024", usage_context="digital_signature")
    )
    assert weak_rsa.readiness == QuantumReadinessStatus.UNKNOWN


def test_classical_false_pqc_claims_rejected_and_policy_configurable(
    service: CryptoEngineService,
) -> None:
    for algo, usage in (
        ("RSASSA-PSS-2048", "digital_signature"),
        ("ECDSA-P-256", "digital_signature"),
        ("Ed25519", "digital_signature"),
    ):
        res = service.assess_algorithm(
            AlgorithmAssessmentRequest(
                algorithm_name=algo,
                usage_context=usage,
                cryptographic_mode=CryptographicMode.POST_QUANTUM,
            )
        )
        assert res.cryptographic_mode == CryptographicMode.CLASSICAL
        assert res.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
        assert res.severity == RiskSeverity.HIGH

    custom_policy = AssessmentPolicy(
        classical_signature_replacement="SLH-DSA-SHA2-128s",
        classical_key_transport_replacement="ML-KEM-1024",
    )
    custom_svc = CryptoEngineService(policy=custom_policy)
    sig_res = custom_svc.assess_algorithm(
        AlgorithmAssessmentRequest(algorithm_name="Ed25519", usage_context="digital_signature")
    )
    kt_res = custom_svc.assess_algorithm(
        AlgorithmAssessmentRequest(algorithm_name="RSAES-OAEP-3072", usage_context="key_transport")
    )
    assert sig_res.recommended_replacement == "SLH-DSA-SHA2-128s"
    assert kt_res.recommended_replacement == "ML-KEM-1024"


@pytest.mark.property
@given(
    algo=st.sampled_from(
        [
            "RSA-2048",
            "RSA-3072",
            "RSA-4096",
            "RSASSA-PSS-2048",
            "RSASSA-PKCS1-v1_5-2048",
            "RSAES-OAEP-2048",
            "RSAES-PKCS1-v1_5-2048",
            "ECDSA-P-256",
            "ECDSA-P-384",
            "ECDSA-P-521",
            "Ed25519",
        ]
    ),
    noise=st.sampled_from(["", "  ", "\t"]),
    mode_claim=st.one_of(st.none(), st.sampled_from(list(CryptographicMode))),
)
def test_property_classical_baselines_never_classified_post_quantum_or_hybrid(
    algo: str,
    noise: str,
    mode_claim: CryptographicMode | None,
) -> None:
    svc = CryptoEngineService()
    res = svc.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name=f"{noise}{algo.lower()}{noise}",
            usage_context="tls_certificate",
            cryptographic_mode=mode_claim,
        )
    )
    assert res.cryptographic_mode not in {
        CryptographicMode.POST_QUANTUM,
        CryptographicMode.HYBRID,
    }
    assert res.readiness not in {
        QuantumReadinessStatus.QUANTUM_SAFE,
        QuantumReadinessStatus.HYBRID,
    }


@pytest.mark.property
@given(
    suffix=st.text(alphabet=string.ascii_letters + string.digits + "-_", min_size=1, max_size=24)
)
def test_property_unknown_rsa_or_ecdsa_variants_fail_closed(suffix: str) -> None:
    if suffix.upper() in {"2048", "3072", "4096"}:
        return
    svc = CryptoEngineService()
    res = svc.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name=f"RSA-{suffix}",
            usage_context="digital_signature",
        )
    )
    if res.normalized_algorithm not in {
        "RSA-2048",
        "RSA-3072",
        "RSA-4096",
    }:
        assert res.readiness == QuantumReadinessStatus.UNKNOWN


@pytest.mark.parametrize(
    ("curve", "sig_oid", "curve_oid", "named_group_id"),
    [
        ("P-256", "1.2.840.10045.4.3.2", "1.2.840.10045.3.1.7", "0x0017"),
        ("P-384", "1.2.840.10045.4.3.3", "1.3.132.0.34", "0x0018"),
        ("P-521", "1.2.840.10045.4.3.4", "1.3.132.0.35", "0x0019"),
    ],
)
def test_ecdsa_separates_curve_oid_signature_oid_and_tls_named_group_id(
    service: CryptoEngineService,
    curve: str,
    sig_oid: str,
    curve_oid: str,
    named_group_id: str,
) -> None:
    spec = lookup_algorithm(f"ECDSA-{curve}")
    assert spec is not None
    assert spec.oid == curve_oid
    assert spec.signature_oids == ()
    assert spec.curve_oid == curve_oid
    assert spec.tls_named_group_id == named_group_id
    assert spec.iana_id == named_group_id
    assert named_group_id not in spec.all_identifiers

    # Signature OID is accepted with any curve without exclusive 1:1 binding, preserving both.
    paired = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name=f"ECDSA-{curve}",
            oid_or_iana_id=sig_oid,
            usage_context="digital_signature",
        )
    )
    assert paired.curve_oid == curve_oid
    assert paired.tls_named_group_id == named_group_id
    assert paired.signature_oid == sig_oid

    # Passing a TLS NamedGroup ID as an ECDSA signature identifier must fail closed.
    mismatch = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name=f"ECDSA-{curve}",
            oid_or_iana_id=named_group_id,
            usage_context="digital_signature",
        )
    )
    assert mismatch.readiness == QuantumReadinessStatus.UNKNOWN
    assert mismatch.severity == RiskSeverity.HIGH


def test_rsa_encryption_oid_distinguished_from_rsaes_pkcs1_v1_5(
    service: CryptoEngineService,
) -> None:
    generic_spec = lookup_algorithm("RSA-2048")
    rsaes_spec = lookup_algorithm("RSAES-PKCS1-v1_5-2048")
    assert generic_spec is not None
    assert rsaes_spec is not None

    assert generic_spec.oid == "1.2.840.113549.1.1.1"
    assert generic_spec.primitive_role == PrimitiveRole.OTHER
    assert rsaes_spec.oid is None
    assert rsaes_spec.primitive_role == PrimitiveRole.KEY_TRANSPORT

    # rsaEncryption with explicit key size stays generic RSA-2048 without guessing padding/hash.
    generic_res = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="rsaEncryption",
            key_size_bits=2048,
            usage_context="tls_certificate",
        )
    )
    assert generic_res.normalized_algorithm == "RSA-2048"
    assert generic_res.primitive_role == PrimitiveRole.OTHER
    assert generic_res.oid_or_iana_id == "1.2.840.113549.1.1.1"
    assert "padding, hash, and usage" in generic_res.rationale.lower()


@pytest.mark.parametrize(
    ("algo_name", "oid_or_iana_id"),
    [
        ("RSA", None),
        ("rsaEncryption", None),
        ("1.2.840.113549.1.1.1", None),
        ("1.2.840.113549.1.1.7", None),
        ("1.2.840.113549.1.1.10", None),
        ("1.2.840.113549.1.1.11", None),
        ("RSA-PSS", None),
        ("RSAES-OAEP", None),
        ("RSA", "1.2.840.113549.1.1.11"),
    ],
)
def test_ambiguous_rsa_identifiers_rejected_without_guessing(
    service: CryptoEngineService,
    algo_name: str,
    oid_or_iana_id: str | None,
) -> None:
    res = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name=algo_name,
            oid_or_iana_id=oid_or_iana_id,
            usage_context="digital_signature",
        )
    )
    assert res.readiness == QuantumReadinessStatus.UNKNOWN
    assert res.cryptographic_mode == CryptographicMode.UNKNOWN
    assert res.primitive_role == PrimitiveRole.OTHER


@pytest.mark.parametrize(
    ("scheme_input", "expected_scheme", "expected_oid"),
    [
        ("ecdsa-with-SHA256", "ecdsa-with-SHA256", "1.2.840.10045.4.3.2"),
        ("1.2.840.10045.4.3.2", "ecdsa-with-SHA256", "1.2.840.10045.4.3.2"),
        ("ecdsa-with-SHA384", "ecdsa-with-SHA384", "1.2.840.10045.4.3.3"),
        ("1.2.840.10045.4.3.3", "ecdsa-with-SHA384", "1.2.840.10045.4.3.3"),
        ("ecdsa-with-SHA512", "ecdsa-with-SHA512", "1.2.840.10045.4.3.4"),
        ("1.2.840.10045.4.3.4", "ecdsa-with-SHA512", "1.2.840.10045.4.3.4"),
    ],
)
def test_ecdsa_signature_scheme_does_not_determine_curve(
    service: CryptoEngineService,
    scheme_input: str,
    expected_scheme: str,
    expected_oid: str,
) -> None:
    scheme_spec = lookup_ecdsa_signature_scheme(scheme_input)
    assert scheme_spec is not None
    assert scheme_spec.scheme_name == expected_scheme
    assert scheme_spec.signature_oid == expected_oid

    # Signature scheme or OID alone must NOT guess P-256/P-384/P-521 and must fail closed.
    res = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name=scheme_input,
            usage_context="certificate_signature",
        )
    )
    assert res.normalized_algorithm == expected_scheme
    assert res.primitive_role == PrimitiveRole.DIGITAL_SIGNATURE
    assert res.cryptographic_mode == CryptographicMode.CLASSICAL
    assert res.signature_scheme == expected_scheme
    assert res.signature_oid == expected_oid
    assert res.curve_name is None
    assert res.curve_oid is None
    assert res.tls_named_group_id is None
    assert res.parameter_set is None
    assert res.readiness == QuantumReadinessStatus.UNKNOWN

    # Bare ECDSA + signature OID must likewise not infer a curve.
    bare_res = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="ECDSA",
            oid_or_iana_id=expected_oid,
            usage_context="digital_signature",
        )
    )
    assert bare_res.signature_scheme == expected_scheme
    assert bare_res.curve_name is None
    assert bare_res.readiness == QuantumReadinessStatus.UNKNOWN


@pytest.mark.parametrize(
    ("curve", "curve_oid", "named_group_id"),
    [
        ("P-256", "1.2.840.10045.3.1.7", "0x0017"),
        ("P-384", "1.3.132.0.34", "0x0018"),
        ("P-521", "1.3.132.0.35", "0x0019"),
    ],
)
def test_ecdsa_curve_does_not_determine_digest(
    service: CryptoEngineService,
    curve: str,
    curve_oid: str,
    named_group_id: str,
) -> None:
    curve_by_oid = lookup_ec_curve(curve_oid)
    curve_by_group = lookup_ec_curve(named_group_id)
    assert curve_by_oid is not None
    assert curve_by_oid == curve_by_group
    assert curve_by_oid.curve_name == curve

    res = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name=f"ECDSA-{curve}",
            usage_context="digital_signature",
        )
    )
    assert res.curve_name == curve
    assert res.curve_oid == curve_oid
    assert res.tls_named_group_id == named_group_id
    assert res.oid_or_iana_id == curve_oid
    assert res.signature_scheme is None
    assert res.signature_oid is None
    assert res.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE

    # Standalone curve OID or TLS NamedGroup ID leaves digest & usage unspecified (UNKNOWN).
    for standalone_id in (curve_oid, named_group_id):
        standalone = service.assess_algorithm(
            AlgorithmAssessmentRequest(
                algorithm_name=standalone_id,
                usage_context="tls_key_exchange",
            )
        )
        assert standalone.curve_name == curve
        assert standalone.curve_oid == curve_oid
        assert standalone.tls_named_group_id == named_group_id
        assert standalone.signature_scheme is None
        assert standalone.signature_oid is None
        assert standalone.readiness == QuantumReadinessStatus.UNKNOWN


def test_ecdsa_supports_cross_curve_and_digest_combinations_and_rejects_conflicts(
    service: CryptoEngineService,
) -> None:
    # Valid non-1:1 combinations: P-256 + SHA-384, P-384 + SHA-256, P-521 + SHA-256.
    p256_sha384 = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="ECDSA-P-256",
            oid_or_iana_id="1.2.840.10045.4.3.3",
            usage_context="certificate_signature",
        )
    )
    assert p256_sha384.curve_name == "P-256"
    assert p256_sha384.curve_oid == "1.2.840.10045.3.1.7"
    assert p256_sha384.tls_named_group_id == "0x0017"
    assert p256_sha384.signature_scheme == "ecdsa-with-SHA384"
    assert p256_sha384.signature_oid == "1.2.840.10045.4.3.3"
    assert p256_sha384.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE

    p384_sha256 = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="ecdsa-with-SHA256",
            curve_name="P-384",
            usage_context="digital_signature",
        )
    )
    assert p384_sha256.normalized_algorithm == "ECDSA-P-384"
    assert p384_sha256.curve_name == "P-384"
    assert p384_sha256.curve_oid == "1.3.132.0.34"
    assert p384_sha256.signature_scheme == "ecdsa-with-SHA256"
    assert p384_sha256.signature_oid == "1.2.840.10045.4.3.2"
    assert p384_sha256.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE

    # Conflicting curve OID vs algorithm curve must fail closed.
    curve_conflict = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="ECDSA-P-256",
            oid_or_iana_id="1.3.132.0.34",
            usage_context="digital_signature",
        )
    )
    assert curve_conflict.readiness == QuantumReadinessStatus.UNKNOWN
    assert curve_conflict.severity == RiskSeverity.HIGH

    # Conflicting signature_scheme vs signature OID must fail closed.
    sig_conflict = service.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="ECDSA-P-256",
            signature_scheme="ecdsa-with-SHA256",
            oid_or_iana_id="1.2.840.10045.4.3.3",
            usage_context="digital_signature",
        )
    )
    assert sig_conflict.readiness == QuantumReadinessStatus.UNKNOWN
    assert sig_conflict.severity == RiskSeverity.HIGH
