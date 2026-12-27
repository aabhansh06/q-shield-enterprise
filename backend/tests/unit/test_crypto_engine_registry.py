"""Unit tests for the declarative crypto_engine algorithm registry."""

import pytest

from app.domain.types import CryptographicMode, PrimitiveRole
from app.modules.crypto_engine.registry import (
    ALGORITHM_CATALOG,
    StandardizationStatus,
    lookup_algorithm,
    normalize_identifier,
)

pytestmark = pytest.mark.unit


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("  ml-kem-768 ", "ML-KEM-768"),
        ("ml_kem_512", "ML-KEM-512"),
        ("mlkem1024", "ML-KEM-1024"),
        ("ML_DSA_65", "ML-DSA-65"),
        ("slh_dsa_sha2_128s", "SLH-DSA-SHA2-128s"),
        ("slhdsa-sha2-128-s", "SLH-DSA-SHA2-128s"),
        ("SLHDSA-SHAKE-256F", "SLH-DSA-SHAKE-256f"),
        ("aes_256_gcm", "AES-256-GCM"),
        ("x25519", "X25519"),
        ("0x1d", "0x001d"),
        ("x25519_mlkem_768", "X25519MLKEM768"),
    ],
)
def test_normalize_identifier_canonicalizes_known_variants(raw: str, expected: str) -> None:
    assert normalize_identifier(raw) == expected


@pytest.mark.parametrize(
    ("query", "expected_param_set", "expected_role", "expected_mode", "expected_oid"),
    [
        (
            "ML-KEM-512",
            "ML-KEM-512",
            PrimitiveRole.KEM,
            CryptographicMode.POST_QUANTUM,
            "2.16.840.1.101.3.4.4.1",
        ),
        (
            "ML-KEM-768",
            "ML-KEM-768",
            PrimitiveRole.KEM,
            CryptographicMode.POST_QUANTUM,
            "2.16.840.1.101.3.4.4.2",
        ),
        (
            "ML-KEM-1024",
            "ML-KEM-1024",
            PrimitiveRole.KEM,
            CryptographicMode.POST_QUANTUM,
            "2.16.840.1.101.3.4.4.3",
        ),
        (
            "ML-DSA-44",
            "ML-DSA-44",
            PrimitiveRole.DIGITAL_SIGNATURE,
            CryptographicMode.POST_QUANTUM,
            "2.16.840.1.101.3.4.3.17",
        ),
        (
            "ML-DSA-65",
            "ML-DSA-65",
            PrimitiveRole.DIGITAL_SIGNATURE,
            CryptographicMode.POST_QUANTUM,
            "2.16.840.1.101.3.4.3.18",
        ),
        (
            "ML-DSA-87",
            "ML-DSA-87",
            PrimitiveRole.DIGITAL_SIGNATURE,
            CryptographicMode.POST_QUANTUM,
            "2.16.840.1.101.3.4.3.19",
        ),
        (
            "SLH-DSA-SHA2-128s",
            "SLH-DSA-SHA2-128s",
            PrimitiveRole.DIGITAL_SIGNATURE,
            CryptographicMode.POST_QUANTUM,
            "2.16.840.1.101.3.4.3.20",
        ),
        (
            "SLH-DSA-SHAKE-256f",
            "SLH-DSA-SHAKE-256f",
            PrimitiveRole.DIGITAL_SIGNATURE,
            CryptographicMode.POST_QUANTUM,
            "2.16.840.1.101.3.4.3.31",
        ),
        (
            "AES-256-GCM",
            "AES-256-GCM",
            PrimitiveRole.SYMMETRIC_AEAD,
            CryptographicMode.CLASSICAL,
            "2.16.840.1.101.3.4.1.46",
        ),
        (
            "X25519",
            "X25519",
            PrimitiveRole.KEY_AGREEMENT,
            CryptographicMode.CLASSICAL,
            "1.3.101.110",
        ),
        (
            "X25519MLKEM768",
            "X25519MLKEM768",
            PrimitiveRole.HYBRID_KEY_AGREEMENT,
            CryptographicMode.HYBRID,
            "0x11ec",
        ),
    ],
)
def test_registry_contains_accurate_metadata_for_supported_algorithms(
    query: str,
    expected_param_set: str,
    expected_role: PrimitiveRole,
    expected_mode: CryptographicMode,
    expected_oid: str,
) -> None:
    spec = lookup_algorithm(query)
    assert spec is not None
    assert spec.parameter_set == expected_param_set
    assert spec.primitive_role == expected_role
    assert spec.cryptographic_mode == expected_mode
    assert spec.oid_or_iana_id == expected_oid
    assert spec.standard_reference
    assert spec.security_purpose
    assert spec.standardization_status == StandardizationStatus.STANDARDIZED


def test_registry_covers_all_12_slh_dsa_parameter_sets() -> None:
    expected_pairs = {
        ("SLH-DSA-SHA2-128s", "2.16.840.1.101.3.4.3.20"),
        ("SLH-DSA-SHA2-128f", "2.16.840.1.101.3.4.3.21"),
        ("SLH-DSA-SHA2-192s", "2.16.840.1.101.3.4.3.22"),
        ("SLH-DSA-SHA2-192f", "2.16.840.1.101.3.4.3.23"),
        ("SLH-DSA-SHA2-256s", "2.16.840.1.101.3.4.3.24"),
        ("SLH-DSA-SHA2-256f", "2.16.840.1.101.3.4.3.25"),
        ("SLH-DSA-SHAKE-128s", "2.16.840.1.101.3.4.3.26"),
        ("SLH-DSA-SHAKE-128f", "2.16.840.1.101.3.4.3.27"),
        ("SLH-DSA-SHAKE-192s", "2.16.840.1.101.3.4.3.28"),
        ("SLH-DSA-SHAKE-192f", "2.16.840.1.101.3.4.3.29"),
        ("SLH-DSA-SHAKE-256s", "2.16.840.1.101.3.4.3.30"),
        ("SLH-DSA-SHAKE-256f", "2.16.840.1.101.3.4.3.31"),
    }
    slh_specs = [spec for spec in ALGORITHM_CATALOG if spec.algorithm_id == "SLH-DSA"]
    assert {(spec.parameter_set, spec.oid) for spec in slh_specs} == expected_pairs


def test_registry_lookup_supports_oid_and_iana_and_rejects_unknown() -> None:
    assert lookup_algorithm("2.16.840.1.101.3.4.4.2") is not None
    assert lookup_algorithm("0x11ec") is not None
    x25519_by_oid = lookup_algorithm("1.3.101.110")
    x25519_by_iana = lookup_algorithm("0x1d")
    assert x25519_by_oid is not None
    assert x25519_by_iana == x25519_by_oid
    assert x25519_by_oid.oid == "1.3.101.110"
    assert x25519_by_oid.iana_id == "0x001d"
    assert lookup_algorithm("kyber-768") is None
    assert lookup_algorithm("ML-KEM-999") is None
    assert lookup_algorithm("") is None
