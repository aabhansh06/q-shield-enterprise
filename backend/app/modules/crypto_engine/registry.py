"""Declarative catalog of supported cryptographic algorithms and parameter sets.

This module stores factual cryptographic standards metadata only. Risk levels,
migration replacements, and compliance decisions live separately in ``policy.py``.
"""

from __future__ import annotations

import re
from enum import StrEnum

from pydantic import BaseModel, ConfigDict

from app.domain.types import CryptographicMode, PrimitiveRole


class StandardizationStatus(StrEnum):
    """Formal standardization lifecycle status."""

    STANDARDIZED = "standardized"
    DRAFT = "draft"
    DEPRECATED = "deprecated"
    PROHIBITED = "prohibited"
    UNKNOWN = "unknown"


class EcCurveSpec(BaseModel):
    """Immutable metadata for an elliptic curve and its TLS NamedGroup ID."""

    model_config = ConfigDict(frozen=True)

    curve_name: str
    curve_oid: str
    tls_named_group_id: str
    key_size_bits: int
    standard_reference: str
    aliases: tuple[str, ...] = ()


class EcdsaSignatureSchemeSpec(BaseModel):
    """Immutable metadata for an RFC 5758 ECDSA digest/signature scheme."""

    model_config = ConfigDict(frozen=True)

    scheme_name: str
    signature_oid: str
    digest_algorithm: str
    standard_reference: str
    aliases: tuple[str, ...] = ()


class AlgorithmSpec(BaseModel):
    """Immutable declarative metadata for a cryptographic algorithm parameter set."""

    model_config = ConfigDict(frozen=True)

    algorithm_id: str
    parameter_set: str
    standard_reference: str
    primitive_role: PrimitiveRole
    cryptographic_mode: CryptographicMode
    security_purpose: str
    standardization_status: StandardizationStatus
    oid: str | None = None
    signature_oids: tuple[str, ...] = ()
    curve_name: str | None = None
    curve_oid: str | None = None
    tls_named_group_id: str | None = None
    key_size_bits: int | None = None
    aliases: tuple[str, ...] = ()

    @property
    def iana_id(self) -> str | None:
        """Return TLS NamedGroup IANA identifier when applicable."""
        return self.tls_named_group_id

    @property
    def oid_or_iana_id(self) -> str | None:
        """Return primary ASN.1 OID when defined, otherwise TLS NamedGroup ID."""
        return self.oid if self.oid is not None else self.tls_named_group_id

    @property
    def all_identifiers(self) -> tuple[str, ...]:
        """Return authoritative OIDs (and TLS NamedGroup IDs for key-exchange specs)."""
        ids: list[str] = []
        for candidate in (self.oid, *self.signature_oids, self.curve_oid):
            if candidate is not None and candidate not in ids:
                ids.append(candidate)
        if (
            self.tls_named_group_id is not None
            and self.primitive_role
            in {
                PrimitiveRole.KEM,
                PrimitiveRole.KEY_AGREEMENT,
                PrimitiveRole.HYBRID_KEY_AGREEMENT,
            }
            and self.tls_named_group_id not in ids
        ):
            ids.append(self.tls_named_group_id)
        return tuple(ids)


_SLH_DSA_VARIANTS: tuple[tuple[str, str, str], ...] = (
    ("SLH-DSA-SHA2-128s", "2.16.840.1.101.3.4.3.20", "NIST Category 1 small-signature hash-based"),
    ("SLH-DSA-SHA2-128f", "2.16.840.1.101.3.4.3.21", "NIST Category 1 fast-signing hash-based"),
    ("SLH-DSA-SHA2-192s", "2.16.840.1.101.3.4.3.22", "NIST Category 3 small-signature hash-based"),
    ("SLH-DSA-SHA2-192f", "2.16.840.1.101.3.4.3.23", "NIST Category 3 fast-signing hash-based"),
    ("SLH-DSA-SHA2-256s", "2.16.840.1.101.3.4.3.24", "NIST Category 5 small-signature hash-based"),
    ("SLH-DSA-SHA2-256f", "2.16.840.1.101.3.4.3.25", "NIST Category 5 fast-signing hash-based"),
    ("SLH-DSA-SHAKE-128s", "2.16.840.1.101.3.4.3.26", "NIST Category 1 small-signature SHAKE"),
    ("SLH-DSA-SHAKE-128f", "2.16.840.1.101.3.4.3.27", "NIST Category 1 fast-signing SHAKE"),
    ("SLH-DSA-SHAKE-192s", "2.16.840.1.101.3.4.3.28", "NIST Category 3 small-signature SHAKE"),
    ("SLH-DSA-SHAKE-192f", "2.16.840.1.101.3.4.3.29", "NIST Category 3 fast-signing SHAKE"),
    ("SLH-DSA-SHAKE-256s", "2.16.840.1.101.3.4.3.30", "NIST Category 5 small-signature SHAKE"),
    ("SLH-DSA-SHAKE-256f", "2.16.840.1.101.3.4.3.31", "NIST Category 5 fast-signing SHAKE"),
)

_RSA_KEY_SIZES: tuple[int, ...] = (2048, 3072, 4096)

EC_CURVE_CATALOG: tuple[EcCurveSpec, ...] = (
    EcCurveSpec(
        curve_name="P-256",
        curve_oid="1.2.840.10045.3.1.7",
        tls_named_group_id="0x0017",
        key_size_bits=256,
        standard_reference="NIST FIPS 186-5 / RFC 5480 / IANA TLS Supported Groups",
        aliases=("SECP256R1", "PRIME256V1", "NISTP256"),
    ),
    EcCurveSpec(
        curve_name="P-384",
        curve_oid="1.3.132.0.34",
        tls_named_group_id="0x0018",
        key_size_bits=384,
        standard_reference="NIST FIPS 186-5 / RFC 5480 / IANA TLS Supported Groups",
        aliases=("SECP384R1", "NISTP384"),
    ),
    EcCurveSpec(
        curve_name="P-521",
        curve_oid="1.3.132.0.35",
        tls_named_group_id="0x0019",
        key_size_bits=521,
        standard_reference="NIST FIPS 186-5 / RFC 5480 / IANA TLS Supported Groups",
        aliases=("SECP521R1", "NISTP521"),
    ),
)

ECDSA_SIGNATURE_SCHEME_CATALOG: tuple[EcdsaSignatureSchemeSpec, ...] = (
    EcdsaSignatureSchemeSpec(
        scheme_name="ecdsa-with-SHA256",
        signature_oid="1.2.840.10045.4.3.2",
        digest_algorithm="SHA-256",
        standard_reference="RFC 5758",
        aliases=("ECDSA-WITH-SHA256", "ECDSA-SHA256"),
    ),
    EcdsaSignatureSchemeSpec(
        scheme_name="ecdsa-with-SHA384",
        signature_oid="1.2.840.10045.4.3.3",
        digest_algorithm="SHA-384",
        standard_reference="RFC 5758",
        aliases=("ECDSA-WITH-SHA384", "ECDSA-SHA384"),
    ),
    EcdsaSignatureSchemeSpec(
        scheme_name="ecdsa-with-SHA512",
        signature_oid="1.2.840.10045.4.3.4",
        digest_algorithm="SHA-512",
        standard_reference="RFC 5758",
        aliases=("ECDSA-WITH-SHA512", "ECDSA-SHA512"),
    ),
)


def _build_rsa_specs() -> list[AlgorithmSpec]:
    rsa_specs: list[AlgorithmSpec] = []
    for bits in _RSA_KEY_SIZES:
        rsa_specs.extend(
            [
                AlgorithmSpec(
                    algorithm_id="RSA",
                    parameter_set=f"RSA-{bits}",
                    standard_reference="RFC 8017 (PKCS #1 v2.2)",
                    primitive_role=PrimitiveRole.OTHER,
                    cryptographic_mode=CryptographicMode.CLASSICAL,
                    security_purpose=(
                        f"Classical {bits}-bit RSA modulus (rsaEncryption); padding, hash, and "
                        "usage are unspecified and must not be assumed."
                    ),
                    standardization_status=StandardizationStatus.STANDARDIZED,
                    oid="1.2.840.113549.1.1.1",
                    key_size_bits=bits,
                    aliases=(f"RSA{bits}", f"RSA-ENCRYPTION-{bits}", f"RSAENCRYPTION-{bits}"),
                ),
                AlgorithmSpec(
                    algorithm_id="RSA",
                    parameter_set=f"RSASSA-PSS-{bits}",
                    standard_reference="RFC 8017 / RFC 4055",
                    primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
                    cryptographic_mode=CryptographicMode.CLASSICAL,
                    security_purpose=(
                        f"Classical {bits}-bit RSA probabilistic digital signature scheme "
                        "(RSASSA-PSS)."
                    ),
                    standardization_status=StandardizationStatus.STANDARDIZED,
                    oid="1.2.840.113549.1.1.10",
                    signature_oids=("1.2.840.113549.1.1.10",),
                    key_size_bits=bits,
                    aliases=(f"RSA-PSS-{bits}", f"RSASSA-PSS{bits}", f"ID-RSASSA-PSS-{bits}"),
                ),
                AlgorithmSpec(
                    algorithm_id="RSA",
                    parameter_set=f"RSASSA-PKCS1-v1_5-{bits}",
                    standard_reference="RFC 8017 / RFC 4055",
                    primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
                    cryptographic_mode=CryptographicMode.CLASSICAL,
                    security_purpose=(
                        f"Classical {bits}-bit RSA deterministic PKCS #1 v1.5 digital signature "
                        "scheme."
                    ),
                    standardization_status=StandardizationStatus.STANDARDIZED,
                    oid="1.2.840.113549.1.1.11",
                    signature_oids=(
                        "1.2.840.113549.1.1.11",
                        "1.2.840.113549.1.1.12",
                        "1.2.840.113549.1.1.13",
                    ),
                    key_size_bits=bits,
                    aliases=(
                        f"RSA-PKCS1-V1-5-{bits}",
                        f"RSA-PKCS1V15-{bits}",
                        f"RSASSA-PKCS1V15-{bits}",
                    ),
                ),
                AlgorithmSpec(
                    algorithm_id="RSA",
                    parameter_set=f"RSAES-OAEP-{bits}",
                    standard_reference="RFC 8017 / RFC 4055",
                    primitive_role=PrimitiveRole.KEY_TRANSPORT,
                    cryptographic_mode=CryptographicMode.CLASSICAL,
                    security_purpose=(
                        f"Classical {bits}-bit RSA-OAEP asymmetric key transport and encryption."
                    ),
                    standardization_status=StandardizationStatus.STANDARDIZED,
                    oid="1.2.840.113549.1.1.7",
                    key_size_bits=bits,
                    aliases=(f"RSA-OAEP-{bits}", f"RSAES-OAEP{bits}"),
                ),
                AlgorithmSpec(
                    algorithm_id="RSA",
                    parameter_set=f"RSAES-PKCS1-v1_5-{bits}",
                    standard_reference="RFC 8017 (PKCS #1 v1.5)",
                    primitive_role=PrimitiveRole.KEY_TRANSPORT,
                    cryptographic_mode=CryptographicMode.CLASSICAL,
                    security_purpose=(
                        f"Legacy {bits}-bit RSA PKCS #1 v1.5 key transport/encryption (distinct "
                        "scheme with no separate scheme-specific OID in RFC 8017); vulnerable to "
                        "Shor's algorithm and Bleichenbacher padding-oracle attacks."
                    ),
                    standardization_status=StandardizationStatus.DEPRECATED,
                    oid=None,
                    key_size_bits=bits,
                    aliases=(
                        f"RSAES-PKCS1V15-{bits}",
                        f"RSA-PKCS1-ENC-{bits}",
                    ),
                ),
            ]
        )
    return rsa_specs


def _build_catalog() -> tuple[AlgorithmSpec, ...]:
    specs: list[AlgorithmSpec] = [
        # --- ML-KEM (NIST FIPS 203) ---
        AlgorithmSpec(
            algorithm_id="ML-KEM",
            parameter_set="ML-KEM-512",
            standard_reference="NIST FIPS 203",
            primitive_role=PrimitiveRole.KEM,
            cryptographic_mode=CryptographicMode.POST_QUANTUM,
            security_purpose=(
                "Post-quantum key encapsulation mechanism (NIST Category 1) for shared-secret "
                "establishment prior to KDF expansion; not for bulk encryption or signing."
            ),
            standardization_status=StandardizationStatus.STANDARDIZED,
            oid="2.16.840.1.101.3.4.4.1",
            aliases=("MLKEM512", "MLKEM-512", "ID-ALG-ML-KEM-512"),
        ),
        AlgorithmSpec(
            algorithm_id="ML-KEM",
            parameter_set="ML-KEM-768",
            standard_reference="NIST FIPS 203",
            primitive_role=PrimitiveRole.KEM,
            cryptographic_mode=CryptographicMode.POST_QUANTUM,
            security_purpose=(
                "Post-quantum key encapsulation mechanism (NIST Category 3) for shared-secret "
                "establishment prior to KDF expansion; not for bulk encryption or signing."
            ),
            standardization_status=StandardizationStatus.STANDARDIZED,
            oid="2.16.840.1.101.3.4.4.2",
            aliases=("MLKEM768", "MLKEM-768", "ID-ALG-ML-KEM-768"),
        ),
        AlgorithmSpec(
            algorithm_id="ML-KEM",
            parameter_set="ML-KEM-1024",
            standard_reference="NIST FIPS 203",
            primitive_role=PrimitiveRole.KEM,
            cryptographic_mode=CryptographicMode.POST_QUANTUM,
            security_purpose=(
                "Post-quantum key encapsulation mechanism (NIST Category 5) for shared-secret "
                "establishment prior to KDF expansion; not for bulk encryption or signing."
            ),
            standardization_status=StandardizationStatus.STANDARDIZED,
            oid="2.16.840.1.101.3.4.4.3",
            aliases=("MLKEM1024", "MLKEM-1024", "ID-ALG-ML-KEM-1024"),
        ),
        # --- ML-DSA (NIST FIPS 204) ---
        AlgorithmSpec(
            algorithm_id="ML-DSA",
            parameter_set="ML-DSA-44",
            standard_reference="NIST FIPS 204",
            primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
            cryptographic_mode=CryptographicMode.POST_QUANTUM,
            security_purpose=(
                "Post-quantum lattice-based digital signature scheme (NIST Category 2) for "
                "authentication, integrity, and certificates."
            ),
            standardization_status=StandardizationStatus.STANDARDIZED,
            oid="2.16.840.1.101.3.4.3.17",
            aliases=("MLDSA44", "MLDSA-44", "ID-ML-DSA-44"),
        ),
        AlgorithmSpec(
            algorithm_id="ML-DSA",
            parameter_set="ML-DSA-65",
            standard_reference="NIST FIPS 204",
            primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
            cryptographic_mode=CryptographicMode.POST_QUANTUM,
            security_purpose=(
                "Post-quantum lattice-based digital signature scheme (NIST Category 3) for "
                "authentication, integrity, and certificates."
            ),
            standardization_status=StandardizationStatus.STANDARDIZED,
            oid="2.16.840.1.101.3.4.3.18",
            aliases=("MLDSA65", "MLDSA-65", "ID-ML-DSA-65"),
        ),
        AlgorithmSpec(
            algorithm_id="ML-DSA",
            parameter_set="ML-DSA-87",
            standard_reference="NIST FIPS 204",
            primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
            cryptographic_mode=CryptographicMode.POST_QUANTUM,
            security_purpose=(
                "Post-quantum lattice-based digital signature scheme (NIST Category 5) for "
                "authentication, integrity, and certificates."
            ),
            standardization_status=StandardizationStatus.STANDARDIZED,
            oid="2.16.840.1.101.3.4.3.19",
            aliases=("MLDSA87", "MLDSA-87", "ID-ML-DSA-87"),
        ),
        # --- SLH-DSA (NIST FIPS 205) ---
        *[
            AlgorithmSpec(
                algorithm_id="SLH-DSA",
                parameter_set=param_set,
                standard_reference="NIST FIPS 205",
                primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
                cryptographic_mode=CryptographicMode.POST_QUANTUM,
                security_purpose=(
                    f"Stateless hash-based digital signature ({desc}) for conservative "
                    "long-lived trust anchors and audit evidence."
                ),
                standardization_status=StandardizationStatus.STANDARDIZED,
                oid=oid,
                aliases=(
                    param_set.upper().replace("-", ""),
                    f"ID-{param_set.upper()}",
                ),
            )
            for param_set, oid, desc in _SLH_DSA_VARIANTS
        ],
        # --- AES-256-GCM (NIST SP 800-38D) ---
        AlgorithmSpec(
            algorithm_id="AES-256-GCM",
            parameter_set="AES-256-GCM",
            standard_reference="NIST SP 800-38D / FIPS 197",
            primitive_role=PrimitiveRole.SYMMETRIC_AEAD,
            cryptographic_mode=CryptographicMode.CLASSICAL,
            security_purpose=(
                "Symmetric authenticated encryption with associated data (256-bit key) using "
                "KDF-derived keys and unique nonces; does not provide key establishment."
            ),
            standardization_status=StandardizationStatus.STANDARDIZED,
            oid="2.16.840.1.101.3.4.1.46",
            key_size_bits=256,
            aliases=("AES256GCM", "AES256-GCM", "ID-AES256-GCM"),
        ),
        # --- X25519 (RFC 7748 / RFC 8410 / IANA TLS Supported Groups) ---
        AlgorithmSpec(
            algorithm_id="X25519",
            parameter_set="X25519",
            standard_reference="RFC 7748 / RFC 8410",
            primitive_role=PrimitiveRole.KEY_AGREEMENT,
            cryptographic_mode=CryptographicMode.CLASSICAL,
            security_purpose=(
                "Classical Curve25519 elliptic-curve Diffie-Hellman key agreement used as a "
                "classical baseline or classical component in hybrid key establishment."
            ),
            standardization_status=StandardizationStatus.STANDARDIZED,
            oid="1.3.101.110",
            tls_named_group_id="0x001d",
            key_size_bits=256,
            aliases=("CURVE25519-ECDH", "ID-X25519"),
        ),
        # --- X25519MLKEM768 (RFC 10024) ---
        AlgorithmSpec(
            algorithm_id="X25519MLKEM768",
            parameter_set="X25519MLKEM768",
            standard_reference="IETF RFC 10024 (X25519 + NIST FIPS 203 ML-KEM-768)",
            primitive_role=PrimitiveRole.HYBRID_KEY_AGREEMENT,
            cryptographic_mode=CryptographicMode.HYBRID,
            security_purpose=(
                "Hybrid TLS 1.3 key agreement combining classical X25519 ECDH with "
                "post-quantum ML-KEM-768."
            ),
            standardization_status=StandardizationStatus.STANDARDIZED,
            tls_named_group_id="0x11ec",
            aliases=("X25519-MLKEM768", "X25519-ML-KEM-768", "X25519MLKEM-768"),
        ),
        # --- Classical RSA Baselines (RFC 8017 / RFC 4055) ---
        *_build_rsa_specs(),
        # --- Classical ECDSA Curve Baselines (FIPS 186-5 / RFC 5480; digest independent) ---
        *[
            AlgorithmSpec(
                algorithm_id="ECDSA",
                parameter_set=f"ECDSA-{curve.curve_name}",
                standard_reference="NIST FIPS 186-5 / RFC 5480",
                primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
                cryptographic_mode=CryptographicMode.CLASSICAL,
                security_purpose=(
                    f"Classical elliptic-curve digital signature algorithm over NIST "
                    f"{curve.curve_name} ({curve.key_size_bits}-bit prime curve); digest scheme "
                    "is independent and unspecified unless signature OID evidence is provided."
                ),
                standardization_status=StandardizationStatus.STANDARDIZED,
                oid=curve.curve_oid,
                signature_oids=(),
                curve_name=curve.curve_name,
                curve_oid=curve.curve_oid,
                tls_named_group_id=curve.tls_named_group_id,
                key_size_bits=curve.key_size_bits,
                aliases=tuple(f"ECDSA-{alias}" for alias in curve.aliases),
            )
            for curve in EC_CURVE_CATALOG
        ],
        # --- Classical Ed25519 Baseline (RFC 8032 / RFC 8410) ---
        AlgorithmSpec(
            algorithm_id="Ed25519",
            parameter_set="Ed25519",
            standard_reference="RFC 8032 / RFC 8410",
            primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
            cryptographic_mode=CryptographicMode.CLASSICAL,
            security_purpose=(
                "Classical Edwards-curve digital signature algorithm (Ed25519); strictly for "
                "digital signatures (not ECDH key agreement) and vulnerable to Shor's algorithm."
            ),
            standardization_status=StandardizationStatus.STANDARDIZED,
            oid="1.3.101.112",
            key_size_bits=256,
            aliases=("ID-ED25519",),
        ),
    ]
    return tuple(specs)


ALGORITHM_CATALOG: tuple[AlgorithmSpec, ...] = _build_catalog()

_MULTI_SEP_RE = re.compile(r"[\s_]+")
_HYPHEN_COLLAPSE_RE = re.compile(r"-{2,}")
_SLH_DSA_PATTERN = re.compile(r"^SLH-?DSA-?(SHA2|SHAKE)-?(128|192|256)-?([SF])$")
_COMPACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^MLKEM-?(512|768|1024)$"), r"ML-KEM-\1"),
    (re.compile(r"^MLDSA-?(44|65|87)$"), r"ML-DSA-\1"),
    (re.compile(r"^AES-?256-?GCM$"), "AES-256-GCM"),
    (re.compile(r"^X25519-?ML-?KEM-?768$"), "X25519MLKEM768"),
    (re.compile(r"^ED25519$"), "Ed25519"),
    (re.compile(r"^ECDSA-?P-?(256|384|521)$"), r"ECDSA-P-\1"),
    (re.compile(r"^RSA-?(PSS|OAEP)-?(2048|3072|4096)$"), r"RSA\1-\2"),
    (re.compile(r"^RSASSA-?PSS-?(2048|3072|4096)$"), r"RSASSA-PSS-\1"),
    (re.compile(r"^RSAES-?OAEP-?(2048|3072|4096)$"), r"RSAES-OAEP-\1"),
    (
        re.compile(r"^RSASSA-?PKCS1-?V1-?5-?(2048|3072|4096)$"),
        r"RSASSA-PKCS1-v1_5-\1",
    ),
    (
        re.compile(r"^RSAES-?PKCS1-?V1-?5-?(2048|3072|4096)$"),
        r"RSAES-PKCS1-v1_5-\1",
    ),
)

_KNOWN_FAMILIES: frozenset[str] = frozenset(
    {
        "ML-KEM",
        "ML-DSA",
        "SLH-DSA",
        "RSA",
        "RSAENCRYPTION",
        "RSA-ENCRYPTION",
        "RSA-PSS",
        "RSASSA-PSS",
        "RSASSA-PKCS1-V1-5",
        "RSASSA-PKCS1V15",
        "RSA-PKCS1-V1-5",
        "RSAES-OAEP",
        "RSA-OAEP",
        "RSAES-PKCS1-V1-5",
        "RSAES-PKCS1V15",
        "ECDSA",
        "SHA256WITHRSAENCRYPTION",
        "SHA384WITHRSAENCRYPTION",
        "SHA512WITHRSAENCRYPTION",
        "1.2.840.113549.1.1.1",
        "1.2.840.113549.1.1.7",
        "1.2.840.113549.1.1.10",
        "1.2.840.113549.1.1.11",
        "1.2.840.113549.1.1.12",
        "1.2.840.113549.1.1.13",
    }
)

_RSA_SCHEME_PREFIX_BY_ALIAS: dict[str, str] = {
    "RSA": "RSA",
    "RSAENCRYPTION": "RSA",
    "RSA-ENCRYPTION": "RSA",
    "1.2.840.113549.1.1.1": "RSA",
    "RSA-PSS": "RSASSA-PSS",
    "RSASSA-PSS": "RSASSA-PSS",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "RSASSA-PKCS1-V1-5": "RSASSA-PKCS1-v1_5",
    "RSASSA-PKCS1V15": "RSASSA-PKCS1-v1_5",
    "RSA-PKCS1-V1-5": "RSASSA-PKCS1-v1_5",
    "SHA256WITHRSAENCRYPTION": "RSASSA-PKCS1-v1_5",
    "SHA384WITHRSAENCRYPTION": "RSASSA-PKCS1-v1_5",
    "SHA512WITHRSAENCRYPTION": "RSASSA-PKCS1-v1_5",
    "1.2.840.113549.1.1.11": "RSASSA-PKCS1-v1_5",
    "1.2.840.113549.1.1.12": "RSASSA-PKCS1-v1_5",
    "1.2.840.113549.1.1.13": "RSASSA-PKCS1-v1_5",
    "RSAES-OAEP": "RSAES-OAEP",
    "RSA-OAEP": "RSAES-OAEP",
    "1.2.840.113549.1.1.7": "RSAES-OAEP",
    "RSAES-PKCS1-V1-5": "RSAES-PKCS1-v1_5",
    "RSAES-PKCS1V15": "RSAES-PKCS1-v1_5",
}

_RSA_OID_SCHEME_REFINEMENT: dict[str, str] = {
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.113549.1.1.11": "RSASSA-PKCS1-v1_5",
    "1.2.840.113549.1.1.12": "RSASSA-PKCS1-v1_5",
    "1.2.840.113549.1.1.13": "RSASSA-PKCS1-v1_5",
    "1.2.840.113549.1.1.7": "RSAES-OAEP",
}


def normalize_identifier(raw: str) -> str:
    """Normalize whitespace, separators, casing, OIDs, IANA IDs, and compact aliases."""
    stripped = raw.strip()
    if not stripped:
        return ""
    if re.fullmatch(r"[0-9]+(?:\.[0-9]+)+", stripped):
        return stripped
    if re.fullmatch(r"0[xX][0-9A-Fa-f]{1,4}", stripped):
        return f"0x{int(stripped, 16):04x}"
    if re.fullmatch(r"0[xX][0-9A-Fa-f]+", stripped):
        return stripped.lower()

    upper = _MULTI_SEP_RE.sub("-", stripped.upper())
    upper = _HYPHEN_COLLAPSE_RE.sub("-", upper).strip("-")

    slh_match = _SLH_DSA_PATTERN.fullmatch(upper)
    if slh_match:
        h_func, sec_bits, variant = slh_match.groups()
        return f"SLH-DSA-{h_func}-{sec_bits}{variant.lower()}"

    for pattern, replacement in _COMPACT_PATTERNS:
        if pattern.fullmatch(upper):
            return pattern.sub(replacement, upper)
    return upper


def _build_ec_curve_index() -> dict[str, EcCurveSpec]:
    index: dict[str, EcCurveSpec] = {}
    for curve in EC_CURVE_CATALOG:
        keys = [
            normalize_identifier(curve.curve_name),
            normalize_identifier(curve.curve_oid),
            normalize_identifier(curve.tls_named_group_id),
            *(normalize_identifier(alias) for alias in curve.aliases),
        ]
        for key in keys:
            index[key] = curve
    return index


def _build_ecdsa_sig_index() -> dict[str, EcdsaSignatureSchemeSpec]:
    index: dict[str, EcdsaSignatureSchemeSpec] = {}
    for scheme in ECDSA_SIGNATURE_SCHEME_CATALOG:
        keys = [
            normalize_identifier(scheme.scheme_name),
            normalize_identifier(scheme.signature_oid),
            *(normalize_identifier(alias) for alias in scheme.aliases),
        ]
        for key in keys:
            index[key] = scheme
    return index


def _build_lookup_index() -> dict[str, AlgorithmSpec]:
    index: dict[str, AlgorithmSpec] = {}
    # Shared OIDs across RSA key sizes, curve OIDs (shared with ECDH), and TLS NamedGroup IDs
    # for curves are excluded from direct single-key algorithm lookup when ambiguous.
    for spec in ALGORITHM_CATALOG:
        keys = [
            normalize_identifier(spec.parameter_set),
            *(normalize_identifier(alias) for alias in spec.aliases),
        ]
        if spec.algorithm_id not in {"RSA", "ECDSA"}:
            if spec.oid is not None:
                keys.append(normalize_identifier(spec.oid))
            if spec.tls_named_group_id is not None:
                keys.append(normalize_identifier(spec.tls_named_group_id))
        for key in keys:
            index[key] = spec
    return index


_EC_CURVE_INDEX: dict[str, EcCurveSpec] = _build_ec_curve_index()
_ECDSA_SIG_INDEX: dict[str, EcdsaSignatureSchemeSpec] = _build_ecdsa_sig_index()
_LOOKUP_INDEX: dict[str, AlgorithmSpec] = _build_lookup_index()


def lookup_ec_curve(identifier: str) -> EcCurveSpec | None:
    """Resolve an elliptic curve from name, alias, curve OID, or TLS NamedGroup ID."""
    norm = normalize_identifier(identifier)
    if not norm:
        return None
    return _EC_CURVE_INDEX.get(norm)


def lookup_ecdsa_signature_scheme(identifier: str) -> EcdsaSignatureSchemeSpec | None:
    """Resolve an RFC 5758 ECDSA signature scheme from name, alias, or signature OID."""
    norm = normalize_identifier(identifier)
    if not norm:
        return None
    return _ECDSA_SIG_INDEX.get(norm)


def identify_incomplete_family(identifier: str) -> str | None:
    """Return canonical family name when a caller passes a bare parameterized family."""
    norm = normalize_identifier(identifier)
    if norm in _KNOWN_FAMILIES:
        if norm in _RSA_SCHEME_PREFIX_BY_ALIAS:
            return _RSA_SCHEME_PREFIX_BY_ALIAS[norm]
        return norm
    return None


def lookup_algorithm(
    identifier: str,
    *,
    parameter_set: str | None = None,
    key_size_bits: int | None = None,
    oid_or_iana_id: str | None = None,
) -> AlgorithmSpec | None:
    """Resolve an algorithm specification from canonical name, alias, OID, or IANA ID."""
    norm_id = normalize_identifier(identifier)
    if not norm_id:
        return None

    direct = _LOOKUP_INDEX.get(norm_id)

    # Generic RSA-2048/3072/4096 can be refined to PSS/PKCS1-v1_5/OAEP via OID.
    if direct is not None and direct.algorithm_id == "RSA" and oid_or_iana_id is not None:
        norm_oid = normalize_identifier(oid_or_iana_id)
        refined_prefix = _RSA_OID_SCHEME_REFINEMENT.get(norm_oid)
        if (
            refined_prefix is not None
            and direct.primitive_role == PrimitiveRole.OTHER
            and direct.key_size_bits is not None
        ):
            refined = _LOOKUP_INDEX.get(
                normalize_identifier(f"{refined_prefix}-{direct.key_size_bits}")
            )
            if refined is not None:
                direct = refined

    if parameter_set is None and key_size_bits is None:
        return direct

    norm_param = normalize_identifier(parameter_set) if parameter_set is not None else ""
    param_match = _LOOKUP_INDEX.get(norm_param) if norm_param else None

    if direct is not None:
        if norm_param:
            if param_match is not None and param_match.parameter_set != direct.parameter_set:
                return None
            curve_for_param = (
                lookup_ec_curve(norm_param) if direct.algorithm_id == "ECDSA" else None
            )
            if (
                param_match is None
                and norm_param != normalize_identifier(direct.parameter_set)
                and direct.parameter_set != norm_id
                and not (
                    direct.algorithm_id == "ECDSA"
                    and curve_for_param is not None
                    and curve_for_param.curve_name == direct.curve_name
                )
            ):
                return None
        return direct

    # Bare RSA scheme family + explicit key_size_bits (or parameter_set="2048").
    rsa_prefix = _RSA_SCHEME_PREFIX_BY_ALIAS.get(norm_id)
    if rsa_prefix is not None:
        if rsa_prefix == "RSA" and oid_or_iana_id is not None:
            norm_oid = normalize_identifier(oid_or_iana_id)
            rsa_prefix = _RSA_OID_SCHEME_REFINEMENT.get(norm_oid, rsa_prefix)
        resolved_bits = key_size_bits
        if resolved_bits is None and norm_param.isdigit():
            resolved_bits = int(norm_param)
        if resolved_bits in _RSA_KEY_SIZES:
            return _LOOKUP_INDEX.get(normalize_identifier(f"{rsa_prefix}-{resolved_bits}"))
        return None

    # Bare ECDSA + explicit curve parameter_set or curve OID (never infer curve from digest OID).
    if norm_id == "ECDSA":
        curve_from_param = lookup_ec_curve(norm_param) if norm_param else None
        if curve_from_param is not None:
            return _LOOKUP_INDEX.get(normalize_identifier(f"ECDSA-{curve_from_param.curve_name}"))
        if not norm_param and oid_or_iana_id is not None:
            norm_oid = normalize_identifier(oid_or_iana_id)
            curve_from_oid = lookup_ec_curve(norm_oid)
            # Only curve OIDs identify a curve; TLS NamedGroups are not ECDSA SPKI OIDs.
            if curve_from_oid is not None and norm_oid == curve_from_oid.curve_oid:
                return _LOOKUP_INDEX.get(normalize_identifier(f"ECDSA-{curve_from_oid.curve_name}"))
        return None

    if norm_id in _KNOWN_FAMILIES and norm_param:
        combined = normalize_identifier(f"{norm_id}-{norm_param}")
        combined_match = _LOOKUP_INDEX.get(combined)
        if combined_match is not None:
            return combined_match
        if param_match is not None and param_match.algorithm_id == norm_id:
            return param_match

    return None
