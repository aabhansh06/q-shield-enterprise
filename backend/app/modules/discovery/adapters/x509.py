"""Offline X.509 PEM and DER certificate discovery adapter."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa, x25519

from app.core.errors import ValidationDomainError
from app.core.sanitization import validate_identifier
from app.domain.types import PrimitiveRole
from app.modules.discovery.adapters.base import (
    DEFAULT_MAX_X509_BYTES,
    RawObservedAsset,
    check_raw_payload_size,
    decode_utf8_payload,
    ensure_no_private_key_material,
)
from app.modules.discovery.contracts import CryptoAssetType

_PEM_CERT_BLOCK_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+\s+-----END CERTIFICATE-----"
)

_CURVE_NAME_MAP: dict[str, tuple[str, str]] = {
    "secp256r1": ("P-256", "1.2.840.10045.3.1.7"),
    "prime256v1": ("P-256", "1.2.840.10045.3.1.7"),
    "secp384r1": ("P-384", "1.3.132.0.34"),
    "secp521r1": ("P-521", "1.3.132.0.35"),
}

_ECDSA_SIG_OID_MAP: dict[str, str] = {
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
}

_RSA_PKCS1_SIG_OIDS: dict[str, tuple[str, str]] = {
    "1.2.840.113549.1.1.11": ("sha256WithRSAEncryption", "SHA256"),
    "1.2.840.113549.1.1.12": ("sha384WithRSAEncryption", "SHA384"),
    "1.2.840.113549.1.1.13": ("sha512WithRSAEncryption", "SHA512"),
}
_RSA_PSS_SIG_OID = "1.2.840.113549.1.1.10"
_ED25519_SIG_OID = "1.3.101.112"
_ECDSA_DIGEST_MAP: dict[str, str] = {
    "1.2.840.10045.4.3.2": "SHA256",
    "1.2.840.10045.4.3.3": "SHA384",
    "1.2.840.10045.4.3.4": "SHA512",
}


def _extract_public_key_facts(
    cert: x509.Certificate,
) -> tuple[str, str | None, int | None, str | None, PrimitiveRole | None]:
    """Return (raw_algorithm_name, oid, key_size_bits, curve_name, primitive_role)."""
    try:
        public_key = cert.public_key()
    except UnsupportedAlgorithm:
        spki_oid = cert.public_key_algorithm_oid.dotted_string
        return (spki_oid, spki_oid, None, None, None)

    if isinstance(public_key, rsa.RSAPublicKey):
        bits = public_key.key_size
        return (f"RSA-{bits}", "1.2.840.113549.1.1.1", bits, None, PrimitiveRole.OTHER)

    if isinstance(public_key, ec.EllipticCurvePublicKey):
        curve = public_key.curve
        mapped = _CURVE_NAME_MAP.get(curve.name.lower())
        if mapped is not None:
            curve_name, curve_oid = mapped
            return (curve_name, curve_oid, curve.key_size, curve_name, PrimitiveRole.OTHER)
        return (
            curve.name,
            cert.public_key_algorithm_oid.dotted_string,
            curve.key_size,
            curve.name,
            None,
        )

    if isinstance(public_key, ed25519.Ed25519PublicKey):
        return ("Ed25519", "1.3.101.112", 256, None, PrimitiveRole.DIGITAL_SIGNATURE)

    if isinstance(public_key, x25519.X25519PublicKey):
        return ("X25519", "1.3.101.110", 256, None, PrimitiveRole.KEY_AGREEMENT)

    if isinstance(public_key, ed448.Ed448PublicKey):
        return ("Ed448", "1.3.101.113", 448, None, PrimitiveRole.DIGITAL_SIGNATURE)

    if isinstance(public_key, dsa.DSAPublicKey):
        return (
            f"DSA-{public_key.key_size}",
            cert.public_key_algorithm_oid.dotted_string,
            public_key.key_size,
            None,
            PrimitiveRole.DIGITAL_SIGNATURE,
        )

    spki_oid = cert.public_key_algorithm_oid.dotted_string
    return (spki_oid, spki_oid, None, None, None)


def _extract_digest_name(cert: x509.Certificate) -> str | None:
    try:
        hash_alg = cert.signature_hash_algorithm
    except UnsupportedAlgorithm:
        return None
    if hash_alg is None:
        return None
    return hash_alg.name.upper()


def _extract_signature_facts(
    cert: x509.Certificate,
) -> tuple[str, str, str | None, str | None, str | None, str | None]:
    """Return factual issuer-independent signature attributes from the certificate.

    Returns (raw_alg, sig_oid, sig_scheme, sig_scheme_label, oid_or_iana, digest_name).
    Never assigns subject public-key curve or key-size parameters to the issuer signature.
    """
    sig_oid = cert.signature_algorithm_oid.dotted_string
    digest_name = _extract_digest_name(cert)

    if sig_oid in _ECDSA_SIG_OID_MAP:
        scheme_name = _ECDSA_SIG_OID_MAP[sig_oid]
        return (
            scheme_name,
            sig_oid,
            scheme_name,
            scheme_name,
            sig_oid,
            digest_name or _ECDSA_DIGEST_MAP.get(sig_oid),
        )

    if sig_oid in _RSA_PKCS1_SIG_OIDS:
        scheme_label, default_digest = _RSA_PKCS1_SIG_OIDS[sig_oid]
        return (
            "RSASSA-PKCS1-v1_5",
            sig_oid,
            None,
            scheme_label,
            sig_oid,
            digest_name or default_digest,
        )

    if sig_oid == _RSA_PSS_SIG_OID:
        return ("RSASSA-PSS", sig_oid, None, "RSASSA-PSS", sig_oid, digest_name)

    if sig_oid == _ED25519_SIG_OID:
        return ("Ed25519", sig_oid, None, "Ed25519", sig_oid, None)

    oid_name = getattr(cert.signature_algorithm_oid, "_name", None) or sig_oid
    return (oid_name, sig_oid, None, oid_name, sig_oid, digest_name)


class X509CertificateAdapter:
    """Offline parser for PEM and DER X.509 certificates (never private keys)."""

    def __init__(self, *, max_input_bytes: int = DEFAULT_MAX_X509_BYTES) -> None:
        if max_input_bytes < 1:
            raise ValidationDomainError("max_input_bytes must be >= 1.")
        self._max_input_bytes = max_input_bytes

    def discover(
        self,
        payload: bytes | str,
        *,
        source_location: str,
        observed_at: datetime | None = None,
    ) -> list[RawObservedAsset]:
        """Parse one or more PEM certificates or a single DER certificate into observations."""
        clean_location = validate_identifier(
            source_location, field_name="source_location", max_length=512
        )
        if not isinstance(payload, bytes | str):
            raise ValidationDomainError("X.509 certificate payload must be PEM text or DER bytes.")
        check_raw_payload_size(
            payload, max_bytes=self._max_input_bytes, source_label=clean_location
        )
        timestamp = observed_at if observed_at is not None else datetime.now(UTC)

        certs: list[x509.Certificate]
        source_type: str
        if isinstance(payload, str):
            ensure_no_private_key_material(payload, source_label=clean_location)
            certs = self._load_pem_certs(payload.encode("utf-8"), source_location=clean_location)
            source_type = "x509_pem"
        else:
            if b"-----BEGIN " in payload:
                decoded = decode_utf8_payload(payload, source_label=clean_location)
                ensure_no_private_key_material(decoded, source_label=clean_location)
                certs = self._load_pem_certs(payload, source_location=clean_location)
                source_type = "x509_pem"
            else:
                certs = [self._load_der_cert(payload, source_location=clean_location)]
                source_type = "x509_der"

        observations: list[RawObservedAsset] = []
        for idx, cert in enumerate(certs):
            observations.extend(
                self._cert_to_observations(
                    cert,
                    cert_index=idx,
                    source_type=source_type,
                    source_location=clean_location,
                    observed_at=timestamp,
                )
            )
        return observations

    def _load_pem_certs(self, pem_bytes: bytes, *, source_location: str) -> list[x509.Certificate]:
        text = decode_utf8_payload(pem_bytes, source_label=source_location)
        ensure_no_private_key_material(text, source_label=source_location)
        if "PRIVATE KEY" in text.upper():
            raise ValidationDomainError(
                f"Private key material is forbidden in discovery input '{source_location}'."
            )
        blocks = _PEM_CERT_BLOCK_RE.findall(text)
        if not blocks:
            raise ValidationDomainError(
                f"No valid PEM X.509 certificate blocks found in '{source_location}'."
            )
        try:
            certs = x509.load_pem_x509_certificates(pem_bytes)
        except Exception as exc:
            raise ValidationDomainError(
                f"Malformed PEM X.509 certificate in '{source_location}'."
            ) from exc
        if not certs:
            raise ValidationDomainError(f"No certificates decoded from '{source_location}'.")
        return certs

    def _load_der_cert(self, der_bytes: bytes, *, source_location: str) -> x509.Certificate:
        if not der_bytes:
            raise ValidationDomainError(f"Empty DER certificate payload in '{source_location}'.")
        try:
            return x509.load_der_x509_certificate(der_bytes)
        except Exception as exc:
            raise ValidationDomainError(
                f"Malformed DER X.509 certificate in '{source_location}'."
            ) from exc

    def _cert_to_observations(
        self,
        cert: x509.Certificate,
        *,
        cert_index: int,
        source_type: str,
        source_location: str,
        observed_at: datetime,
    ) -> list[RawObservedAsset]:
        fingerprint = cert.fingerprint(hashes.SHA256()).hex().lower()
        serial_hex = format(cert.serial_number, "x")
        subject = cert.subject.rfc4514_string() or "CN=unknown"
        issuer = cert.issuer.rfc4514_string() or "CN=unknown"
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc

        pk_alg, pk_oid, pk_bits, pk_curve, pk_role = _extract_public_key_facts(cert)

        (
            sig_alg,
            sig_oid,
            sig_scheme,
            sig_scheme_label,
            sig_oid_or_iana,
            sig_digest,
        ) = _extract_signature_facts(cert)

        pub_ref = f"pubkey:{fingerprint[:16]}:{cert_index}"
        cert_ref = f"cert:{fingerprint[:16]}:{cert_index}"
        loc_suffix = f"{source_location}#cert[{cert_index}]"

        public_key_obs = RawObservedAsset(
            bom_ref=pub_ref,
            asset_type=CryptoAssetType.PUBLIC_KEY,
            source_type=source_type,
            source_location=loc_suffix,
            observed_at=observed_at,
            is_inferred=False,
            raw_algorithm_name=pk_alg,
            usage_context="tls_certificate",
            primitive_role=pk_role,
            oid_or_iana_id=pk_oid,
            key_size_bits=pk_bits,
            curve_name=pk_curve,
            cert_subject=subject[:512],
            cert_issuer=issuer[:512],
            cert_serial_number=serial_hex[:128],
            cert_not_before=not_before,
            cert_not_after=not_after,
            cert_sha256_fingerprint=fingerprint,
            evidence_metadata={
                "component": "subject_public_key_info",
                "spki_oid": cert.public_key_algorithm_oid.dotted_string,
                "cert_index": cert_index,
            },
        )

        basic_constraints_ca: bool | None = None
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            basic_constraints_ca = bool(bc.ca)
        except x509.ExtensionNotFound:
            basic_constraints_ca = None

        sig_evidence: dict[str, Any] = {
            "component": "certificate_signature",
            "signature_oid": sig_oid,
            "cert_index": cert_index,
            "issuer_key_verified": False,
        }
        if basic_constraints_ca is not None:
            sig_evidence["basic_constraints_ca"] = basic_constraints_ca
        if sig_scheme_label is not None:
            sig_evidence["signature_scheme_name"] = sig_scheme_label
        if sig_digest is not None:
            sig_evidence["signature_digest"] = sig_digest

        cert_sig_obs = RawObservedAsset(
            bom_ref=cert_ref,
            related_refs=(pub_ref,),
            asset_type=CryptoAssetType.CERTIFICATE,
            source_type=source_type,
            source_location=loc_suffix,
            observed_at=observed_at,
            is_inferred=False,
            raw_algorithm_name=sig_alg,
            usage_context="certificate_signature",
            primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
            oid_or_iana_id=sig_oid_or_iana,
            key_size_bits=None,
            curve_name=None,
            signature_scheme=sig_scheme,
            signature_oid=sig_oid,
            cert_subject=subject[:512],
            cert_issuer=issuer[:512],
            cert_serial_number=serial_hex[:128],
            cert_not_before=not_before,
            cert_not_after=not_after,
            cert_sha256_fingerprint=fingerprint,
            evidence_metadata=sig_evidence,
        )
        return [cert_sig_obs, public_key_obs]
