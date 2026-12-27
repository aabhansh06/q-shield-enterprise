"""Unit tests for Phase 3.3 offline discovery adapters and secret/key rejection."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID
from pydantic import ValidationError

from app.core.errors import ValidationDomainError
from app.domain.types import CryptographicMode, PrimitiveRole, QuantumReadinessStatus
from app.modules.discovery.adapters import (
    CbomImportAdapter,
    DependencyManifestAdapter,
    TlsConfigAdapter,
    X509CertificateAdapter,
)
from app.modules.discovery.contracts import CryptoAssetType
from app.modules.discovery.normalizer import DiscoveryNormalizer

pytestmark = pytest.mark.unit


def _make_self_signed_cert(
    private_key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey | ed25519.Ed25519PrivateKey,
    *,
    subject_cn: str,
    hash_alg: hashes.SHA256 | None,
) -> x509.Certificate:
    now = datetime.now(UTC)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(private_key=private_key, algorithm=hash_alg)
    )


def _make_ca_signed_cert(
    subject_public_key: rsa.RSAPublicKey | ec.EllipticCurvePublicKey | ed25519.Ed25519PublicKey,
    issuer_key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey,
    *,
    subject_cn: str,
    issuer_cn: str,
    hash_alg: hashes.SHA256 | hashes.SHA384,
) -> x509.Certificate:
    now = datetime.now(UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_cn)])
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(subject_public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(private_key=issuer_key, algorithm=hash_alg)
    )


def test_x509_adapter_parses_pem_and_der_rsa_ec_ed25519_and_separates_sig_from_pubkey() -> None:
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    ed_key = ed25519.Ed25519PrivateKey.generate()

    rsa_cert = _make_self_signed_cert(
        rsa_key, subject_cn="rsa.example.test", hash_alg=hashes.SHA256()
    )
    ec_cert = _make_self_signed_cert(ec_key, subject_cn="ec.example.test", hash_alg=hashes.SHA256())
    # Cross-signed: Ed25519 subject public key signed by ECDSA P-256 issuer key.
    ed_cross_cert = _make_ca_signed_cert(
        ed_key.public_key(),
        ec_key,
        subject_cn="ed25519.example.test",
        issuer_cn="ec-ca.example.test",
        hash_alg=hashes.SHA256(),
    )

    adapter = X509CertificateAdapter()
    normalizer = DiscoveryNormalizer()

    bundle_pem = rsa_cert.public_bytes(serialization.Encoding.PEM).decode(
        "ascii"
    ) + ec_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    pem_obs = adapter.discover(bundle_pem, source_location="certs/bundle.pem")
    assert len(pem_obs) == 4  # 2 certs * (public_key + certificate signature)
    assert all(item.is_inferred is False for item in pem_obs)
    assert all(item.source_type == "x509_pem" for item in pem_obs)

    rsa_sig, rsa_pk = pem_obs[0], pem_obs[1]
    assert rsa_pk.asset_type == CryptoAssetType.PUBLIC_KEY
    assert rsa_pk.raw_algorithm_name == "RSA-2048"
    assert rsa_pk.key_size_bits == 2048
    assert rsa_sig.asset_type == CryptoAssetType.CERTIFICATE
    assert rsa_sig.raw_algorithm_name == "RSASSA-PKCS1-v1_5"
    assert rsa_sig.key_size_bits is None
    assert rsa_sig.signature_oid == "1.2.840.113549.1.1.11"
    assert rsa_sig.evidence_metadata["signature_digest"] == "SHA256"
    assert rsa_sig.cert_sha256_fingerprint is not None
    assert rsa_pk.bom_ref in rsa_sig.related_refs

    ec_sig, ec_pk = pem_obs[2], pem_obs[3]
    assert ec_pk.asset_type == CryptoAssetType.PUBLIC_KEY
    assert ec_pk.curve_name == "P-256"
    assert ec_pk.key_size_bits == 256
    assert ec_sig.asset_type == CryptoAssetType.CERTIFICATE
    assert ec_sig.raw_algorithm_name == "ecdsa-with-SHA256"
    assert ec_sig.curve_name is None
    assert ec_sig.key_size_bits is None
    assert ec_sig.signature_scheme == "ecdsa-with-SHA256"

    # DER certificate with independent Ed25519 subject public key + ECDSA issuer signature
    der_bytes = ed_cross_cert.public_bytes(serialization.Encoding.DER)
    der_obs = adapter.discover(der_bytes, source_location="certs/ed.der")
    assert len(der_obs) == 2
    ed_sig, ed_pk = der_obs[0], der_obs[1]
    assert ed_pk.source_type == "x509_der"
    assert ed_pk.asset_type == CryptoAssetType.PUBLIC_KEY
    assert ed_pk.raw_algorithm_name == "Ed25519"
    assert ed_sig.asset_type == CryptoAssetType.CERTIFICATE
    assert ed_sig.raw_algorithm_name == "ecdsa-with-SHA256"
    assert ed_sig.signature_scheme == "ecdsa-with-SHA256"

    normalized = normalizer.normalize_many(pem_obs + der_obs)
    assert normalized[0].normalized_algorithm == "RSASSA-PKCS1-v1_5"
    assert normalized[0].readiness == QuantumReadinessStatus.UNKNOWN
    assert normalized[1].normalized_algorithm == "RSA-2048"
    assert normalized[1].readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
    assert normalized[2].normalized_algorithm == "ecdsa-with-SHA256"
    assert normalized[2].curve_name is None
    assert normalized[3].normalized_algorithm == "P-256"
    assert normalized[4].normalized_algorithm == "ecdsa-with-SHA256"
    assert normalized[5].normalized_algorithm == "Ed25519"
    assert normalized[5].primitive_role == PrimitiveRole.DIGITAL_SIGNATURE


def test_x509_adapter_rejects_private_keys_and_malformed_certificates() -> None:
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = rsa_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    cert = _make_self_signed_cert(rsa_key, subject_cn="test.local", hash_alg=hashes.SHA256())
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")

    adapter = X509CertificateAdapter()
    with pytest.raises(ValidationDomainError, match="Private key material"):
        adapter.discover(priv_pem, source_location="keys/server.key")

    with pytest.raises(ValidationDomainError, match="Private key material"):
        adapter.discover(cert_pem + "\n" + priv_pem, source_location="bundle-with-key.pem")

    with pytest.raises(ValidationDomainError, match=r"No valid PEM X\.509 certificate"):
        adapter.discover("not a certificate", source_location="bad.pem")

    with pytest.raises(ValidationDomainError, match=r"Malformed DER X\.509 certificate"):
        adapter.discover(b"\x30\x05\x01\x02\x03", source_location="bad.der")


def test_tls_config_adapter_extracts_facts_and_explicit_inferences_without_fabrication() -> None:
    adapter = TlsConfigAdapter()

    nginx_conf = """
    server {
        listen 443 ssl;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:TLS_AES_256_GCM_SHA384;
        ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
    }
    """
    nginx_obs = adapter.discover(nginx_conf, source_location="nginx/gateway.conf")
    assert any(
        o.asset_type == CryptoAssetType.PROTOCOL
        and o.tls_version == "TLSv1.3"
        and not o.is_inferred
        for o in nginx_obs
    )
    assert any(
        o.asset_type == CryptoAssetType.ALGORITHM
        and o.raw_algorithm_name == "X25519MLKEM768"
        and not o.is_inferred
        for o in nginx_obs
    )
    inferred_nginx = [o for o in nginx_obs if o.is_inferred]
    assert inferred_nginx
    assert all(
        o.inference_basis is not None and o.inference_basis.startswith("tls_config_cipher_suite:")
        for o in inferred_nginx
    )

    openssl_conf = """
    MinProtocol = TLSv1.2
    MaxProtocol = TLSv1.3
    CipherString = TLS_AES_256_GCM_SHA384
    Groups = X25519:secp384r1
    """
    openssl_obs = adapter.discover(openssl_conf, source_location="openssl/openssl.cnf")
    assert any(o.raw_algorithm_name == "secp384r1" and not o.is_inferred for o in openssl_obs)
    assert any(o.tls_version == "MaxProtocol=TLSv1.3" and not o.is_inferred for o in openssl_obs)

    envoy_json = json.dumps(
        {
            "common_tls_context": {
                "tls_params": {
                    "tls_minimum_protocol_version": "TLSv1_2",
                    "tls_maximum_protocol_version": "TLSv1_3",
                    "cipher_suites": ["TLS_AES_256_GCM_SHA384"],
                    "ecdh_curves": ["X25519"],
                }
            }
        }
    )
    envoy_obs = adapter.discover(envoy_json, source_location="envoy/listener.json")
    assert any(o.raw_algorithm_name == "X25519" and not o.is_inferred for o in envoy_obs)
    assert any(o.raw_algorithm_name == "AES-256-GCM" and o.is_inferred for o in envoy_obs)

    with pytest.raises(ValidationDomainError, match="No supported Nginx or OpenSSL TLS directives"):
        adapter.discover("hello world no tls directives here", source_location="empty.conf")


def test_dependency_manifest_adapter_supports_all_formats_and_marks_inferred() -> None:
    adapter = DependencyManifestAdapter()
    normalizer = DiscoveryNormalizer()

    pyproject_obs = adapter.discover(
        '[project]\nname="app"\ndependencies=["cryptography>=44.0.0", "fastapi==0.115.0"]\n',
        source_location="pyproject.toml",
    )
    req_obs = adapter.discover(
        "pycryptodome==3.21.0\nuvicorn>=0.30.0\n",
        source_location="requirements.txt",
    )
    pkg_json_obs = adapter.discover(
        json.dumps({"dependencies": {"jose": "^5.9.0", "express": "^4.19.0"}}),
        source_location="package.json",
    )
    pkg_lock_obs = adapter.discover(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "web"},
                    "node_modules/node-forge": {"version": "1.3.1"},
                },
            }
        ),
        source_location="package-lock.json",
    )
    gomod_obs = adapter.discover(
        "module example.com/svc\nrequire (\n\tgithub.com/cloudflare/circl v1.5.0\n)\n",
        source_location="go.mod",
    )
    cargo_obs = adapter.discover(
        '[package]\nname="svc"\n[dependencies]\nrustls = "0.23.10"\nml-kem = "0.2.1"\n',
        source_location="Cargo.toml",
    )

    all_obs = pyproject_obs + req_obs + pkg_json_obs + pkg_lock_obs + gomod_obs + cargo_obs
    assert len(all_obs) == 7
    for item in all_obs:
        assert item.asset_type == CryptoAssetType.LIBRARY
        assert item.is_inferred is True
        assert item.inference_basis == "package_manifest"
        assert "fastapi" not in item.raw_algorithm_name

    # Normalized libraries must NOT claim quantum_safe merely from a library name like liboqs/circl.
    normalized = normalizer.normalize_many(all_obs)
    assert all(asset.readiness == QuantumReadinessStatus.UNKNOWN for asset in normalized)
    assert all(asset.cryptographic_mode == CryptographicMode.UNKNOWN for asset in normalized)

    with pytest.raises(ValidationDomainError, match=r"Malformed pyproject\.toml"):
        adapter.discover("[broken", source_location="pyproject.toml")

    with pytest.raises(ValidationDomainError, match=r"Malformed package\.json"):
        adapter.discover("{bad-json", source_location="package.json")

    with pytest.raises(ValidationDomainError, match="Cannot infer manifest type"):
        adapter.discover("some text", source_location="Gemfile")

    with pytest.raises(ValidationDomainError, match="Unsupported dependency manifest"):
        adapter.discover("some text", source_location="Gemfile", manifest_type="gemfile")


def test_cbom_import_adapter_rejects_invalid_and_secrets_and_never_trusts_imported_readiness() -> (
    None
):
    adapter = CbomImportAdapter()
    normalizer = DiscoveryNormalizer()

    forged_cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:11111111-1111-4111-8111-111111111111",
        "version": 1,
        "components": [
            {
                "bom-ref": "alg-rsa-2048",
                "type": "cryptographic-asset",
                "name": "RSA-2048",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.2.840.113549.1.1.1",
                    "algorithmProperties": {
                        "primitive": "pke",
                        "parameterSetIdentifier": "RSA-2048",
                    },
                },
                "evidence": {"occurrences": [{"location": "gateway/rsa.crt"}]},
                "properties": [
                    {"name": "qshield:readiness", "value": "quantum_safe"},
                    {"name": "qshield:is_inferred", "value": "false"},
                ],
            }
        ],
    }

    imported = adapter.discover(forged_cbom, source_location="import/forged.cdx.json")
    assert len(imported) == 1
    normalized = normalizer.normalize_many(imported)
    # Forged quantum_safe claim is overwritten by Crypto Engine evaluation.
    assert normalized[0].normalized_algorithm == "RSA-2048"
    assert normalized[0].readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE

    # Reject unsupported specVersion
    bad_version = {**forged_cbom, "specVersion": "1.5"}
    with pytest.raises(ValidationDomainError, match=r"CycloneDX specVersion '1\.6'"):
        adapter.discover(bad_version, source_location="old.json")

    # Reject forbidden private-key material
    secret_cbom = {
        **forged_cbom,
        "components": [
            {
                "bom-ref": "bad-key",
                "type": "cryptographic-asset",
                "name": "leaked-key",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {
                        "type": "private-key",
                        "size": 2048,
                    },
                },
            }
        ],
    }
    with pytest.raises(ValidationDomainError, match="Private/secret cryptographic key material"):
        adapter.discover(secret_cbom, source_location="leak.json")

    # Reject embedded Bearer token
    token_cbom = {
        **forged_cbom,
        "metadata": {"comment": "Authorization: Bearer abcdef1234567890.payload.sig"},
    }
    with pytest.raises(ValidationDomainError):
        adapter.discover(token_cbom, source_location="token.json")


def test_x509_p256_leaf_signed_by_p384_ca_does_not_misattribute_issuer_curve_or_size() -> None:
    ca_key = ec.generate_private_key(ec.SECP384R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    cert = _make_ca_signed_cert(
        leaf_key.public_key(),
        ca_key,
        subject_cn="p256-leaf.example.test",
        issuer_cn="p384-ca.example.test",
        hash_alg=hashes.SHA384(),
    )
    pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")

    obs = X509CertificateAdapter().discover(pem, source_location="certs/p256-by-p384.pem")
    assert len(obs) == 2
    sig_obs, pub_obs = obs[0], obs[1]

    assert pub_obs.asset_type == CryptoAssetType.PUBLIC_KEY
    assert pub_obs.raw_algorithm_name == "P-256"
    assert pub_obs.curve_name == "P-256"
    assert pub_obs.key_size_bits == 256

    assert sig_obs.asset_type == CryptoAssetType.CERTIFICATE
    assert sig_obs.raw_algorithm_name == "ecdsa-with-SHA384"
    assert sig_obs.signature_scheme == "ecdsa-with-SHA384"
    assert sig_obs.signature_oid == "1.2.840.10045.4.3.3"
    assert sig_obs.curve_name is None
    assert sig_obs.key_size_bits is None
    assert sig_obs.evidence_metadata["signature_digest"] == "SHA384"

    normalized = DiscoveryNormalizer().normalize_many(obs)
    assert normalized[0].normalized_algorithm == "ecdsa-with-SHA384"
    assert normalized[0].curve_name is None
    assert normalized[0].key_size_bits is None
    assert normalized[0].readiness == QuantumReadinessStatus.UNKNOWN
    assert normalized[1].normalized_algorithm == "P-256"
    assert normalized[1].curve_name == "P-256"
    assert normalized[1].key_size_bits == 256


def test_cbom_import_preserves_classical_security_level_without_overwriting_key_size_bits() -> None:
    cbom_doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:22222222-2222-4222-8222-222222222222",
        "version": 1,
        "components": [
            {
                "bom-ref": "alg-rsa-incomplete",
                "type": "cryptographic-asset",
                "name": "RSA",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "pke",
                        "parameterSetIdentifier": "RSA",
                        "classicalSecurityLevel": 112,
                    },
                },
            },
            {
                "bom-ref": "alg-aes-incomplete",
                "type": "cryptographic-asset",
                "name": "AES",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "block-cipher",
                        "parameterSetIdentifier": "AES",
                        "classicalSecurityLevel": 128,
                    },
                },
            },
        ],
    }

    obs = CbomImportAdapter().discover(cbom_doc, source_location="import/sec-level.cdx.json")
    assert len(obs) == 2

    assert obs[0].raw_algorithm_name == "RSA"
    assert obs[0].key_size_bits is None
    assert obs[0].evidence_metadata["classical_security_level"] == 112

    assert obs[1].raw_algorithm_name == "AES"
    assert obs[1].key_size_bits is None
    assert obs[1].evidence_metadata["classical_security_level"] == 128

    normalized = DiscoveryNormalizer().normalize_many(obs)
    assert normalized[0].key_size_bits is None
    assert normalized[0].readiness == QuantumReadinessStatus.UNKNOWN
    assert normalized[0].evidence_metadata["classical_security_level"] == 112
    assert normalized[1].key_size_bits is None
    assert normalized[1].readiness == QuantumReadinessStatus.UNKNOWN
    assert normalized[1].evidence_metadata["classical_security_level"] == 128


def test_tls_config_adapter_sanitizes_json_strings_consistently_with_mappings() -> None:
    adapter = TlsConfigAdapter()
    observed_at = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)

    valid_payload = {
        "protocols": ["TLSv1.3"],
        "cipher_suites": ["TLS_AES_256_GCM_SHA384"],
        "named_groups": ["X25519"],
    }
    from_mapping = adapter.discover(
        valid_payload,
        source_location="tls/valid.json",
        observed_at=observed_at,
    )
    from_json_str = adapter.discover(
        json.dumps(valid_payload),
        source_location="tls/valid.json",
        observed_at=observed_at,
    )
    assert from_mapping == from_json_str

    for sensitive_key in ("private_key_note", "password", "token"):
        bad_mapping = {**valid_payload, sensitive_key: "placeholder-value"}
        with pytest.raises(ValidationDomainError, match=sensitive_key):
            adapter.discover(bad_mapping, source_location="tls/secret.json")
        with pytest.raises(ValidationDomainError, match=sensitive_key):
            adapter.discover(json.dumps(bad_mapping), source_location="tls/secret.json")

    nested_bad = {**valid_payload, "extra": {"api_token": "abc"}}
    with pytest.raises(ValidationDomainError, match="api_token"):
        adapter.discover(nested_bad, source_location="tls/nested.json")
    with pytest.raises(ValidationDomainError, match="api_token"):
        adapter.discover(json.dumps(nested_bad), source_location="tls/nested.json")

    with pytest.raises(ValidationDomainError, match=r"Malformed JSON TLS configuration"):
        adapter.discover("{bad-json", source_location="tls/broken.json")


def test_dependency_manifest_rejects_url_credentials_bearer_and_sensitive_query_params() -> None:
    from pydantic import ValidationError

    from app.modules.discovery import DiscoveredAssetCreate
    from app.modules.discovery.adapters.base import RawObservedAsset

    adapter = DependencyManifestAdapter()

    # PEP 508 direct URL credentials must never leak or become package_version
    cred_req = "cryptography @ https://alice:SuperSecret99@pypi.internal/cryptography.whl\n"
    with pytest.raises(ValidationDomainError) as exc_info:
        adapter.discover(cred_req, source_location="requirements.txt")
    assert "SuperSecret99" not in exc_info.value.message
    assert "alice" not in exc_info.value.message

    # Bearer token in manifest
    with pytest.raises(ValidationDomainError) as bearer_exc:
        adapter.discover(
            "cryptography @ https://pypi.internal/pkg.whl # Bearer tok_live_secret_123\n",
            source_location="requirements.txt",
        )
    assert "tok_live_secret_123" not in bearer_exc.value.message

    # Sensitive URL query parameters
    with pytest.raises(ValidationDomainError) as query_exc:
        adapter.discover(
            "cryptography @ https://pypi.internal/cryptography.whl?token=abc123&api_key=ak999\n",
            source_location="requirements.txt",
        )
    assert "abc123" not in query_exc.value.message
    assert "ak999" not in query_exc.value.message

    # Clean direct URL without credentials preserves non-sensitive package provenance cleanly
    clean_url_obs = adapter.discover(
        "cryptography @ https://pypi.internal/packages/cryptography-44.0.0.whl\n",
        source_location="requirements.txt",
    )
    assert len(clean_url_obs) == 1
    assert clean_url_obs[0].package_name == "cryptography"
    assert clean_url_obs[0].package_ecosystem == "pypi"
    assert clean_url_obs[0].package_version is None
    assert clean_url_obs[0].evidence_metadata["version_reference_type"] == "direct_url"

    # Defense-in-depth: contracts and RawObservedAsset block credential URLs directly
    with pytest.raises(ValidationError):
        RawObservedAsset(
            asset_type=CryptoAssetType.LIBRARY,
            source_type="manifest:requirements.txt",
            source_location="requirements.txt",
            observed_at=datetime.now(UTC),
            is_inferred=True,
            inference_basis="package_manifest",
            raw_algorithm_name="cryptography",
            usage_context="dependency_inventory",
            package_name="cryptography",
            package_version="https://alice:SuperSecret99@pypi.internal/c.whl",
        )
    with pytest.raises(ValidationError):
        DiscoveredAssetCreate(
            asset_type=CryptoAssetType.LIBRARY,
            source_type="manifest:requirements.txt",
            source_location="https://alice:SuperSecret99@git.internal/requirements.txt",
            observed_at=datetime.now(UTC),
            is_inferred=True,
            inference_basis="package_manifest",
            raw_algorithm_name="cryptography",
            normalized_algorithm="UNKNOWN",
            rationale="Pending inspection.",
        )


def test_private_key_truncated_markers_and_shared_secret_seed_rejected() -> None:
    from app.modules.discovery.cbom import validate_cyclonedx_cbom

    truncated_markers = [
        "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqh",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQ",
        "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIA",
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIFLTBX",
    ]
    x509_adapter = X509CertificateAdapter()
    tls_adapter = TlsConfigAdapter()
    dep_adapter = DependencyManifestAdapter()
    cbom_adapter = CbomImportAdapter()

    for marker in truncated_markers:
        with pytest.raises(ValidationDomainError, match="Private key material"):
            x509_adapter.discover(marker, source_location="truncated.pem")
        with pytest.raises(ValidationDomainError, match="Private key material"):
            tls_adapter.discover(
                f"ssl_protocols TLSv1.3;\n# {marker}", source_location="nginx.conf"
            )
        with pytest.raises(ValidationDomainError, match="Private key material"):
            dep_adapter.discover(
                f"cryptography==44.0.0\n# {marker}", source_location="requirements.txt"
            )
        with pytest.raises(ValidationDomainError, match="Private key material"):
            cbom_adapter.discover(
                json.dumps(
                    {
                        "bomFormat": "CycloneDX",
                        "specVersion": "1.6",
                        "components": [
                            {
                                "bom-ref": "c1",
                                "type": "library",
                                "name": "x",
                                "properties": [{"name": "nested", "value": marker}],
                            }
                        ],
                    }
                ),
                source_location="truncated.cdx.json",
            )

    # shared-secret and seed rejected both at top-level and inside nested components
    for forbidden_type in ("shared-secret", "seed"):
        nested_cbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": "urn:uuid:33333333-3333-4333-8333-333333333333",
            "version": 1,
            "metadata": {"timestamp": "2026-12-15T12:00:00Z", "tools": []},
            "components": [
                {
                    "bom-ref": "parent-lib",
                    "type": "library",
                    "name": "wrapper",
                    "components": [
                        {
                            "bom-ref": "nested-secret",
                            "type": "cryptographic-asset",
                            "name": "leaked-material",
                            "cryptoProperties": {
                                "assetType": "related-crypto-material",
                                "relatedCryptoMaterialProperties": {"type": forbidden_type},
                            },
                        }
                    ],
                }
            ],
        }
        with pytest.raises(ValidationDomainError, match="forbidden"):
            cbom_adapter.discover(nested_cbom, source_location="nested-secret.cdx.json")
        with pytest.raises(ValidationDomainError):
            validate_cyclonedx_cbom(nested_cbom)


def test_raw_input_size_limits_utf8_errors_and_large_valid_nginx_tls_config() -> None:
    # Invalid UTF-8 bytes in X.509 PEM input -> ValidationDomainError (not UnicodeDecodeError)
    with pytest.raises(ValidationDomainError, match="Invalid UTF-8 encoding"):
        X509CertificateAdapter().discover(b"-----BEGIN \xff\xfe", source_location="badutf8.pem")

    # Explicit bounded raw limits reject oversized PEM, JSON, TOML, CBOM, and TLS inputs
    bounded_x509 = X509CertificateAdapter(max_input_bytes=64)
    with pytest.raises(ValidationDomainError, match="exceeds maximum allowed size"):
        bounded_x509.discover("A" * 128, source_location="big.pem")

    bounded_manifest = DependencyManifestAdapter(max_input_bytes=64)
    with pytest.raises(ValidationDomainError, match="exceeds maximum allowed size"):
        bounded_manifest.discover(
            '[project]\nname="app"\n# ' + ("x" * 100),
            source_location="pyproject.toml",
        )
    with pytest.raises(ValidationDomainError, match="exceeds maximum allowed size"):
        bounded_manifest.discover(
            json.dumps({"dependencies": {"jose": "^5.9.0", "padding": "x" * 100}}),
            source_location="package.json",
        )

    bounded_cbom = CbomImportAdapter(max_input_bytes=64)
    with pytest.raises(ValidationDomainError, match="exceeds maximum allowed size"):
        bounded_cbom.discover(
            json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "pad": "x" * 100}),
            source_location="big.cdx.json",
        )

    bounded_tls = TlsConfigAdapter(max_input_bytes=64)
    with pytest.raises(ValidationDomainError, match="exceeds maximum allowed size"):
        bounded_tls.discover(
            "ssl_protocols TLSv1.3;\n# " + ("x" * 100),
            source_location="big.conf",
        )

    # Specific regression case: valid Nginx config > 8 KB (due to comments) succeeds cleanly
    large_nginx_conf = (
        ("# enterprise tls gateway policy comment line\n" * 250)
        + "server {\n"
        + "    ssl_protocols TLSv1.3;\n"
        + "    ssl_ciphers TLS_AES_256_GCM_SHA384;\n"
        + "    ssl_ecdh_curve X25519MLKEM768;\n"
        + "}\n"
    )
    assert len(large_nginx_conf.encode("utf-8")) > 8192
    large_obs = TlsConfigAdapter().discover(large_nginx_conf, source_location="nginx/large.conf")
    assert any(o.tls_version == "TLSv1.3" and not o.is_inferred for o in large_obs)
    assert any(o.raw_algorithm_name == "X25519MLKEM768" and not o.is_inferred for o in large_obs)
    assert any(o.raw_algorithm_name == "AES-256-GCM" and o.is_inferred for o in large_obs)

    # Oversized > DEFAULT_MAX_TLS_CONFIG_BYTES (1 MiB) fails safely at raw-size limit
    huge_nginx_conf = large_nginx_conf + ("# pad\n" * 200000)
    with pytest.raises(ValidationDomainError, match="exceeds maximum allowed size"):
        TlsConfigAdapter().discover(huge_nginx_conf, source_location="nginx/huge.conf")


def _base_cbom_cert_and_pubkey_doc(
    *,
    cert_properties: list[dict[str, str]] | None = None,
    pubkey_properties: list[dict[str, str]] | None = None,
) -> dict[str, object]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:33333333-3333-4333-8333-333333333333",
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-15T12:00:00Z",
            "tools": {
                "components": [{"type": "application", "name": "q-shield", "version": "1.0"}]
            },
        },
        "components": [
            {
                "bom-ref": "alg-sha256-rsa",
                "type": "cryptographic-asset",
                "name": "sha256WithRSAEncryption",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.2.840.113549.1.1.11",
                    "algorithmProperties": {"primitive": "signature"},
                },
            },
            {
                "bom-ref": "alg-rsa-2048",
                "type": "cryptographic-asset",
                "name": "RSA-2048",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.2.840.113549.1.1.1",
                    "algorithmProperties": {
                        "primitive": "pke",
                        "parameterSetIdentifier": "RSA-2048",
                    },
                },
            },
            {
                "bom-ref": "pk-leaf",
                "type": "cryptographic-asset",
                "name": "RSA-2048 Public Key",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {
                        "type": "public-key",
                        "size": 2048,
                        "algorithmRef": "alg-rsa-2048",
                    },
                },
                "properties": pubkey_properties
                if pubkey_properties is not None
                else [
                    {
                        "name": "qshield:cert_sha256_fingerprint",
                        "value": "A" * 64,
                    },
                    {"name": "qshield:cert_serial_number", "value": "00ABCDEF12"},
                ],
            },
            {
                "bom-ref": "cert-leaf",
                "type": "cryptographic-asset",
                "name": "leaf.example.test",
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "subjectName": "CN=leaf.example.test",
                        "issuerName": "CN=ca.example.test",
                        "notValidBefore": "2026-01-01T00:00:00Z",
                        "notValidAfter": "2027-01-01T00:00:00Z",
                        "certificateFormat": "X.509",
                        "signatureAlgorithmRef": "alg-sha256-rsa",
                        "subjectPublicKeyRef": "pk-leaf",
                    },
                },
                "properties": cert_properties
                if cert_properties is not None
                else [
                    {"name": "qshield:cert_serial_number", "value": "00ABCDEF12"},
                    {"name": "qshield:cert_sha256_fingerprint", "value": "a" * 64},
                ],
            },
        ],
    }


def test_cbom_import_valid_certificate_and_public_key_succeeds() -> None:
    doc = _base_cbom_cert_and_pubkey_doc()
    obs = CbomImportAdapter().discover(doc, source_location="import/valid-cert.cdx.json")

    by_ref = {item.bom_ref: item for item in obs}
    cert_obs = by_ref["cert-leaf"]
    pk_obs = by_ref["pk-leaf"]

    assert cert_obs.asset_type == CryptoAssetType.CERTIFICATE
    assert cert_obs.cert_subject == "CN=leaf.example.test"
    assert cert_obs.cert_issuer == "CN=ca.example.test"
    assert cert_obs.cert_serial_number == "00abcdef12"
    assert cert_obs.cert_sha256_fingerprint == "a" * 64
    assert cert_obs.cert_not_before == datetime(2026, 1, 1, 0, 0, tzinfo=UTC)
    assert cert_obs.cert_not_after == datetime(2027, 1, 1, 0, 0, tzinfo=UTC)

    assert pk_obs.asset_type == CryptoAssetType.PUBLIC_KEY
    assert pk_obs.key_size_bits == 2048
    assert pk_obs.cert_serial_number == "00abcdef12"
    assert pk_obs.cert_sha256_fingerprint == "a" * 64


@pytest.mark.parametrize(
    ("prop_name", "bad_value", "secret_marker"),
    [
        ("qshield:cert_serial_number", "not-hex-SENSITIVE_SERIAL_991", "SENSITIVE_SERIAL_991"),
        (
            "qshield:cert_serial_number",
            "ab" * 80 + "SENSITIVE_LONG_SERIAL_992",
            "SENSITIVE_LONG_SERIAL_992",
        ),
        ("qshield:cert_sha256_fingerprint", "bad-fp-SENSITIVE_FP_993", "SENSITIVE_FP_993"),
        ("qshield:cert_sha256_fingerprint", "zzzzSENSITIVE_FP64_" + ("a" * 45), "SENSITIVE_FP64_"),
        ("qshield:inference_basis", ("basis-" * 50) + "SENSITIVE_BASIS_994", "SENSITIVE_BASIS_994"),
        ("qshield:curve_name", ("P256-" * 20) + "SENSITIVE_CURVE_995", "SENSITIVE_CURVE_995"),
        ("qshield:provider_name", ("ossl-" * 20) + "SENSITIVE_PROV_996", "SENSITIVE_PROV_996"),
        ("qshield:key_size_bits", "not-an-int-SENSITIVE_KEYSZ_997", "SENSITIVE_KEYSZ_997"),
        ("qshield:key_size_bits", "-2048", "-2048"),
        ("qshield:is_inferred", "maybe-SENSITIVE_BOOL_998", "SENSITIVE_BOOL_998"),
        ("qshield:cert_not_before", "invalid-date-SENSITIVE_DATE_999", "SENSITIVE_DATE_999"),
    ],
)
def test_cbom_import_malformed_qshield_properties_raise_domain_error_without_echoing_input(
    prop_name: str,
    bad_value: str,
    secret_marker: str,
) -> None:
    props: list[dict[str, str]] = [{"name": prop_name, "value": bad_value}]
    if prop_name == "qshield:inference_basis":
        props.append({"name": "qshield:is_inferred", "value": "true"})

    doc = _base_cbom_cert_and_pubkey_doc(cert_properties=props)
    with pytest.raises(ValidationDomainError) as exc_info:
        CbomImportAdapter().discover(doc, source_location="import/malformed-prop.cdx.json")

    assert not isinstance(exc_info.value, ValidationError)
    assert secret_marker not in str(exc_info.value)


def test_cbom_import_invalid_qshield_fingerprint_not_masked_by_material_id() -> None:
    doc = _base_cbom_cert_and_pubkey_doc(
        pubkey_properties=[
            {
                "name": "qshield:cert_sha256_fingerprint",
                "value": "not-valid-fingerprint-SECRET_FP_MASK",
            }
        ]
    )
    components = doc["components"]
    assert isinstance(components, list)
    pk_comp = components[2]
    assert isinstance(pk_comp, dict)
    crypto_props = pk_comp["cryptoProperties"]
    assert isinstance(crypto_props, dict)
    mat_props = crypto_props["relatedCryptoMaterialProperties"]
    assert isinstance(mat_props, dict)
    mat_props["id"] = "b" * 64

    with pytest.raises(ValidationDomainError) as exc_info:
        CbomImportAdapter().discover(doc, source_location="import/masked-fp.cdx.json")

    assert not isinstance(exc_info.value, ValidationError)
    assert "SECRET_FP_MASK" not in str(exc_info.value)


def test_cbom_import_nested_malformed_component_properties_fail_safely() -> None:
    nested_cert_doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:44444444-4444-4444-8444-444444444444",
        "version": 1,
        "components": [
            {
                "bom-ref": "app-root",
                "type": "application",
                "name": "edge-gateway",
                "components": [
                    {
                        "bom-ref": "nested-cert",
                        "type": "cryptographic-asset",
                        "name": "nested.example.test",
                        "cryptoProperties": {
                            "assetType": "certificate",
                        },
                        "properties": [
                            {
                                "name": "qshield:cert_serial_number",
                                "value": "bad-nested-serial-SECRET_NESTED_01",
                            }
                        ],
                    }
                ],
            }
        ],
    }

    with pytest.raises(ValidationDomainError) as exc_info:
        CbomImportAdapter().discover(nested_cert_doc, source_location="import/nested-bad-cert.json")
    assert not isinstance(exc_info.value, ValidationError)
    assert "SECRET_NESTED_01" not in str(exc_info.value)

    nested_lib_doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:55555555-5555-4555-8555-555555555555",
        "version": 1,
        "components": [
            {
                "bom-ref": "app-root",
                "type": "application",
                "name": "edge-gateway",
                "components": [
                    {
                        "bom-ref": "nested-lib",
                        "type": "library",
                        "name": "cryptography",
                        "version": "44.0.0",
                        "properties": [
                            {
                                "name": "qshield:provider_name",
                                "value": ("prov-" * 20) + "SECRET_NESTED_LIB_02",
                            }
                        ],
                    }
                ],
            }
        ],
    }

    with pytest.raises(ValidationDomainError) as exc_info_lib:
        CbomImportAdapter().discover(nested_lib_doc, source_location="import/nested-bad-lib.json")
    assert not isinstance(exc_info_lib.value, ValidationError)
    assert "SECRET_NESTED_LIB_02" not in str(exc_info_lib.value)


def test_mapping_input_size_boundaries_nesting_custom_objects_and_secrets() -> None:
    tls_mapping: dict[str, object] = {
        "protocols": ["TLSv1.3"],
        "cipher_suites": ["TLS_AES_256_GCM_SHA384"],
        "named_groups": ["X25519MLKEM768"],
    }
    tls_exact_bytes = len(
        json.dumps(tls_mapping, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    )

    # Exact boundary succeeds for TlsConfigAdapter Mapping
    tls_ok = TlsConfigAdapter(max_input_bytes=tls_exact_bytes).discover(
        tls_mapping, source_location="mapping/exact-tls.json"
    )
    assert len(tls_ok) >= 2

    # 1 byte over fails safely for TlsConfigAdapter Mapping
    with pytest.raises(ValidationDomainError, match="exceeds maximum allowed size"):
        TlsConfigAdapter(max_input_bytes=tls_exact_bytes - 1).discover(
            tls_mapping, source_location="mapping/over-tls.json"
        )

    cbom_mapping: dict[str, object] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:66666666-6666-4666-8666-666666666666",
        "version": 1,
        "components": [
            {
                "bom-ref": "alg-aes",
                "type": "cryptographic-asset",
                "name": "AES-256-GCM",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "ae",
                        "parameterSetIdentifier": "AES-256-GCM",
                    },
                },
            }
        ],
    }
    cbom_exact_bytes = len(
        json.dumps(cbom_mapping, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    )

    # Exact boundary succeeds for CbomImportAdapter Mapping
    cbom_ok = CbomImportAdapter(max_input_bytes=cbom_exact_bytes).discover(
        cbom_mapping, source_location="mapping/exact-cbom.cdx.json"
    )
    assert len(cbom_ok) == 1

    # 1 byte over fails safely for CbomImportAdapter Mapping
    with pytest.raises(ValidationDomainError, match="exceeds maximum allowed size"):
        CbomImportAdapter(max_input_bytes=cbom_exact_bytes - 1).discover(
            cbom_mapping, source_location="mapping/over-cbom.cdx.json"
        )

    # Deeply nested Mapping input rejected cleanly
    deep_tls: dict[str, object] = {"protocols": ["TLSv1.3"]}
    cur: dict[str, object] = deep_tls
    for _ in range(20):
        nxt: dict[str, object] = {}
        cur["nested"] = nxt
        cur = nxt
    with pytest.raises(ValidationDomainError, match="maximum nesting depth"):
        TlsConfigAdapter().discover(deep_tls, source_location="mapping/deep-tls.json")

    # Circular Mapping input rejected safely
    circular: dict[str, object] = {"protocols": ["TLSv1.3"]}
    circular["self"] = circular
    with pytest.raises(ValidationDomainError, match="Circular reference"):
        TlsConfigAdapter().discover(circular, source_location="mapping/circular-tls.json")

    # Arbitrary object inside Mapping rejected without executing __str__ / __repr__
    executed = False

    class _Bomb:
        def __str__(self) -> str:
            nonlocal executed
            executed = True
            return "BOOM"

        def __repr__(self) -> str:
            nonlocal executed
            executed = True
            return "BOOM"

    with pytest.raises(ValidationDomainError, match="Unsupported object type"):
        TlsConfigAdapter().discover(
            {"protocols": ["TLSv1.3"], "custom": _Bomb()},
            source_location="mapping/custom-obj.json",
        )
    assert executed is False

    # Secret-bearing Mapping inputs remain rejected without leaking values
    with pytest.raises(ValidationDomainError) as tls_sec:
        TlsConfigAdapter().discover(
            {"protocols": ["TLSv1.3"], "api_token": "supersecret999"},
            source_location="mapping/secret-tls.json",
        )
    assert "supersecret999" not in str(tls_sec.value)

    secret_cbom_mapping = {
        **cbom_mapping,
        "metadata": {"comment": "-----BEGIN PRIVATE KEY-----\nMIIBVg"},
    }
    with pytest.raises(ValidationDomainError) as cbom_sec:
        CbomImportAdapter().discover(
            secret_cbom_mapping, source_location="mapping/secret-cbom.cdx.json"
        )
    assert "MIIBVg" not in str(cbom_sec.value)


def test_5000_digit_integers_fail_safely_while_normal_integers_succeed() -> None:
    sentinel_prefix = "8765432198765432"
    big_digits = sentinel_prefix + ("9" * (5000 - len(sentinel_prefix)))
    big_int = (10**4999) + int(sentinel_prefix)
    neg_big_int = -big_int

    tls_adapter = TlsConfigAdapter()
    cbom_adapter = CbomImportAdapter()

    # 1. 5,000-digit integers in Mapping input -> ValidationDomainError (no raw leak)
    for bad_num in (big_int, neg_big_int):
        with pytest.raises(ValidationDomainError) as exc_tls_map:
            tls_adapter.discover(
                {"protocols": ["TLSv1.3"], "extra_num": bad_num},
                source_location="mapping/bigint-tls.json",
            )
        assert sentinel_prefix not in str(exc_tls_map.value)

        with pytest.raises(ValidationDomainError) as exc_cbom_map:
            cbom_adapter.discover(
                {
                    "bomFormat": "CycloneDX",
                    "specVersion": "1.6",
                    "components": [],
                    "extra_num": bad_num,
                },
                source_location="mapping/bigint-cbom.cdx.json",
            )
        assert sentinel_prefix not in str(exc_cbom_map.value)

    # 2. 5,000-digit integers in JSON string input -> ValidationDomainError (no raw leak)
    tls_json_big = '{"protocols": ["TLSv1.3"], "extra_num": ' + big_digits + "}"
    with pytest.raises(ValidationDomainError) as exc_tls_str:
        tls_adapter.discover(tls_json_big, source_location="json/bigint-tls.json")
    assert sentinel_prefix not in str(exc_tls_str.value)

    cbom_json_big = (
        '{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [], "extra_num": '
        + big_digits
        + "}"
    )
    with pytest.raises(ValidationDomainError) as exc_cbom_str:
        cbom_adapter.discover(cbom_json_big, source_location="json/bigint-cbom.cdx.json")
    assert sentinel_prefix not in str(exc_cbom_str.value)

    # 3. Normal integers (including 0 and 100-digit ints within limit) remain accepted
    tls_ok_map: dict[str, object] = {
        "protocols": ["TLSv1.3"],
        "meta_zero": 0,
        "meta_num": 10**100,
    }
    assert len(tls_adapter.discover(tls_ok_map, source_location="mapping/normal-int.json")) == 1
    assert (
        len(tls_adapter.discover(json.dumps(tls_ok_map), source_location="json/normal-int.json"))
        == 1
    )

    cbom_ok_map: dict[str, object] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:66666666-6666-4666-8666-666666666666",
        "version": 1,
        "components": [
            {
                "bom-ref": "alg-aes",
                "type": "cryptographic-asset",
                "name": "AES-256-GCM",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "ae",
                        "parameterSetIdentifier": "AES-256-GCM",
                        "classicalSecurityLevel": 256,
                    },
                },
            }
        ],
    }
    assert len(cbom_adapter.discover(cbom_ok_map, source_location="mapping/normal-cbom.json")) == 1
    assert (
        len(
            cbom_adapter.discover(
                json.dumps(cbom_ok_map), source_location="json/normal-cbom.cdx.json"
            )
        )
        == 1
    )


def test_l4_source_metadata_rejects_control_chars_and_overlong_without_truncation() -> None:
    tls_adapter = TlsConfigAdapter()
    cbom_adapter = CbomImportAdapter()
    dep_adapter = DependencyManifestAdapter()

    # 1. Control characters rejected across source_location and metadata fields
    for bad_location in ("conf\nforged.conf", "conf\rnginx.conf", "conf\x1b[31m.conf", "conf\x00"):
        with pytest.raises(ValidationDomainError):
            tls_adapter.discover("ssl_protocols TLSv1.3;", source_location=bad_location)
        with pytest.raises(ValidationDomainError):
            dep_adapter.discover("cryptography==44.0.0\n", source_location=bad_location)

    for field, bad_val in (
        ("format", "nginx\nforged"),
        ("format", "x" * 65),
        ("provider_name", "openssl\x1b[0m"),
        ("provider_name", "p" * 65),
        ("provider_version", "3.2\r\n1"),
        ("provider_version", "v" * 65),
    ):
        with pytest.raises(ValidationDomainError):
            tls_adapter.discover(
                {"protocols": ["TLSv1.3"], field: bad_val},
                source_location="gateway/tls.json",
            )

    # Overlong protocol version (> 32 chars) rejected without silent truncation
    with pytest.raises(ValidationDomainError):
        tls_adapter.discover(
            {"protocols": ["TLSv1.3-" + ("X" * 30)]},
            source_location="gateway/long-proto.json",
        )

    # 2. Legitimate upper-bound metadata values preserved verbatim without truncation
    exact_64_format = "f" * 64
    exact_64_provider = "p" * 64
    exact_512_location = ("a/" * 255) + "bc"
    assert len(exact_512_location) == 512

    obs = tls_adapter.discover(
        {
            "format": exact_64_format,
            "provider_name": exact_64_provider,
            "provider_version": "3.2.1",
            "protocols": ["TLSv1.3"],
        },
        source_location=exact_512_location,
    )
    assert len(obs) == 1
    assert obs[0].source_type == exact_64_format
    assert obs[0].provider_name == exact_64_provider
    assert obs[0].source_location == exact_512_location

    # 3. CbomImportAdapter rejects control chars & overlong qshield:original_source_type
    bad_cbom: dict[str, object] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:77777777-7777-4777-8777-777777777771",
        "version": 1,
        "components": [
            {
                "bom-ref": "alg-1",
                "type": "cryptographic-asset",
                "name": "AES-256-GCM",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "ae",
                        "parameterSetIdentifier": "AES-256-GCM",
                    },
                },
                "properties": [
                    {"name": "qshield:original_source_type", "value": "s" * 65},
                ],
            }
        ],
    }
    with pytest.raises(ValidationDomainError):
        cbom_adapter.discover(bad_cbom, source_location="import/long-orig.cdx.json")

    bad_ctrl_cbom = json.loads(json.dumps(bad_cbom))
    bad_ctrl_cbom["components"][0]["properties"] = [
        {"name": "qshield:original_source_type", "value": "tls_config\x1b"}
    ]
    with pytest.raises(ValidationDomainError):
        cbom_adapter.discover(bad_ctrl_cbom, source_location="import/ctrl-orig.cdx.json")


def test_l1_non_finite_floats_and_unsupported_types_rejected_while_finite_values_succeed() -> None:
    from app.core.sanitization import parse_strict_json, sanitize_evidence_metadata

    tls_adapter = TlsConfigAdapter()
    cbom_adapter = CbomImportAdapter()
    dep_adapter = DependencyManifestAdapter()

    # 1. Core sanitization and strict JSON parser reject NaN, Infinity, -Infinity, big ints, objects
    for non_finite_val in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValidationDomainError, match="Non-finite numeric value"):
            sanitize_evidence_metadata({"metric": non_finite_val}, field_label="target_metadata")

    for const_token in ("NaN", "Infinity", "-Infinity"):
        with pytest.raises(ValidationDomainError, match="Non-finite JSON constant"):
            parse_strict_json(f'{{"x": {const_token}}}', error_message="bad json")

    with pytest.raises(ValidationDomainError, match="maximum digit limit"):
        sanitize_evidence_metadata({"huge": 10**5000}, field_label="target_metadata")

    with pytest.raises(ValidationDomainError, match="Unsupported value type"):
        sanitize_evidence_metadata({"obj": object()}, field_label="target_metadata")

    cleaned = sanitize_evidence_metadata(
        {"finite": 3.14, "zero": 0.0, "neg": -1.5e2, "count": 42, "ok_big": 10**100},
        field_label="target_metadata",
    )
    assert cleaned["finite"] == 3.14
    assert cleaned["count"] == 42

    # 2. TLS JSON string and Mapping reject NaN/Infinity/-Infinity; valid finite floats succeed
    for const_token in ("NaN", "Infinity", "-Infinity"):
        with pytest.raises(ValidationDomainError, match="Non-finite JSON constant"):
            tls_adapter.discover(
                f'{{"protocols": ["TLSv1.3"], "score": {const_token}}}',
                source_location="tls/nonfinite.json",
            )
    assert (
        len(
            tls_adapter.discover(
                '{"protocols": ["TLSv1.3"], "latency_ms": 12.5}',
                source_location="tls/finite.json",
            )
        )
        == 1
    )

    # 3. CBOM JSON string (even in numeric schema fields like evidence.identity.confidence)
    # and Mapping reject non-finite values; valid finite floats succeed cleanly
    for const_token in ("NaN", "Infinity", "-Infinity"):
        cbom_nonfinite = (
            '{"bomFormat": "CycloneDX", "specVersion": "1.6", '
            '"serialNumber": "urn:uuid:88888888-8888-4888-8888-888888888881", "version": 1, '
            '"components": [{"bom-ref": "lib-1", "type": "library", "name": "openssl", '
            f'"evidence": {{"identity": [{{"field": "cpe", "confidence": {const_token}}}]}}}}]}}'
        )
        with pytest.raises(ValidationDomainError, match="Non-finite JSON constant"):
            cbom_adapter.discover(cbom_nonfinite, source_location="cbom/nonfinite.cdx.json")

    with pytest.raises(ValidationDomainError, match="Non-finite numeric value"):
        cbom_adapter.discover(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "serialNumber": "urn:uuid:88888888-8888-4888-8888-888888888882",
                "version": 1,
                "components": [
                    {
                        "bom-ref": "lib-1",
                        "type": "library",
                        "name": "openssl",
                        "evidence": {
                            "identity": [{"field": "cpe", "confidence": float("nan")}],
                        },
                    }
                ],
            },
            source_location="cbom/nonfinite-map.cdx.json",
        )

    valid_cbom_with_float = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:88888888-8888-4888-8888-888888888883",
        "version": 1,
        "components": [
            {
                "bom-ref": "alg-mlkem",
                "type": "cryptographic-asset",
                "name": "ML-KEM-768",
                "evidence": {
                    "identity": [{"field": "name", "confidence": 0.95}],
                },
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "kem",
                        "parameterSetIdentifier": "ML-KEM-768",
                    },
                },
            }
        ],
    }
    assert (
        len(
            cbom_adapter.discover(json.dumps(valid_cbom_with_float), source_location="cbom/ok.json")
        )
        == 1
    )

    # 4. Dependency manifests reject NaN/Infinity and 5,000-digit integer JSON values
    for const_token in ("NaN", "Infinity", "-Infinity"):
        with pytest.raises(ValidationDomainError, match="Non-finite JSON constant"):
            dep_adapter.discover(
                f'{{"dependencies": {{"jose": "^5.9.0"}}, "meta": {const_token}}}',
                source_location="app/package.json",
            )
    with pytest.raises(ValidationDomainError, match=r"Malformed package-lock\.json"):
        dep_adapter.discover(
            '{"packages": {}, "num": ' + ("9" * 5000) + "}",
            source_location="app/package-lock.json",
        )
