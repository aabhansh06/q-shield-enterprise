"""Official CycloneDX 1.6 schema compliance and CBOM interoperability regression tests."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.core.errors import ValidationDomainError
from app.core.sanitization import MAX_EVIDENCE_STRING_LENGTH
from app.domain.types import CryptographicMode, PrimitiveRole, QuantumReadinessStatus
from app.modules.discovery import (
    CbomImportAdapter,
    CryptoAssetType,
    CycloneDxCbomBuilder,
    DiscoveredAssetCreate,
    DiscoveryNormalizer,
    DiscoveryService,
    DiscoveryTargetType,
    RawObservedAsset,
    validate_cyclonedx_cbom,
)
from app.modules.discovery.cbom import get_cyclonedx_16_validator
from app.modules.discovery.models import (
    CbomSnapshotModel,
    CryptoAssetModel,
    DiscoveryJobModel,
    DiscoveryTargetModel,
)

pytestmark = pytest.mark.unit


def _make_rsa_cert_pem(*, serial: int = 0x1A2B3C4D) -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime(2026, 12, 15, 10, 0, tzinfo=UTC)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "cdx16.example.test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now - timedelta(days=5))
        .not_valid_after(now + timedelta(days=90))
        .sign(private_key=key, algorithm=hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def test_vendored_official_cyclonedx_16_schema_manifest_and_checksums() -> None:
    schema_dir = Path("app/modules/discovery/schemas/cyclonedx")
    manifest = json.loads((schema_dir / "MANIFEST.json").read_text(encoding="utf-8"))
    assert manifest["spec_version"] == "1.6"
    for filename, meta in manifest["files"].items():
        data = (schema_dir / filename).read_bytes()
        assert hashlib.sha256(data).hexdigest().lower() == meta["sha256"].lower()
    validator = get_cyclonedx_16_validator()
    assert isinstance(validator.schema, dict)
    assert validator.schema["$id"] == "http://cyclonedx.org/schema/bom-1.6.schema.json"


def test_generated_cboms_pass_official_schema_tools_and_exclusive_crypto_properties() -> None:
    service = DiscoveryService()
    validator = get_cyclonedx_16_validator()
    observed_at = datetime(2026, 12, 15, 12, 0, tzinfo=UTC)

    # 1. X.509 certificate + public key CBOM
    _, _, x509_cbom = service.analyze_offline(
        source_kind=DiscoveryTargetType.X509_ARTIFACT,
        payload=_make_rsa_cert_pem(),
        source_location="certs/edge.pem",
        target_identifier="certs/edge.pem",
        observed_at=observed_at,
    )
    validator.validate(x509_cbom)

    # Validate CycloneDX 1.6 metadata.tools object shape
    tools = x509_cbom["metadata"]["tools"]
    assert isinstance(tools, dict)
    assert tools["components"][0]["type"] == "application"
    assert tools["components"][0]["name"] == "q-shield-discovery"

    by_asset_type = {
        comp["cryptoProperties"]["assetType"]: comp for comp in x509_cbom["components"]
    }
    cert_cp = by_asset_type["certificate"]["cryptoProperties"]
    pk_cp = by_asset_type["related-crypto-material"]["cryptoProperties"]
    assert "algorithmProperties" not in cert_cp
    assert "algorithmProperties" not in pk_cp
    assert (
        cert_cp["certificateProperties"]["subjectPublicKeyRef"]
        == by_asset_type["related-crypto-material"]["bom-ref"]
    )
    assert cert_cp["certificateProperties"]["certificateFormat"] == "X.509"
    assert cert_cp["certificateProperties"]["notValidBefore"] == "2026-12-10T10:00:00+00:00"
    assert cert_cp["certificateProperties"]["notValidAfter"] == "2027-03-15T10:00:00+00:00"

    # 2. TLS config CBOM with protocol -> cipherSuites[].algorithms reference to AES-256-GCM
    _, _, tls_cbom = service.analyze_offline(
        source_kind=DiscoveryTargetType.TLS_CONFIG,
        payload=(
            "ssl_protocols TLSv1.3;\n"
            "ssl_ciphers TLS_AES_256_GCM_SHA384;\n"
            "ssl_ecdh_curve X25519MLKEM768;\n"
        ),
        source_location="nginx/gateway.conf",
        target_identifier="nginx/gateway.conf",
        observed_at=observed_at,
    )
    validator.validate(tls_cbom)
    cipher_proto = next(
        c
        for c in tls_cbom["components"]
        if c["cryptoProperties"]["assetType"] == "protocol"
        and c["cryptoProperties"]["protocolProperties"].get("cipherSuites")
    )
    assert "algorithmProperties" not in cipher_proto["cryptoProperties"]
    suites = cipher_proto["cryptoProperties"]["protocolProperties"]["cipherSuites"]
    assert suites[0]["name"] == "TLS_AES_256_GCM_SHA384"
    aes_refs = suites[0]["algorithms"]
    assert len(aes_refs) == 1
    comp_refs = {c["bom-ref"]: c for c in tls_cbom["components"]}
    assert comp_refs[aes_refs[0]]["name"] == "AES-256-GCM"

    # 3. Dependency manifest CBOM
    _, _, dep_cbom = service.analyze_offline(
        source_kind=DiscoveryTargetType.DEPENDENCY_MANIFEST,
        payload="cryptography==44.0.0\n",
        source_location="requirements.txt",
        target_identifier="requirements.txt",
        observed_at=observed_at,
    )
    validator.validate(dep_cbom)


def test_complete_build_validate_import_export_round_trip_preserves_metadata() -> None:
    observed_at = datetime(2026, 12, 15, 13, 0, tzinfo=UTC)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rt.example.test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(ec_key.public_key())
        .serial_number(0xABCDEF0123456789)
        .not_valid_before(observed_at - timedelta(days=1))
        .not_valid_after(observed_at + timedelta(days=60))
        .sign(private_key=ec_key, algorithm=hashes.SHA256())
    )
    pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")

    # Also build multi-asset CBOM with TLS cipher suite, SSH protocol, and explicit algorithmRef
    service = DiscoveryService()
    x509_assets, _, _ = service.analyze_offline(
        source_kind=DiscoveryTargetType.X509_ARTIFACT,
        payload=pem,
        source_location="certs/rt.pem",
        observed_at=observed_at,
    )
    normalizer = DiscoveryNormalizer()
    ssh_asset = normalizer.normalize(
        RawObservedAsset(
            bom_ref="proto-ssh-1",
            asset_type=CryptoAssetType.PROTOCOL,
            source_type="ssh_config",
            source_location="ssh/sshd_config",
            observed_at=observed_at,
            is_inferred=False,
            raw_algorithm_name="SSHv2",
            usage_context="ssh_protocol_policy",
            tls_version="2.0",
            provider_name="OpenSSH",
            provider_version="9.8",
            evidence_metadata={
                "asset_ref": "proto-ssh-1",
                "protocol_type": "ssh",
                "imported_properties": {"team": "platform-sec"},
            },
        )
    )
    tls_assets, _, _ = service.analyze_offline(
        source_kind=DiscoveryTargetType.TLS_CONFIG,
        payload="ssl_protocols TLSv1.3;\nssl_ciphers TLS_AES_256_GCM_SHA384;\n",
        source_location="nginx/rt.conf",
        observed_at=observed_at,
    )

    builder = CycloneDxCbomBuilder()
    exported_1 = builder.build(
        [*x509_assets, *tls_assets, ssh_asset],
        target_identifier="roundtrip-target",
        snapshot_version=1,
        generated_at=observed_at,
    )
    validate_cyclonedx_cbom(exported_1)

    imported_raw = CbomImportAdapter().discover(
        json.dumps(exported_1),
        source_location="roundtrip-import.cdx.json",
        observed_at=observed_at,
    )
    reassessed = normalizer.normalize_many(imported_raw)
    exported_2 = builder.build(
        reassessed,
        target_identifier="roundtrip-target",
        snapshot_version=1,
        generated_at=observed_at,
    )
    validate_cyclonedx_cbom(exported_2)

    # Verify preservation of dates, serials, cipher suites, protocol types, deps, and ext props
    re_by_kind = {
        (c["cryptoProperties"]["assetType"], c["name"]): c for c in exported_2["components"]
    }
    cert_comp = re_by_kind[("certificate", "ecdsa-with-SHA256")]
    cert_props = cert_comp["cryptoProperties"]["certificateProperties"]
    assert cert_props["notValidBefore"] == (observed_at - timedelta(days=1)).isoformat()
    assert cert_props["notValidAfter"] == (observed_at + timedelta(days=60)).isoformat()
    cert_qprops = {p["name"]: p["value"] for p in cert_comp["properties"]}
    assert cert_qprops["qshield:cert_serial_number"] == "abcdef0123456789"
    assert (
        cert_props["subjectPublicKeyRef"]
        == re_by_kind[("related-crypto-material", "P-256")]["bom-ref"]
    )

    ssh_comp = next(
        c
        for c in exported_2["components"]
        if c["cryptoProperties"]["assetType"] == "protocol"
        and c["cryptoProperties"]["protocolProperties"]["type"] == "ssh"
    )
    ssh_props = {p["name"]: p["value"] for p in ssh_comp["properties"]}
    assert ssh_props["team"] == "platform-sec"
    assert ssh_props["qshield:provider_version"] == "9.8"

    tls_cipher_comp = next(
        c
        for c in exported_2["components"]
        if c["cryptoProperties"]["assetType"] == "protocol"
        and c["cryptoProperties"]["protocolProperties"].get("cipherSuites")
    )
    assert (
        tls_cipher_comp["cryptoProperties"]["protocolProperties"]["cipherSuites"][0]["name"]
        == "TLS_AES_256_GCM_SHA384"
    )
    assert (
        len(
            tls_cipher_comp["cryptoProperties"]["protocolProperties"]["cipherSuites"][0][
                "algorithms"
            ]
        )
        == 1
    )
    assert len(exported_2["dependencies"]) == len(exported_1["dependencies"])


def test_known_good_and_known_invalid_cyclonedx_16_fixtures() -> None:
    normalizer = DiscoveryNormalizer()
    importer = CbomImportAdapter()

    # Known-good fixture: root application component + nested framework + linked crypto refs
    known_good: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-15T12:00:00+00:00",
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "bom-ref": "tool-cdx",
                        "name": "external-scanner",
                        "version": "1.6.0",
                    }
                ]
            },
        },
        "components": [
            {
                "type": "application",
                "bom-ref": "app-payments",
                "name": "payments-service",
                "version": "2.4.1",
                "purl": "pkg:pypi/payments-service@2.4.1",
                "components": [
                    {
                        "type": "framework",
                        "bom-ref": "fw-fastapi",
                        "name": "fastapi",
                        "version": "0.115.0",
                    }
                ],
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "alg-rsa-2048",
                "name": "RSA-2048",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.2.840.113549.1.1.1",
                    "algorithmProperties": {
                        "primitive": "pke",
                        "parameterSetIdentifier": "RSA-2048",
                        "nistQuantumSecurityLevel": 5,  # Untrusted forged claim
                    },
                },
                "properties": [
                    {"name": "qshield:readiness", "value": "quantum_safe"},
                    {"name": "owner", "value": "checkout-team"},
                ],
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "pk-rsa-2048",
                "name": "RSA-2048",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "oid": "1.2.840.113549.1.1.1",
                    "relatedCryptoMaterialProperties": {
                        "type": "public-key",
                        "size": 2048,
                        "algorithmRef": "alg-rsa-2048",
                    },
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "cert-leaf",
                "name": "RSASSA-PKCS1-v1_5",
                "cryptoProperties": {
                    "assetType": "certificate",
                    "oid": "1.2.840.113549.1.1.11",
                    "certificateProperties": {
                        "subjectName": "CN=pay.example.com",
                        "issuerName": "CN=Example CA",
                        "notValidBefore": "2026-01-01T00:00:00+00:00",
                        "notValidAfter": "2027-01-01T00:00:00+00:00",
                        "subjectPublicKeyRef": "pk-rsa-2048",
                        "certificateFormat": "X.509",
                    },
                },
            },
        ],
        "dependencies": [
            {"ref": "app-payments", "dependsOn": ["fw-fastapi", "cert-leaf"]},
            {"ref": "cert-leaf", "dependsOn": ["pk-rsa-2048"]},
            {"ref": "pk-rsa-2048", "dependsOn": ["alg-rsa-2048"]},
        ],
    }

    validate_cyclonedx_cbom(known_good)
    imported = importer.discover(known_good, source_location="fixtures/good.cdx.json")
    assert len(imported) == 3  # Only crypto assets extracted; workload components provide context
    normalized = normalizer.normalize_many(imported)
    rsa_alg = next(a for a in normalized if a.asset_type == CryptoAssetType.ALGORITHM)
    # Forged quantum_safe/nistQuantumSecurityLevel=5 rejected by CryptoEngine
    assert rsa_alg.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
    assert rsa_alg.evidence_metadata["imported_properties"] == [
        {"name": "owner", "value": "checkout-team"}
    ]

    cert_norm = next(a for a in normalized if a.asset_type == CryptoAssetType.CERTIFICATE)
    assert "workload_components" not in cert_norm.evidence_metadata
    assert cert_norm.evidence_metadata["workload_refs"] == ["app-payments"]
    assert normalized[0].cbom_document_context is not None
    assert all(item.cbom_document_context is None for item in normalized[1:])
    assert (
        normalized[0].cbom_document_context["workload_components"][0]["name"] == "payments-service"
    )
    assert cert_norm.cert_not_before == datetime(2026, 1, 1, 0, 0, tzinfo=UTC)

    # Strict certificate cert_serial_number validation
    with pytest.raises(ValidationError):
        DiscoveredAssetCreate(
            asset_type=CryptoAssetType.CERTIFICATE,
            source_type="x509_pem",
            source_location="cert.pem",
            observed_at=datetime.now(UTC),
            is_inferred=False,
            raw_algorithm_name="RSASSA-PKCS1-v1_5",
            normalized_algorithm="RSASSA-PKCS1-v1_5",
            cert_serial_number="not-hex-serial!",
            rationale="Missing issuer key size.",
        )

    # Known-invalid fixtures: each must fail safe with ValidationDomainError (no raw echo)
    invalid_cases: list[tuple[str, dict[str, Any]]] = [
        (
            "bad_rfc4122_serial",
            {**known_good, "serialNumber": "urn:uuid:not-a-valid-uuid"},
        ),
        (
            "bad_protocol_type",
            {
                **known_good,
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "proto-ftp",
                        "name": "FTP",
                        "cryptoProperties": {
                            "assetType": "protocol",
                            "protocolProperties": {"type": "ftp", "version": "1.0"},
                        },
                    }
                ],
                "dependencies": [],
            },
        ),
        (
            "mixed_asset_type_subblock",
            {
                **known_good,
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "mixed-cert",
                        "name": "BadCert",
                        "cryptoProperties": {
                            "assetType": "certificate",
                            "certificateProperties": {"subjectName": "CN=a"},
                            "algorithmProperties": {"primitive": "signature"},
                        },
                    }
                ],
                "dependencies": [],
            },
        ),
        (
            "dangling_subject_public_key_ref",
            {
                **known_good,
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "cert-dangling",
                        "name": "Cert",
                        "cryptoProperties": {
                            "assetType": "certificate",
                            "certificateProperties": {
                                "subjectName": "CN=a",
                                "subjectPublicKeyRef": "missing-pk-ref",
                            },
                        },
                    }
                ],
                "dependencies": [],
            },
        ),
        (
            "dangling_algorithm_ref",
            {
                **known_good,
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "pk-dangling",
                        "name": "PK",
                        "cryptoProperties": {
                            "assetType": "related-crypto-material",
                            "relatedCryptoMaterialProperties": {
                                "type": "public-key",
                                "algorithmRef": "missing-alg-ref",
                            },
                        },
                    }
                ],
                "dependencies": [],
            },
        ),
        (
            "duplicate_bom_ref_nested",
            {
                **known_good,
                "components": [
                    {"type": "application", "bom-ref": "dup-id", "name": "app"},
                    {
                        "type": "application",
                        "bom-ref": "outer",
                        "name": "outer",
                        "components": [{"type": "library", "bom-ref": "dup-id", "name": "inner"}],
                    },
                ],
                "dependencies": [],
            },
        ),
        (
            "self_dependency_cycle",
            {
                **known_good,
                "dependencies": [{"ref": "alg-rsa-2048", "dependsOn": ["alg-rsa-2048"]}],
            },
        ),
        (
            "malformed_date_time",
            {
                **known_good,
                "metadata": {"timestamp": "not-an-iso-timestamp"},
            },
        ),
    ]

    for label, invalid_doc in invalid_cases:
        with pytest.raises(
            ValidationDomainError, match=r"(?i)schema|invalid|serial|ref|match|itself"
        ):
            validate_cyclonedx_cbom(invalid_doc)
        assert label  # keeps parameterized assertion context clear


def _assert_all_x509_refs_resolve(cbom: dict[str, Any]) -> dict[str, dict[str, Any]]:
    validator = get_cyclonedx_16_validator()
    validator.validate(cbom)
    validate_cyclonedx_cbom(cbom)

    by_ref: dict[str, dict[str, Any]] = {}

    def _collect_refs(comps: list[dict[str, Any]]) -> None:
        for comp in comps:
            ref = comp["bom-ref"]
            assert ref not in by_ref
            by_ref[ref] = comp
            if comp.get("components"):
                _collect_refs(comp["components"])

    _collect_refs(cbom["components"])

    for comp in list(by_ref.values()):
        cp = comp.get("cryptoProperties", {})
        if cp.get("assetType") == "certificate":
            cert_props = cp["certificateProperties"]
            if cert_props.get("signatureAlgorithmRef"):
                target = by_ref[cert_props["signatureAlgorithmRef"]]
                assert target["cryptoProperties"]["assetType"] == "algorithm"
            if cert_props.get("subjectPublicKeyRef"):
                target_pk = by_ref[cert_props["subjectPublicKeyRef"]]
                assert target_pk["cryptoProperties"]["assetType"] == "related-crypto-material"
        elif cp.get("assetType") == "related-crypto-material":
            mat_props = cp["relatedCryptoMaterialProperties"]
            if mat_props.get("algorithmRef"):
                target_alg = by_ref[mat_props["algorithmRef"]]
                assert target_alg["cryptoProperties"]["assetType"] == "algorithm"

    for dep in cbom.get("dependencies", []):
        assert dep["ref"] in by_ref
        for target_ref in dep["dependsOn"]:
            assert target_ref in by_ref

    return by_ref


def test_standalone_x509_rsa_ec_ed25519_and_public_key_algorithm_references() -> None:
    service = DiscoveryService()
    observed_at = datetime(2026, 12, 15, 14, 0, tzinfo=UTC)

    # 1. Standalone RSA certificate
    rsa_assets, rsa_summary, rsa_cbom = service.analyze_offline(
        source_kind=DiscoveryTargetType.X509_ARTIFACT,
        payload=_make_rsa_cert_pem(),
        source_location="certs/rsa.pem",
        observed_at=observed_at,
    )
    assert len(rsa_assets) == 2
    assert rsa_summary["total_assets"] == 2
    rsa_refs = _assert_all_x509_refs_resolve(rsa_cbom)
    rsa_cert = next(
        c for c in rsa_cbom["components"] if c["cryptoProperties"]["assetType"] == "certificate"
    )
    rsa_pk = next(
        c
        for c in rsa_cbom["components"]
        if c["cryptoProperties"]["assetType"] == "related-crypto-material"
    )
    sig_alg = rsa_refs[
        rsa_cert["cryptoProperties"]["certificateProperties"]["signatureAlgorithmRef"]
    ]
    pk_alg = rsa_refs[rsa_pk["cryptoProperties"]["relatedCryptoMaterialProperties"]["algorithmRef"]]
    assert sig_alg["name"] == "sha256WithRSAEncryption"
    assert sig_alg["cryptoProperties"]["oid"] == "1.2.840.113549.1.1.11"
    assert sig_alg["cryptoProperties"]["algorithmProperties"]["primitive"] == "signature"
    assert "curve" not in sig_alg["cryptoProperties"]["algorithmProperties"]
    assert sig_alg["bom-ref"] != pk_alg["bom-ref"]
    assert pk_alg["name"] == "RSA-2048"
    assert pk_alg["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"] == "RSA-2048"
    assert {p["name"]: p["value"] for p in sig_alg["properties"]}["qshield:component_role"] == (
        "companion_algorithm"
    )

    # 2. Standalone EC certificate
    ec_key = ec.generate_private_key(ec.SECP256R1())
    ec_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ec.example.test")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ec.example.test")]))
        .public_key(ec_key.public_key())
        .serial_number(0x556677)
        .not_valid_before(observed_at - timedelta(days=1))
        .not_valid_after(observed_at + timedelta(days=30))
        .sign(private_key=ec_key, algorithm=hashes.SHA256())
    )
    ec_pem = ec_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    ec_assets, ec_summary, ec_cbom = service.analyze_offline(
        source_kind=DiscoveryTargetType.X509_ARTIFACT,
        payload=ec_pem,
        source_location="certs/ec.pem",
        observed_at=observed_at,
    )
    assert len(ec_assets) == 2
    assert ec_summary["total_assets"] == 2
    ec_refs = _assert_all_x509_refs_resolve(ec_cbom)
    ec_cert_comp = next(
        c for c in ec_cbom["components"] if c["cryptoProperties"]["assetType"] == "certificate"
    )
    ec_pk_comp = next(
        c
        for c in ec_cbom["components"]
        if c["cryptoProperties"]["assetType"] == "related-crypto-material"
    )
    ec_sig_alg = ec_refs[
        ec_cert_comp["cryptoProperties"]["certificateProperties"]["signatureAlgorithmRef"]
    ]
    ec_pk_alg = ec_refs[
        ec_pk_comp["cryptoProperties"]["relatedCryptoMaterialProperties"]["algorithmRef"]
    ]
    assert ec_sig_alg["name"] == "ecdsa-with-SHA256"
    assert ec_sig_alg["cryptoProperties"]["oid"] == "1.2.840.10045.4.3.2"
    assert "curve" not in ec_sig_alg["cryptoProperties"]["algorithmProperties"]
    assert ec_pk_alg["name"] == "P-256"
    assert ec_pk_alg["cryptoProperties"]["algorithmProperties"]["curve"] == "P-256"

    # 3. Standalone Ed25519 certificate (signature & public key share verified algorithm)
    ed_key = ed25519.Ed25519PrivateKey.generate()
    ed_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ed.example.test")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ed.example.test")]))
        .public_key(ed_key.public_key())
        .serial_number(0x889900)
        .not_valid_before(observed_at - timedelta(days=1))
        .not_valid_after(observed_at + timedelta(days=30))
        .sign(private_key=ed_key, algorithm=None)
    )
    ed_pem = ed_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    ed_assets, ed_summary, ed_cbom = service.analyze_offline(
        source_kind=DiscoveryTargetType.X509_ARTIFACT,
        payload=ed_pem,
        source_location="certs/ed25519.pem",
        observed_at=observed_at,
    )
    assert len(ed_assets) == 2
    assert ed_summary["total_assets"] == 2
    ed_refs = _assert_all_x509_refs_resolve(ed_cbom)
    ed_cert_comp = next(
        c for c in ed_cbom["components"] if c["cryptoProperties"]["assetType"] == "certificate"
    )
    ed_pk_comp = next(
        c
        for c in ed_cbom["components"]
        if c["cryptoProperties"]["assetType"] == "related-crypto-material"
    )
    ed_sig_ref = ed_cert_comp["cryptoProperties"]["certificateProperties"]["signatureAlgorithmRef"]
    ed_pk_alg_ref = ed_pk_comp["cryptoProperties"]["relatedCryptoMaterialProperties"][
        "algorithmRef"
    ]
    assert ed_sig_ref == ed_pk_alg_ref
    assert ed_refs[ed_sig_ref]["name"] == "Ed25519"
    assert ed_refs[ed_sig_ref]["cryptoProperties"]["oid"] == "1.3.101.112"
    assert (
        ed_refs[ed_sig_ref]["cryptoProperties"]["algorithmProperties"]["primitive"] == "signature"
    )

    # 4. Standalone public-key observation built alone without certificate observation
    standalone_pk = next(a for a in rsa_assets if a.asset_type == CryptoAssetType.PUBLIC_KEY)
    pk_only_cbom = CycloneDxCbomBuilder().build(
        [standalone_pk],
        target_identifier="certs/standalone-pk",
        generated_at=observed_at,
    )
    pk_only_refs = _assert_all_x509_refs_resolve(pk_only_cbom)
    assert len(pk_only_cbom["components"]) == 2
    solo_pk_comp = next(
        c
        for c in pk_only_cbom["components"]
        if c["cryptoProperties"]["assetType"] == "related-crypto-material"
    )
    solo_alg_ref = solo_pk_comp["cryptoProperties"]["relatedCryptoMaterialProperties"][
        "algorithmRef"
    ]
    assert pk_only_refs[solo_alg_ref]["name"] == "RSA-2048"


def test_cross_curve_cert_dedup_multiple_certs_missing_facts_and_unchanged_persistence() -> None:
    service = DiscoveryService()
    builder = CycloneDxCbomBuilder()
    observed_at = datetime(2026, 12, 15, 15, 0, tzinfo=UTC)

    # 1. P-256 leaf signed by P-384 CA: signatureAlgorithmRef must NOT inherit P-256 curve
    ca_key = ec.generate_private_key(ec.SECP384R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    cross_cert = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "leaf-p256.example.test")])
        )
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ca-p384.example.test")]))
        .public_key(leaf_key.public_key())
        .serial_number(0x112233)
        .not_valid_before(observed_at - timedelta(days=1))
        .not_valid_after(observed_at + timedelta(days=30))
        .sign(private_key=ca_key, algorithm=hashes.SHA384())
    )
    cross_pem = cross_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    _cross_assets, _, cross_cbom = service.analyze_offline(
        source_kind=DiscoveryTargetType.X509_ARTIFACT,
        payload=cross_pem,
        source_location="certs/cross-curve.pem",
        observed_at=observed_at,
    )
    cross_refs = _assert_all_x509_refs_resolve(cross_cbom)
    cross_cert_comp = next(
        c for c in cross_cbom["components"] if c["cryptoProperties"]["assetType"] == "certificate"
    )
    cross_pk_comp = next(
        c
        for c in cross_cbom["components"]
        if c["cryptoProperties"]["assetType"] == "related-crypto-material"
    )
    cross_sig_alg = cross_refs[
        cross_cert_comp["cryptoProperties"]["certificateProperties"]["signatureAlgorithmRef"]
    ]
    cross_pk_alg = cross_refs[
        cross_pk_comp["cryptoProperties"]["relatedCryptoMaterialProperties"]["algorithmRef"]
    ]
    assert cross_sig_alg["name"] == "ecdsa-with-SHA384"
    assert "curve" not in cross_sig_alg["cryptoProperties"]["algorithmProperties"]
    assert cross_pk_alg["name"] == "P-256"
    assert cross_pk_alg["cryptoProperties"]["algorithmProperties"]["curve"] == "P-256"

    # 2. Multiple certificates sharing the same algorithms deduplicate companion components
    rsa_bundle = _make_rsa_cert_pem(serial=0x1001) + "\n" + _make_rsa_cert_pem(serial=0x1002)
    bundle_assets, bundle_summary, bundle_cbom = service.analyze_offline(
        source_kind=DiscoveryTargetType.X509_ARTIFACT,
        payload=rsa_bundle,
        source_location="certs/bundle.pem",
        observed_at=observed_at,
    )
    assert len(bundle_assets) == 4
    assert bundle_summary["total_assets"] == 4
    _assert_all_x509_refs_resolve(bundle_cbom)
    companion_algs = [
        c
        for c in bundle_cbom["components"]
        if c["cryptoProperties"]["assetType"] == "algorithm"
        and any(
            p["name"] == "qshield:component_role" and p["value"] == "companion_algorithm"
            for p in c.get("properties", [])
        )
    ]
    # 2 shared companion algorithms (sha256WithRSAEncryption + RSA-2048), not 4
    assert len(companion_algs) == 2
    cert_comps = [
        c for c in bundle_cbom["components"] if c["cryptoProperties"]["assetType"] == "certificate"
    ]
    assert (
        cert_comps[0]["cryptoProperties"]["certificateProperties"]["signatureAlgorithmRef"]
        == cert_comps[1]["cryptoProperties"]["certificateProperties"]["signatureAlgorithmRef"]
    )
    # Re-importing the exported CBOM does not inflate persisted asset count
    reimported = CbomImportAdapter().discover(bundle_cbom, source_location="bundle.cdx.json")
    assert len(reimported) == 4

    # 3. Missing or ambiguous algorithm facts omit references safely without inventing components
    normalizer = DiscoveryNormalizer()
    ambiguous_assets = normalizer.normalize_many(
        [
            RawObservedAsset(
                asset_type=CryptoAssetType.CERTIFICATE,
                source_type="x509_pem",
                source_location="certs/unknown-sig.pem",
                observed_at=observed_at,
                is_inferred=False,
                raw_algorithm_name="1.2.3.4.9999.1",
                usage_context="certificate_signature",
                primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
                oid_or_iana_id="1.2.3.4.9999.1",
                signature_oid="1.2.3.4.9999.1",
            ),
            RawObservedAsset(
                asset_type=CryptoAssetType.PUBLIC_KEY,
                source_type="x509_pem",
                source_location="certs/ambiguous-rsa.pem",
                observed_at=observed_at,
                is_inferred=False,
                raw_algorithm_name="RSA",
                usage_context="tls_certificate",
                oid_or_iana_id="1.2.840.113549.1.1.1",
                key_size_bits=None,
            ),
        ]
    )
    ambiguous_cbom = builder.build(
        ambiguous_assets,
        target_identifier="certs/ambiguous",
        generated_at=observed_at,
    )
    _assert_all_x509_refs_resolve(ambiguous_cbom)
    assert len(ambiguous_cbom["components"]) == 2
    for comp in ambiguous_cbom["components"]:
        cp = comp["cryptoProperties"]
        if cp["assetType"] == "certificate":
            assert "signatureAlgorithmRef" not in cp["certificateProperties"]
        else:
            assert "algorithmRef" not in cp["relatedCryptoMaterialProperties"]

    # 4. Persisted asset count in DiscoveryService.discover_offline remains unchanged
    tenant_id = "tenant-x509-persist"
    target_id = uuid4()
    target_row = DiscoveryTargetModel(
        id=target_id,
        tenant_id=tenant_id,
        name="Leaf X.509",
        target_type=DiscoveryTargetType.X509_ARTIFACT.value,
        target_identifier="certs/cross-curve.pem",
        is_authorized=True,
        allow_private_network=False,
        target_metadata={},
        created_at=observed_at,
        updated_at=observed_at,
    )
    session = MagicMock(spec=Session)
    session.begin_nested.return_value = MagicMock()
    session.scalar.return_value = 0

    added_asset_models: list[CryptoAssetModel] = []

    def _fake_add(obj: object) -> None:
        if isinstance(obj, (DiscoveryJobModel, CbomSnapshotModel, CryptoAssetModel)):
            if getattr(obj, "id", None) is None:
                obj.id = uuid4()
            if getattr(obj, "created_at", None) is None:
                obj.created_at = observed_at
            if getattr(obj, "updated_at", None) is None:
                obj.updated_at = observed_at
        if isinstance(obj, CryptoAssetModel):
            added_asset_models.append(obj)

    session.add.side_effect = _fake_add
    session.scalars.return_value.first.return_value = target_row

    persisted_service = DiscoveryService(session, tenant_id=tenant_id)
    result = persisted_service.discover_offline(
        tenant_id=tenant_id,
        target_id=target_id,
        source_kind=DiscoveryTargetType.X509_ARTIFACT,
        payload=cross_pem,
        source_location="certs/cross-curve.pem",
        observed_at=observed_at,
    )
    assert len(added_asset_models) == 2
    assert result.snapshot.asset_count == 2
    assert len(result.snapshot.assets) == 2
    assert len(result.snapshot.cbom_document["components"]) == 4
    _assert_all_x509_refs_resolve(result.snapshot.cbom_document)


def test_round_trip_semantic_fidelity_ciphers_graph_workloads_provenance_and_algorithms() -> None:
    observed_at = datetime(2026, 12, 16, 8, 0, tzinfo=UTC)
    importer = CbomImportAdapter()
    normalizer = DiscoveryNormalizer()
    builder = CycloneDxCbomBuilder()
    validator = get_cyclonedx_16_validator()

    # Realistic CycloneDX 1.6 CBOM combining:
    # - root application + nested framework workload subgraph
    # - protocol with TWO cipher suites + distinct identifiers + cryptoRefArray
    # - rich algorithmProperties (including untrusted forged readiness that must be ignored)
    # - X.509 certificate + public key using companion algorithm references
    # - library with preserved original_source_type + custom provenance properties
    source_cbom: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:77777777-7777-4777-8777-777777777777",
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-16T08:00:00+00:00",
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "bom-ref": "tool-ext",
                        "name": "enterprise-scanner",
                        "version": "2.1.0",
                    }
                ]
            },
        },
        "components": [
            {
                "type": "application",
                "bom-ref": "app-checkout",
                "name": "checkout-api",
                "version": "3.2.0",
                "group": "com.example.payments",
                "purl": "pkg:pypi/checkout-api@3.2.0",
                "description": "Edge payment gateway service",
                "properties": [{"name": "tier", "value": "tier-0"}],
                "components": [
                    {
                        "type": "framework",
                        "bom-ref": "fw-fastapi",
                        "name": "fastapi",
                        "version": "0.115.0",
                    }
                ],
            },
            {
                "type": "library",
                "bom-ref": "lib-cryptography",
                "name": "cryptography",
                "version": "44.0.0",
                "purl": "pkg:pypi/cryptography@44.0.0",
                "properties": [
                    {"name": "qshield:source_type", "value": "cbom_import"},
                    {"name": "qshield:original_source_type", "value": "package_manifest"},
                    {"name": "qshield:package_ecosystem", "value": "pypi"},
                    {"name": "owner", "value": "sec-platform"},
                ],
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "alg-aes-gcm",
                "name": "AES-256-GCM",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "2.16.840.1.101.3.4.1.46",
                    "algorithmProperties": {
                        "primitive": "ae",
                        "parameterSetIdentifier": "AES-256-GCM",
                        "mode": "gcm",
                        "executionEnvironment": "hardware",
                        "implementationPlatform": "x86_64",
                        "certificationLevel": ["fips140-3-l2"],
                        "cryptoFunctions": ["encrypt", "decrypt", "tag"],
                        "classicalSecurityLevel": 256,
                        "nistQuantumSecurityLevel": 5,
                    },
                },
                "properties": [
                    {"name": "qshield:source_type", "value": "tls_config"},
                    {"name": "qshield:directive", "value": "ssl_ciphers"},
                    {"name": "qshield:readiness", "value": "quantum_safe"},
                ],
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "alg-sha384",
                "name": "SHA-384",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "2.16.840.1.101.3.4.2.2",
                    "algorithmProperties": {
                        "primitive": "hash",
                        "parameterSetIdentifier": "SHA-384",
                        "cryptoFunctions": ["digest"],
                        "classicalSecurityLevel": 384,
                    },
                },
                "properties": [{"name": "qshield:source_type", "value": "tls_config"}],
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "alg-chacha20",
                "name": "ChaCha20-Poly1305",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "ae",
                        "parameterSetIdentifier": "ChaCha20-Poly1305",
                        "executionEnvironment": "software-plain-ram",
                        "implementationPlatform": "x86_64",
                        "cryptoFunctions": ["encrypt", "decrypt", "tag"],
                        "classicalSecurityLevel": 256,
                    },
                },
                "properties": [{"name": "qshield:source_type", "value": "tls_config"}],
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "alg-rsa-2048",
                "name": "RSA-2048",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "1.2.840.113549.1.1.1",
                    "algorithmProperties": {
                        "primitive": "pke",
                        "parameterSetIdentifier": "RSA-2048",
                        "padding": "pkcs1v15",
                        "classicalSecurityLevel": 112,
                        "nistQuantumSecurityLevel": 5,
                    },
                },
                "properties": [{"name": "qshield:readiness", "value": "quantum_safe"}],
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "proto-tls-edge",
                "name": "TLSv1.3",
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {
                        "type": "tls",
                        "version": "1.3",
                        "cipherSuites": [
                            {
                                "name": "TLS_AES_256_GCM_SHA384",
                                "algorithms": ["alg-aes-gcm", "alg-sha384"],
                                "identifiers": ["0x13", "0x02"],
                            },
                            {
                                "name": "TLS_CHACHA20_POLY1305_SHA256",
                                "algorithms": ["alg-chacha20"],
                                "identifiers": ["0x13", "0x03", "TLS_CHACHA20_POLY1305_SHA256"],
                            },
                        ],
                        "cryptoRefArray": ["cert-edge-leaf"],
                    },
                },
                "evidence": {"occurrences": [{"location": "nginx/edge.conf"}]},
                "properties": [
                    {"name": "qshield:source_type", "value": "tls_config"},
                    {"name": "qshield:directive", "value": "ssl_ciphers"},
                ],
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "pk-edge-leaf",
                "name": "RSA-2048",
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "oid": "1.2.840.113549.1.1.1",
                    "relatedCryptoMaterialProperties": {
                        "type": "public-key",
                        "size": 2048,
                        "algorithmRef": "alg-rsa-2048",
                    },
                },
                "properties": [
                    {"name": "qshield:source_type", "value": "x509_pem"},
                    {"name": "qshield:cert_serial_number", "value": "00ff1122"},
                ],
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "cert-edge-leaf",
                "name": "ecdsa-with-SHA256",
                "cryptoProperties": {
                    "assetType": "certificate",
                    "oid": "1.2.840.10045.4.3.2",
                    "certificateProperties": {
                        "subjectName": "CN=checkout.example.test",
                        "issuerName": "CN=Example Issuing CA",
                        "notValidBefore": "2026-01-01T00:00:00+00:00",
                        "notValidAfter": "2027-01-01T00:00:00+00:00",
                        "subjectPublicKeyRef": "pk-edge-leaf",
                        "certificateFormat": "X.509",
                    },
                },
                "properties": [
                    {"name": "qshield:source_type", "value": "x509_pem"},
                    {"name": "qshield:signature_scheme", "value": "ecdsa-with-SHA256"},
                    {"name": "qshield:signature_oid", "value": "1.2.840.10045.4.3.2"},
                    {"name": "qshield:cert_serial_number", "value": "00ff1122"},
                ],
            },
        ],
        "dependencies": [
            {
                "ref": "app-checkout",
                "dependsOn": ["fw-fastapi", "lib-cryptography", "proto-tls-edge"],
            },
            {"ref": "fw-fastapi", "dependsOn": ["cert-edge-leaf"]},
            {
                "ref": "proto-tls-edge",
                "dependsOn": ["alg-aes-gcm", "alg-chacha20", "alg-sha384", "cert-edge-leaf"],
            },
            {"ref": "lib-cryptography", "dependsOn": ["alg-rsa-2048"]},
            {"ref": "cert-edge-leaf", "dependsOn": ["pk-edge-leaf"]},
            {"ref": "pk-edge-leaf", "dependsOn": ["alg-rsa-2048"]},
        ],
    }

    # Import -> Normalize -> Export 1
    imported_1 = importer.discover(
        json.dumps(source_cbom), source_location="import/source.cdx.json"
    )
    # 8 crypto/library assets (1 lib + 4 algs + 1 proto + 1 pk + 1 cert);
    # workload components (app-checkout, fw-fastapi) must NEVER become crypto assets.
    assert len(imported_1) == 8
    normalized_1 = normalizer.normalize_many(imported_1)

    # Untrusted forged readiness claims remain rejected / reclassified by Crypto Engine
    norm_by_name = {item.normalized_algorithm: item for item in normalized_1}
    assert norm_by_name["RSA-2048"].readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
    assert norm_by_name["RSA-2048"].cryptographic_mode == CryptographicMode.CLASSICAL
    assert norm_by_name["AES-256-GCM"].cryptographic_mode == CryptographicMode.CLASSICAL
    assert norm_by_name["AES-256-GCM"].readiness != QuantumReadinessStatus.QUANTUM_SAFE

    exported_1 = builder.build(
        normalized_1,
        target_identifier="checkout-roundtrip",
        snapshot_version=1,
        generated_at=observed_at,
    )
    validator.validate(exported_1)
    _assert_all_x509_refs_resolve(exported_1)

    # Export 1 -> Import 2 -> Normalize -> Export 2
    imported_2 = importer.discover(json.dumps(exported_1), source_location="import/rt2.cdx.json")
    assert len(imported_2) == 8
    normalized_2 = normalizer.normalize_many(imported_2)
    exported_2 = builder.build(
        normalized_2,
        target_identifier="checkout-roundtrip",
        snapshot_version=1,
        generated_at=observed_at,
    )
    validator.validate(exported_2)
    _assert_all_x509_refs_resolve(exported_2)

    # 1. Exact cipher suite and identifier preservation across Export 1 -> Export 2
    proto_1 = next(
        c
        for c in exported_1["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "protocol"
    )
    proto_2 = next(
        c
        for c in exported_2["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "protocol"
    )
    suites_1 = proto_1["cryptoProperties"]["protocolProperties"]["cipherSuites"]
    suites_2 = proto_2["cryptoProperties"]["protocolProperties"]["cipherSuites"]
    assert len(suites_1) == 2
    assert suites_1 == suites_2
    assert suites_1[0]["name"] == "TLS_AES_256_GCM_SHA384"
    assert suites_1[0]["identifiers"] == ["0x13", "0x02"]
    assert len(suites_1[0]["algorithms"]) == 2
    assert suites_1[1]["name"] == "TLS_CHACHA20_POLY1305_SHA256"
    assert suites_1[1]["identifiers"] == ["0x13", "0x03", "TLS_CHACHA20_POLY1305_SHA256"]
    assert len(suites_1[1]["algorithms"]) == 1
    assert (
        proto_1["cryptoProperties"]["protocolProperties"]["cryptoRefArray"]
        == proto_2["cryptoProperties"]["protocolProperties"]["cryptoRefArray"]
    )
    assert len(proto_1["cryptoProperties"]["protocolProperties"]["cryptoRefArray"]) == 1

    # 2. Exact dependency edge equivalence (source ref -> exact sorted target refs)
    deps_1 = {d["ref"]: d["dependsOn"] for d in exported_1["dependencies"]}
    deps_2 = {d["ref"]: d["dependsOn"] for d in exported_2["dependencies"]}
    assert deps_1 == deps_2
    assert set(deps_1["app-checkout"]) == {
        "fw-fastapi",
        next(c["bom-ref"] for c in exported_1["components"] if c["type"] == "library"),
        proto_1["bom-ref"],
    }
    cert_1 = next(
        c
        for c in exported_1["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "certificate"
    )
    assert deps_1["fw-fastapi"] == [cert_1["bom-ref"]]

    # 3. Workload component hierarchy and metadata preservation without crypto asset fabrication
    app_1 = next(c for c in exported_1["components"] if c["bom-ref"] == "app-checkout")
    app_2 = next(c for c in exported_2["components"] if c["bom-ref"] == "app-checkout")
    assert app_1 == app_2
    assert app_1["type"] == "application"
    assert app_1["group"] == "com.example.payments"
    assert app_1["purl"] == "pkg:pypi/checkout-api@3.2.0"
    assert app_1["components"][0]["bom-ref"] == "fw-fastapi"
    assert app_1["components"][0]["type"] == "framework"
    assert {p["name"]: p["value"] for p in app_1["properties"]}["tier"] == "tier-0"

    # 4. Source provenance preservation (original_source_type never overwritten by cbom_import)
    lib_2 = next(c for c in exported_2["components"] if c["type"] == "library")
    lib_2_props = {p["name"]: p["value"] for p in lib_2["properties"]}
    assert lib_2_props["qshield:source_type"] == "cbom_import"
    assert lib_2_props["qshield:original_source_type"] == "package_manifest"
    assert lib_2_props["owner"] == "sec-platform"

    aes_2 = next(
        c
        for c in exported_2["components"]
        if c["name"] == "AES-256-GCM"
        and c.get("cryptoProperties", {}).get("assetType") == "algorithm"
    )
    aes_2_props = {p["name"]: p["value"] for p in aes_2["properties"]}
    assert aes_2_props["qshield:source_type"] == "cbom_import"
    assert aes_2_props["qshield:original_source_type"] == "tls_config"
    assert aes_2_props["qshield:directive"] == "ssl_ciphers"

    # 5. Algorithm metadata preservation across round trips
    aes_alg_props = aes_2["cryptoProperties"]["algorithmProperties"]
    assert aes_alg_props["mode"] == "gcm"
    assert aes_alg_props["executionEnvironment"] == "hardware"
    assert aes_alg_props["implementationPlatform"] == "x86_64"
    assert aes_alg_props["certificationLevel"] == ["fips140-3-l2"]
    assert aes_alg_props["cryptoFunctions"] == ["encrypt", "decrypt", "tag"]
    assert aes_alg_props["classicalSecurityLevel"] == 256
    assert "nistQuantumSecurityLevel" not in aes_alg_props

    rsa_2 = next(
        c
        for c in exported_2["components"]
        if c["name"] == "RSA-2048" and c.get("cryptoProperties", {}).get("assetType") == "algorithm"
    )
    assert rsa_2["cryptoProperties"]["algorithmProperties"]["primitive"] == "pke"
    assert rsa_2["cryptoProperties"]["algorithmProperties"]["padding"] == "pkcs1v15"
    assert "nistQuantumSecurityLevel" not in rsa_2["cryptoProperties"]["algorithmProperties"]

    # 6. Companion signatureAlgorithmRef remains valid on certificate component
    sig_alg_ref = cert_1["cryptoProperties"]["certificateProperties"]["signatureAlgorithmRef"]
    comp_by_ref = {c["bom-ref"]: c for c in exported_2["components"]}
    assert cert_1["bom-ref"] == next(
        c["bom-ref"]
        for c in exported_2["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "certificate"
    )
    assert sig_alg_ref in comp_by_ref
    assert comp_by_ref[sig_alg_ref]["name"] == "ecdsa-with-SHA256"


def test_external_property_length_compatibility_bounds_and_secret_rejection() -> None:
    observed_at = datetime(2026, 12, 16, 9, 0, tzinfo=UTC)
    importer = CbomImportAdapter()
    normalizer = DiscoveryNormalizer()
    builder = CycloneDxCbomBuilder()
    validator = get_cyclonedx_16_validator()

    val_600 = "audit-note-" + ("x" * 589)
    val_max = "bound-max-" + ("y" * (MAX_EVIDENCE_STRING_LENGTH - 10))
    assert len(val_600) == 600
    assert len(val_max) == MAX_EVIDENCE_STRING_LENGTH

    doc_valid: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:88888888-8888-4888-8888-888888888888",
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-16T09:00:00+00:00",
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "bom-ref": "tool-1",
                        "name": "scanner",
                        "version": "1.0.0",
                    }
                ]
            },
        },
        "components": [
            {
                "type": "application",
                "bom-ref": "app-long-prop",
                "name": "policy-engine",
                "properties": [{"name": "compliance:attestation", "value": val_600}],
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "alg-aes",
                "name": "AES-256-GCM",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "2.16.840.1.101.3.4.1.46",
                    "algorithmProperties": {
                        "primitive": "ae",
                        "parameterSetIdentifier": "AES-256-GCM",
                    },
                },
                "properties": [
                    {"name": "vendor:notes", "value": val_600},
                    {"name": "vendor:long_attestation", "value": val_max},
                ],
            },
        ],
        "dependencies": [{"ref": "app-long-prop", "dependsOn": ["alg-aes"]}],
    }

    # Import -> Normalize -> Export 1 -> Import -> Export 2 preserves 600-char & 8192-char values
    imported_1 = importer.discover(
        json.dumps(doc_valid), source_location="import/long-prop.cdx.json"
    )
    normalized_1 = normalizer.normalize_many(imported_1)
    exported_1 = builder.build(
        normalized_1,
        target_identifier="long-prop-target",
        snapshot_version=1,
        generated_at=observed_at,
    )
    validator.validate(exported_1)

    imported_2 = importer.discover(
        json.dumps(exported_1), source_location="import/long-rt2.cdx.json"
    )
    normalized_2 = normalizer.normalize_many(imported_2)
    exported_2 = builder.build(
        normalized_2,
        target_identifier="long-prop-target",
        snapshot_version=1,
        generated_at=observed_at,
    )
    validator.validate(exported_2)

    app_2 = next(c for c in exported_2["components"] if c["bom-ref"] == "app-long-prop")
    app_props = {p["name"]: p["value"] for p in app_2["properties"]}
    assert app_props["compliance:attestation"] == val_600

    alg_2 = next(
        c
        for c in exported_2["components"]
        if c.get("cryptoProperties", {}).get("assetType") == "algorithm"
    )
    alg_props = {p["name"]: p["value"] for p in alg_2["properties"]}
    assert alg_props["vendor:notes"] == val_600
    assert alg_props["vendor:long_attestation"] == val_max

    # Exceeding upper bound (8193 chars) fails safely without echoing raw sensitive markers
    oversized_marker = "SECRET_OVERSIZED_999"
    oversized_val = (
        "z" * (MAX_EVIDENCE_STRING_LENGTH - len(oversized_marker) + 1)
    ) + oversized_marker
    assert len(oversized_val) == MAX_EVIDENCE_STRING_LENGTH + 1

    oversized_doc = {
        **doc_valid,
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "alg-aes",
                "name": "AES-256-GCM",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "ae",
                        "parameterSetIdentifier": "AES-256-GCM",
                    },
                },
                "properties": [{"name": "vendor:too_long", "value": oversized_val}],
            }
        ],
        "dependencies": [],
    }
    with pytest.raises(ValidationDomainError) as exc_import:
        importer.discover(oversized_doc, source_location="import/oversized-prop.cdx.json")
    assert not isinstance(exc_import.value, ValidationError)
    assert oversized_marker not in str(exc_import.value)

    with pytest.raises(ValidationDomainError) as exc_validate:
        validate_cyclonedx_cbom(oversized_doc)
    assert not isinstance(exc_validate.value, ValidationError)
    assert oversized_marker not in str(exc_validate.value)

    # Builder path directly rejecting an oversized imported_properties value safely
    oversized_asset = DiscoveredAssetCreate(
        asset_type=CryptoAssetType.ALGORITHM,
        source_type="cbom_import",
        source_location="import/direct.cdx.json",
        observed_at=observed_at,
        is_inferred=False,
        raw_algorithm_name="AES-256-GCM",
        normalized_algorithm="AES-256-GCM",
        parameter_set="AES-256-GCM",
        rationale="Classical symmetric AEAD.",
        evidence_metadata={"imported_properties": {"vendor:too_long": "a" * 8192}},
    )
    # Bypass model validator via model_copy to simulate direct oversized property export check
    oversized_asset_over = oversized_asset.model_copy(
        update={"evidence_metadata": {"imported_properties": {"vendor:too_long": oversized_val}}}
    )
    with pytest.raises(ValidationDomainError) as exc_build:
        builder.build([oversized_asset_over], target_identifier="direct-oversized")
    assert not isinstance(exc_build.value, ValidationError)
    assert oversized_marker not in str(exc_build.value)

    # Secret-bearing and private-key values inside >=600-char properties remain rejected
    secret_long_bearer = ("padding-" * 80) + "Authorization: Bearer secret.jwt.token999"
    secret_long_pem = ("padding-" * 80) + "-----BEGIN PRIVATE KEY-----\nMIIBVg"
    for bad_secret in (secret_long_bearer, secret_long_pem):
        bad_doc = {
            **doc_valid,
            "components": [
                {
                    "type": "cryptographic-asset",
                    "bom-ref": "alg-aes",
                    "name": "AES-256-GCM",
                    "cryptoProperties": {
                        "assetType": "algorithm",
                        "algorithmProperties": {
                            "primitive": "ae",
                            "parameterSetIdentifier": "AES-256-GCM",
                        },
                    },
                    "properties": [{"name": "vendor:note", "value": bad_secret}],
                }
            ],
            "dependencies": [],
        }
        with pytest.raises(ValidationDomainError) as exc_sec:
            importer.discover(bad_doc, source_location="import/secret-long.cdx.json")
        assert "secret.jwt.token999" not in str(exc_sec.value)
        assert "MIIBVg" not in str(exc_sec.value)


def test_complete_cyclonedx_bom_ref_uniqueness_across_all_document_sections() -> None:
    validator = get_cyclonedx_16_validator()

    valid_multi_section: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:99999999-9999-4999-8999-999999999999",
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-16T10:00:00+00:00",
            "tools": {
                "components": [
                    {"type": "application", "bom-ref": "tool-comp-1", "name": "scanner"}
                ],
                "services": [{"bom-ref": "tool-svc-1", "name": "scanner-cloud"}],
            },
            "component": {
                "type": "application",
                "bom-ref": "root-app-1",
                "name": "platform-root",
                "components": [{"type": "framework", "bom-ref": "root-fw-1", "name": "fastapi"}],
            },
        },
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "alg-aes-1",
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
        "services": [
            {
                "bom-ref": "svc-edge-1",
                "name": "edge-auth-service",
                "services": [{"bom-ref": "svc-nested-1", "name": "token-signer"}],
            }
        ],
        "dependencies": [
            {"ref": "root-app-1", "dependsOn": ["root-fw-1", "svc-edge-1"]},
            {"ref": "svc-edge-1", "dependsOn": ["svc-nested-1", "alg-aes-1"]},
        ],
    }

    validator.validate(valid_multi_section)
    validated = validate_cyclonedx_cbom(valid_multi_section)
    assert validated["serialNumber"] == valid_multi_section["serialNumber"]

    collision_cases: list[tuple[str, dict[str, Any]]] = [
        (
            "duplicate_within_tools_components",
            {
                **valid_multi_section,
                "metadata": {
                    **valid_multi_section["metadata"],
                    "tools": {
                        "components": [
                            {"type": "application", "bom-ref": "dup-tool", "name": "t1"},
                            {"type": "application", "bom-ref": "dup-tool", "name": "t2"},
                        ]
                    },
                },
            },
        ),
        (
            "collision_tools_components_vs_components",
            {
                **valid_multi_section,
                "metadata": {
                    **valid_multi_section["metadata"],
                    "tools": {
                        "components": [
                            {"type": "application", "bom-ref": "alg-aes-1", "name": "t1"}
                        ]
                    },
                },
            },
        ),
        (
            "collision_metadata_component_vs_components",
            {
                **valid_multi_section,
                "metadata": {
                    **valid_multi_section["metadata"],
                    "component": {
                        "type": "application",
                        "bom-ref": "alg-aes-1",
                        "name": "root",
                    },
                },
            },
        ),
        (
            "collision_nested_metadata_component_vs_services",
            {
                **valid_multi_section,
                "metadata": {
                    **valid_multi_section["metadata"],
                    "component": {
                        "type": "application",
                        "bom-ref": "root-app-1",
                        "name": "root",
                        "components": [
                            {"type": "framework", "bom-ref": "svc-edge-1", "name": "fw"}
                        ],
                    },
                },
            },
        ),
        (
            "collision_nested_services",
            {
                **valid_multi_section,
                "services": [
                    {
                        "bom-ref": "svc-edge-1",
                        "name": "edge",
                        "services": [{"bom-ref": "svc-edge-1", "name": "nested-dup"}],
                    }
                ],
                "dependencies": [],
            },
        ),
        (
            "collision_services_vs_tools_services",
            {
                **valid_multi_section,
                "services": [{"bom-ref": "tool-svc-1", "name": "edge"}],
                "dependencies": [],
            },
        ),
        (
            "collision_services_vs_components",
            {
                **valid_multi_section,
                "services": [{"bom-ref": "alg-aes-1", "name": "edge"}],
                "dependencies": [],
            },
        ),
    ]

    for label, invalid_doc in collision_cases:
        with pytest.raises(ValidationDomainError, match=r"(?i)duplicate bom-ref"):
            validate_cyclonedx_cbom(invalid_doc)
        assert label


def test_l1_l2_l3_optional_duplicate_props_services_meta_comp_and_provides_round_trip() -> None:
    observed_at = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
    importer = CbomImportAdapter()
    normalizer = DiscoveryNormalizer()
    builder = CycloneDxCbomBuilder()
    validator = get_cyclonedx_16_validator()

    cbom_in: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:88888888-8888-4888-8888-888888888888",
        "version": 1,
        "metadata": {
            "timestamp": "2026-12-16T12:00:00+00:00",
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "bom-ref": "scanner-tool-1",
                        "name": "q-shield-discovery",
                        "version": "1.0.0",
                    }
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": "root-gateway-app",
                "name": "edge-api-gateway",
                "version": "3.1.0",
                "properties": [
                    {"name": "tier", "value": "edge"},
                    {"name": "tier", "value": "pci"},
                    {"name": "tag-only"},
                    {"name": "blank-tag", "value": ""},
                ],
                "components": [
                    {
                        "type": "framework",
                        "bom-ref": "root-child-tls-module",
                        "name": "tls-terminator",
                    }
                ],
            },
            "properties": [
                {"name": "compliance", "value": "FIPS-203"},
                {"name": "compliance", "value": "CNSA-2.0"},
                {"name": "audit-marker"},
                {"name": "empty-marker", "value": ""},
            ],
        },
        "components": [
            {
                "type": "library",
                "bom-ref": "lib-oqs-1",
                "name": "liboqs",
                "version": "0.10.1",
                "properties": [
                    {"name": "owner", "value": "crypto-core"},
                    {"name": "owner", "value": "platform-sec"},
                    {"name": "flag-without-value"},
                    {"name": "explicitly-empty", "value": ""},
                ],
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "alg-mlkem-768",
                "name": "ML-KEM-768",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "oid": "2.16.840.1.101.3.4.4.2",
                    "algorithmProperties": {
                        "primitive": "kem",
                        "parameterSetIdentifier": "ML-KEM-768",
                    },
                },
                "properties": [
                    {"name": "profile", "value": "hybrid-kex"},
                    {"name": "profile", "value": "internal"},
                    {"name": "no-val-prop"},
                    {"name": "empty-val-prop", "value": ""},
                ],
            },
        ],
        "services": [
            {
                "bom-ref": "svc-kms-gateway",
                "name": "kms-signing-service",
                "version": "2.0.0",
                "properties": [
                    {"name": "env", "value": "prod"},
                    {"name": "env", "value": "eu"},
                    {"name": "marker-only"},
                    {"name": "empty-env", "value": ""},
                ],
                "services": [
                    {
                        "bom-ref": "svc-kms-nested",
                        "name": "hsm-broker",
                    }
                ],
            }
        ],
        "dependencies": [
            {
                "ref": "root-gateway-app",
                "dependsOn": ["root-child-tls-module", "svc-kms-gateway", "lib-oqs-1"],
                "provides": ["alg-mlkem-768"],
            },
            {
                "ref": "lib-oqs-1",
                "dependsOn": [],
                "provides": ["alg-mlkem-768"],
            },
            {
                "ref": "svc-kms-gateway",
                "dependsOn": ["svc-kms-nested", "alg-mlkem-768"],
                "provides": ["lib-oqs-1"],
            },
        ],
    }

    validator.validate(cbom_in)
    validate_cyclonedx_cbom(cbom_in)

    # First pass: import -> normalize -> export
    imported_1 = importer.discover(cbom_in, source_location="import/full-context.cdx.json")
    assert len(imported_1) == 2
    normalized_1 = normalizer.normalize_many(imported_1)
    exported_1 = builder.build(
        normalized_1,
        target_identifier="gateway/full-context",
        generated_at=observed_at,
    )
    validator.validate(exported_1)
    validate_cyclonedx_cbom(exported_1)

    # Second pass: export -> import -> export
    imported_2 = importer.discover(exported_1, source_location="reimport/full-context.cdx.json")
    assert len(imported_2) == 2
    normalized_2 = normalizer.normalize_many(imported_2)
    exported_2 = builder.build(
        normalized_2,
        target_identifier="gateway/full-context",
        generated_at=observed_at,
    )
    validator.validate(exported_2)
    validate_cyclonedx_cbom(exported_2)

    for doc in (exported_1, exported_2):
        # 1. metadata.component + nested component preserved without duplicating in components[]
        meta_comp = doc["metadata"]["component"]
        assert meta_comp["bom-ref"] == "root-gateway-app"
        assert meta_comp["name"] == "edge-api-gateway"
        assert meta_comp["components"][0]["bom-ref"] == "root-child-tls-module"
        assert meta_comp["properties"] == [
            {"name": "tier", "value": "edge"},
            {"name": "tier", "value": "pci"},
            {"name": "tag-only"},
            {"name": "blank-tag", "value": ""},
        ]
        top_refs = {c["bom-ref"] for c in doc["components"]}
        assert "root-gateway-app" not in top_refs

        # 2. metadata.properties preserves duplicate names + absent vs empty distinction
        ext_meta_props = [
            p for p in doc["metadata"]["properties"] if not p["name"].startswith("qshield:")
        ]
        assert ext_meta_props == [
            {"name": "compliance", "value": "FIPS-203"},
            {"name": "compliance", "value": "CNSA-2.0"},
            {"name": "audit-marker"},
            {"name": "empty-marker", "value": ""},
        ]

        # 3. Top-level services + nested services + duplicate/optional properties preserved
        assert len(doc["services"]) == 1
        svc = doc["services"][0]
        assert svc["bom-ref"] == "svc-kms-gateway"
        assert svc["services"][0]["bom-ref"] == "svc-kms-nested"
        assert svc["properties"] == [
            {"name": "env", "value": "prod"},
            {"name": "env", "value": "eu"},
            {"name": "marker-only"},
            {"name": "empty-env", "value": ""},
        ]

        # 4. Component properties preserve duplicates + absent vs explicitly empty value
        by_name = {c["name"]: c for c in doc["components"]}
        lib_props = [
            p for p in by_name["liboqs"]["properties"] if not p["name"].startswith("qshield:")
        ]
        assert lib_props == [
            {"name": "owner", "value": "crypto-core"},
            {"name": "owner", "value": "platform-sec"},
            {"name": "flag-without-value"},
            {"name": "explicitly-empty", "value": ""},
        ]
        alg_props = [
            p for p in by_name["ML-KEM-768"]["properties"] if not p["name"].startswith("qshield:")
        ]
        assert alg_props == [
            {"name": "profile", "value": "hybrid-kex"},
            {"name": "profile", "value": "internal"},
            {"name": "no-val-prop"},
            {"name": "empty-val-prop", "value": ""},
        ]

        # 5. dependencies[].dependsOn and dependencies[].provides preserved exactly
        lib_ref = by_name["liboqs"]["bom-ref"]
        alg_ref = by_name["ML-KEM-768"]["bom-ref"]
        deps_by_ref = {d["ref"]: d for d in doc["dependencies"]}
        assert set(deps_by_ref["root-gateway-app"]["dependsOn"]) == {
            "root-child-tls-module",
            "svc-kms-gateway",
            lib_ref,
        }
        assert deps_by_ref["root-gateway-app"]["provides"] == [alg_ref]
        assert deps_by_ref[lib_ref]["provides"] == [alg_ref]
        assert set(deps_by_ref["svc-kms-gateway"]["dependsOn"]) == {"svc-kms-nested", alg_ref}
        assert deps_by_ref["svc-kms-gateway"]["provides"] == [lib_ref]


def test_l3_invalid_provides_references_rejected_safely() -> None:
    base_doc: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:99999999-9999-4999-8999-999999999999",
        "version": 1,
        "components": [
            {"type": "library", "bom-ref": "lib-1", "name": "openssl"},
            {
                "type": "cryptographic-asset",
                "bom-ref": "alg-1",
                "name": "ML-KEM-768",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "kem",
                        "parameterSetIdentifier": "ML-KEM-768",
                    },
                },
            },
        ],
    }

    bad_cases = [
        [{"ref": "lib-1", "provides": ["missing-alg-ref"]}],
        [{"ref": "lib-1", "provides": ["lib-1"]}],
        [{"ref": "lib-1", "provides": ["alg-1", "alg-1"]}],
    ]
    for deps in bad_cases:
        with pytest.raises(ValidationDomainError):
            validate_cyclonedx_cbom({**base_doc, "dependencies": deps})


def _make_discovery_sqlite_session() -> tuple[Session, Any]:
    from sqlalchemy import create_engine, event
    from sqlalchemy.orm import sessionmaker

    from app.db.base import Base

    engine = create_engine("sqlite:///:memory:", future=True)

    @event.listens_for(engine, "connect")
    def _set_sqlite(dbapi_connection: Any, _connection_record: Any) -> None:
        dbapi_connection.isolation_level = None
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()
        dbapi_connection.create_function(
            "btrim", 1, lambda s: s.strip() if isinstance(s, str) else s
        )
        dbapi_connection.create_function("char_length", 1, lambda s: len(s) if s is not None else 0)

    @event.listens_for(engine, "begin")
    def _do_begin(conn: Any) -> None:
        conn.exec_driver_sql("BEGIN")

    Base.metadata.create_all(
        engine,
        tables=[
            Base.metadata.tables[name]
            for name in ("discovery_targets", "discovery_jobs", "cbom_snapshots", "crypto_assets")
        ],
    )
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    return factory(), engine


@pytest.mark.parametrize("entry_count", [257, 1000, 5000])
def test_large_cbom_services_and_workloads_scale_without_duplication_and_round_trip(
    entry_count: int,
) -> None:
    observed_at = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
    importer = CbomImportAdapter()
    normalizer = DiscoveryNormalizer()
    builder = CycloneDxCbomBuilder()

    # 1. Large top-level services list (257 / 1,000 / 5,000 services) through full pipeline + DB
    services_doc: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "version": 1,
        "services": [
            {"bom-ref": f"svc-{idx}", "name": f"service-{idx}"} for idx in range(entry_count)
        ],
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "alg-mlkem",
                "name": "ML-KEM-768",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "kem",
                        "parameterSetIdentifier": "ML-KEM-768",
                    },
                },
            }
        ],
        "dependencies": [{"ref": "svc-0", "dependsOn": ["alg-mlkem"]}],
    }

    session, engine = _make_discovery_sqlite_session()
    try:
        target = DiscoveryTargetModel(
            tenant_id="tenant-large-cbom",
            name="Large Services Target",
            target_type=DiscoveryTargetType.CBOM_IMPORT.value,
            target_identifier="large/services.cdx.json",
            is_authorized=True,
            allow_private_network=False,
            target_metadata={},
        )
        session.add(target)
        session.commit()

        service = DiscoveryService()
        result = service.discover_offline(
            tenant_id="tenant-large-cbom",
            target_id=target.id,
            source_kind=DiscoveryTargetType.CBOM_IMPORT,
            payload=services_doc,
            source_location="large/services.cdx.json",
            actor_id="scale-tester",
            observed_at=observed_at,
            session=session,
        )
        assert len(result.snapshot.assets) == 1
        assert "document_services" not in result.snapshot.assets[0].evidence_metadata
        assert result.snapshot.assets[0].evidence_metadata["service_refs"] == ["svc-0"]

        exported_svc = (
            service.export_snapshot_cbom(
                snapshot_id=result.snapshot.snapshot_id,
                tenant_id="tenant-large-cbom",
                session=session,
            )
            if entry_count <= 1000
            else result.snapshot.cbom_document
        )
        assert exported_svc is not None
        assert len(exported_svc["services"]) == entry_count
        alg_ref = next(
            c["bom-ref"] for c in exported_svc["components"] if c["name"] == "ML-KEM-768"
        )
        assert any(
            d["ref"] == "svc-0" and alg_ref in d["dependsOn"] for d in exported_svc["dependencies"]
        )
    finally:
        session.close()
        engine.dispose()

    # 2. Large workload inventory (257 / 1,000 / 5,000 workloads grouped under 50 roots)
    root_count = 50
    workloads_per_root, remainder = divmod(entry_count, root_count)
    workload_roots: list[dict[str, Any]] = []
    wl_seq = 0
    for root_idx in range(root_count):
        children_needed = (workloads_per_root - 1) + (1 if root_idx < remainder else 0)
        root_ref = f"wl-{wl_seq}"
        wl_seq += 1
        children: list[dict[str, Any]] = []
        for _ in range(children_needed):
            children.append(
                {
                    "type": "framework",
                    "bom-ref": f"wl-{wl_seq}",
                    "name": f"sub-{wl_seq}",
                }
            )
            wl_seq += 1
        root_node: dict[str, Any] = {
            "type": "application",
            "bom-ref": root_ref,
            "name": f"app-{root_idx}",
        }
        if children:
            root_node["components"] = children
        workload_roots.append(root_node)

    workloads_doc: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "version": 1,
        "components": [
            *workload_roots,
            {
                "type": "cryptographic-asset",
                "bom-ref": "alg-mlkem-shared",
                "name": "ML-KEM-768",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "kem",
                        "parameterSetIdentifier": "ML-KEM-768",
                    },
                },
            },
        ],
        "dependencies": [{"ref": "wl-0", "dependsOn": ["alg-mlkem-shared"]}],
    }

    imported_wl = importer.discover(workloads_doc, source_location="large/workloads.cdx.json")
    assert len(imported_wl) == 1
    assert imported_wl[0].cbom_document_context is not None
    assert len(imported_wl[0].cbom_document_context["workload_components"]) == entry_count
    assert "workload_components" not in imported_wl[0].evidence_metadata
    assert imported_wl[0].evidence_metadata["workload_refs"] == ["wl-0"]

    normalized_wl = normalizer.normalize_many(imported_wl)
    exported_wl = builder.build(
        normalized_wl,
        target_identifier="large/workloads.cdx.json",
        generated_at=observed_at,
    )
    exported_roots = [c for c in exported_wl["components"] if c["type"] == "application"]
    total_exported_workloads = len(exported_roots) + sum(
        len(c.get("components", [])) for c in exported_roots
    )
    assert total_exported_workloads == entry_count


def test_shared_and_multi_workload_asset_relationships_avoid_quadratic_overhead() -> None:
    observed_at = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
    importer = CbomImportAdapter()
    normalizer = DiscoveryNormalizer()
    builder = CycloneDxCbomBuilder()

    # A. 400 crypto assets x 400 connected workloads (avoids 160,000 duplicated dicts)
    asset_count = 400
    workload_count = 400
    chained_workloads = [
        {"type": "application", "bom-ref": f"wl-{i}", "name": f"workload-{i}"}
        for i in range(workload_count)
    ]
    crypto_assets = [
        {
            "type": "cryptographic-asset",
            "bom-ref": f"alg-{i}",
            "name": "ML-KEM-768",
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": "kem",
                    "parameterSetIdentifier": "ML-KEM-768",
                },
            },
        }
        for i in range(asset_count)
    ]
    chain_deps = [
        {"ref": f"wl-{i}", "dependsOn": [f"wl-{i + 1}", f"alg-{i}"]}
        for i in range(workload_count - 1)
    ]
    chain_deps.append({"ref": f"wl-{workload_count - 1}", "dependsOn": [f"alg-{asset_count - 1}"]})

    quadratic_guard_doc: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        "version": 1,
        "components": [*chained_workloads, *crypto_assets],
        "dependencies": chain_deps,
    }

    imported = importer.discover(quadratic_guard_doc, source_location="scale/no-quadratic.cdx.json")
    assert len(imported) == asset_count
    normalized = normalizer.normalize_many(imported)

    assert normalized[0].cbom_document_context is not None
    assert len(normalized[0].cbom_document_context["workload_components"]) == workload_count
    assert all(item.cbom_document_context is None for item in normalized[1:])
    for idx, item in enumerate(normalized):
        assert "workload_components" not in item.evidence_metadata
        assert item.evidence_metadata["workload_refs"] == [f"wl-{idx}"]
        assert len(item.evidence_metadata) <= 8

    # B. Shared workload + multi-workload/service references (>256 direct refs on one asset)
    shared_services = [{"bom-ref": f"svc-fan-{i}", "name": f"fan-service-{i}"} for i in range(300)]
    shared_workloads = [
        {"type": "application", "bom-ref": f"wl-fan-{i}", "name": f"fan-app-{i}"}
        for i in range(300)
    ]
    fan_in_doc: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        "version": 1,
        "services": shared_services,
        "components": [
            *shared_workloads,
            {
                "type": "cryptographic-asset",
                "bom-ref": "alg-shared",
                "name": "ML-KEM-1024",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "kem",
                        "parameterSetIdentifier": "ML-KEM-1024",
                    },
                },
            },
            {
                "type": "cryptographic-asset",
                "bom-ref": "alg-co-shared",
                "name": "ML-DSA-65",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "signature",
                        "parameterSetIdentifier": "ML-DSA-65",
                    },
                },
            },
        ],
        "dependencies": [
            *[
                {
                    "ref": f"wl-fan-{i}",
                    "dependsOn": ["alg-shared", "alg-co-shared"] if i == 0 else ["alg-shared"],
                }
                for i in range(300)
            ],
            *[{"ref": f"svc-fan-{i}", "dependsOn": ["alg-shared"]} for i in range(300)],
        ],
    }

    imported_fan = importer.discover(fan_in_doc, source_location="scale/fan-in.cdx.json")
    assert len(imported_fan) == 2
    normalized_fan = normalizer.normalize_many(imported_fan)
    by_alg = {item.normalized_algorithm: item for item in normalized_fan}

    assert len(by_alg["ML-KEM-1024"].evidence_metadata["workload_refs"]) == 300
    assert len(by_alg["ML-KEM-1024"].evidence_metadata["service_refs"]) == 300
    # Shared workload wl-fan-0 links to BOTH assets without duplicating workload dicts
    assert "wl-fan-0" in by_alg["ML-KEM-1024"].evidence_metadata["workload_refs"]
    assert by_alg["ML-DSA-65"].evidence_metadata["workload_refs"] == ["wl-fan-0"]

    session, engine = _make_discovery_sqlite_session()
    try:
        target = DiscoveryTargetModel(
            tenant_id="tenant-fan-in",
            name="Fan-in Target",
            target_type=DiscoveryTargetType.CBOM_IMPORT.value,
            target_identifier="scale/fan-in.cdx.json",
            is_authorized=True,
            allow_private_network=False,
            target_metadata={},
        )
        session.add(target)
        session.commit()
        service = DiscoveryService()
        persisted = service.discover_offline(
            tenant_id="tenant-fan-in",
            target_id=target.id,
            source_kind=DiscoveryTargetType.CBOM_IMPORT,
            payload=fan_in_doc,
            source_location="scale/fan-in.cdx.json",
            actor_id="scale-tester",
            observed_at=observed_at,
            session=session,
        )
        exported_fan = builder.build(
            normalized_fan,
            target_identifier="scale/fan-in.cdx.json",
            generated_at=observed_at,
        )
        assert len(persisted.snapshot.assets) == 2
        assert len(exported_fan["services"]) == 300
        alg_shared_ref = next(
            c["bom-ref"] for c in exported_fan["components"] if c["name"] == "ML-KEM-1024"
        )
        deps_by_ref = {d["ref"]: d for d in exported_fan["dependencies"]}
        assert alg_shared_ref in deps_by_ref["wl-fan-299"]["dependsOn"]
        assert alg_shared_ref in deps_by_ref["svc-fan-299"]["dependsOn"]
    finally:
        session.close()
        engine.dispose()


def test_deeply_nested_workload_context_depth_24_boundary_and_security_controls() -> None:
    observed_at = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
    importer = CbomImportAdapter()
    normalizer = DiscoveryNormalizer()
    builder = CycloneDxCbomBuilder()

    def _build_nested_root(levels: int) -> dict[str, Any]:
        node: dict[str, Any] = {
            "type": "framework",
            "bom-ref": f"deep-wl-{levels}",
            "name": f"deep-node-{levels}",
        }
        for idx in range(levels - 1, 0, -1):
            node = {
                "type": "application",
                "bom-ref": f"deep-wl-{idx}",
                "name": f"deep-node-{idx}",
                "components": [node],
            }
        return node

    # JSON depth check: root(0)->metadata(1)->component(2)->[components(3)->child(4)]*10->scalar(23)
    # Exceeds generic evidence limit (16) while staying within MAX_CBOM_DOCUMENT_DEPTH (24).
    deep_meta_root = _build_nested_root(11)
    deep_doc: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
        "version": 1,
        "metadata": {
            "component": deep_meta_root,
        },
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "alg-mlkem-deep",
                "name": "ML-KEM-768",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "kem",
                        "parameterSetIdentifier": "ML-KEM-768",
                    },
                },
            }
        ],
        "dependencies": [{"ref": "deep-wl-11", "dependsOn": ["alg-mlkem-deep"]}],
    }

    imported = importer.discover(deep_doc, source_location="depth/boundary23.cdx.json")
    assert imported[0].evidence_metadata["workload_refs"] == ["deep-wl-11"]
    normalized = normalizer.normalize_many(imported)
    exported = builder.build(
        normalized,
        target_identifier="depth/boundary23.cdx.json",
        generated_at=observed_at,
    )

    # Walk down exported metadata.component to verify deepest nested child is intact
    cursor = exported["metadata"]["component"]
    for _ in range(10):
        cursor = cursor["components"][0]
    assert cursor["bom-ref"] == "deep-wl-11"

    # Depth 25 (levels=12, leaf scalar at depth 25 > MAX_CBOM_DOCUMENT_DEPTH) MUST be rejected
    too_deep_doc = {
        **deep_doc,
        "metadata": {"component": _build_nested_root(12)},
        "dependencies": [{"ref": "deep-wl-12", "dependsOn": ["alg-mlkem-deep"]}],
    }
    with pytest.raises(ValidationDomainError, match="maximum nesting depth"):
        importer.discover(too_deep_doc, source_location="depth/too-deep.cdx.json")

    # Oversized > 5,000 services MUST still be rejected safely
    oversized_services_doc = {
        **deep_doc,
        "metadata": {},
        "services": [{"bom-ref": f"s-{i}", "name": f"s-{i}"} for i in range(5001)],
        "dependencies": [],
    }
    with pytest.raises(ValidationDomainError, match="5000"):
        importer.discover(
            oversized_services_doc, source_location="scale/too-many-services.cdx.json"
        )

    # Generic evidence_metadata limits (256 items) MUST NOT be globally loosened
    with pytest.raises(ValidationError):
        DiscoveredAssetCreate(
            asset_type=CryptoAssetType.ALGORITHM,
            source_type="tls_config",
            source_location="nginx.conf",
            observed_at=observed_at,
            is_inferred=False,
            raw_algorithm_name="ML-KEM-768",
            normalized_algorithm="ML-KEM-768",
            rationale="generic evidence bound test",
            evidence_metadata={"custom_list": [f"x-{i}" for i in range(257)]},
        )
    with pytest.raises(ValidationError):
        DiscoveredAssetCreate(
            asset_type=CryptoAssetType.ALGORITHM,
            source_type="cbom_import",
            source_location="import.cdx.json",
            observed_at=observed_at,
            is_inferred=False,
            raw_algorithm_name="ML-KEM-768",
            normalized_algorithm="ML-KEM-768",
            rationale="non-link cbom list remains capped at 256",
            evidence_metadata={
                "imported_from_cbom": True,
                "custom_items": [f"x-{i}" for i in range(257)],
            },
        )

    # Secret sanitization remains enforced inside cbom_document_context and workload_refs
    with pytest.raises(ValidationError):
        DiscoveredAssetCreate(
            asset_type=CryptoAssetType.ALGORITHM,
            source_type="cbom_import",
            source_location="import.cdx.json",
            observed_at=observed_at,
            is_inferred=False,
            raw_algorithm_name="ML-KEM-768",
            normalized_algorithm="ML-KEM-768",
            rationale="secret in workload_refs test",
            evidence_metadata={
                "imported_from_cbom": True,
                "workload_refs": [
                    *[f"wl-{i}" for i in range(260)],
                    "Bearer eyJsecret.token.value",
                ],
            },
        )
    with pytest.raises(ValidationError):
        DiscoveredAssetCreate(
            asset_type=CryptoAssetType.ALGORITHM,
            source_type="cbom_import",
            source_location="import.cdx.json",
            observed_at=observed_at,
            is_inferred=False,
            raw_algorithm_name="ML-KEM-768",
            normalized_algorithm="ML-KEM-768",
            rationale="private key in cbom_document_context test",
            evidence_metadata={"imported_from_cbom": True},
            cbom_document_context={
                "services": [
                    {
                        "bom-ref": "svc-leak",
                        "name": "bad-svc",
                        "description": "-----BEGIN PRIVATE KEY-----",
                    }
                ]
            },
        )


def test_metadata_component_nested_crypto_and_library_components_round_trip() -> None:
    observed_at = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
    importer = CbomImportAdapter()
    normalizer = DiscoveryNormalizer()
    builder = CycloneDxCbomBuilder()

    # 1. Single-level crypto component directly under metadata.component.components
    single_level_doc: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:11111111-1111-4111-8111-111111111111",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": "meta-app-root",
                "name": "single-level-gateway",
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "meta-alg-mlkem",
                        "name": "ML-KEM-768",
                        "cryptoProperties": {
                            "assetType": "algorithm",
                            "oid": "2.16.840.1.101.3.4.4.2",
                            "algorithmProperties": {
                                "primitive": "kem",
                                "parameterSetIdentifier": "ML-KEM-768",
                            },
                        },
                    }
                ],
            }
        },
        "components": [],
        "dependencies": [{"ref": "meta-app-root", "dependsOn": ["meta-alg-mlkem"]}],
    }

    single_imported = importer.discover(single_level_doc, source_location="meta/single.cdx.json")
    assert len(single_imported) == 1
    assert single_imported[0].bom_ref == "meta-alg-mlkem"
    assert single_imported[0].evidence_metadata["workload_refs"] == ["meta-app-root"]
    assert single_imported[0].evidence_metadata["parent_component_ref"] == "meta-app-root"
    single_norm = normalizer.normalize_many(single_imported)
    assert single_norm[0].readiness == QuantumReadinessStatus.QUANTUM_SAFE
    assert single_norm[0].cryptographic_mode == CryptographicMode.POST_QUANTUM

    # 2. Multi-level nested workload -> workload -> library + cert -> nested public-key + unknown
    multi_level_doc: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:22222222-2222-4222-8222-222222222222",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": "meta-root-gateway",
                "name": "edge-platform",
                "components": [
                    {
                        "type": "container",
                        "bom-ref": "meta-ingress-container",
                        "name": "envoy-ingress",
                        "components": [
                            {
                                "type": "framework",
                                "bom-ref": "meta-tls-module",
                                "name": "tls-termination",
                                "components": [
                                    {
                                        "type": "library",
                                        "bom-ref": "meta-lib-openssl",
                                        "name": "openssl",
                                        "version": "3.3.0",
                                    },
                                    {
                                        "type": "cryptographic-asset",
                                        "bom-ref": "meta-cert-leaf",
                                        "name": "RSASSA-PKCS1-v1_5",
                                        "cryptoProperties": {
                                            "assetType": "certificate",
                                            "oid": "1.2.840.113549.1.1.11",
                                            "certificateProperties": {
                                                "subjectName": "CN=ingress.qshield.internal",
                                                "issuerName": "CN=QShield Internal CA",
                                                "notValidBefore": "2026-01-01T00:00:00+00:00",
                                                "notValidAfter": "2027-01-01T00:00:00+00:00",
                                                "subjectPublicKeyRef": "meta-pk-rsa",
                                                "certificateFormat": "X.509",
                                            },
                                        },
                                        "components": [
                                            {
                                                "type": "cryptographic-asset",
                                                "bom-ref": "meta-pk-rsa",
                                                "name": "RSA-2048",
                                                "cryptoProperties": {
                                                    "assetType": "related-crypto-material",
                                                    "oid": "1.2.840.113549.1.1.1",
                                                    "relatedCryptoMaterialProperties": {
                                                        "type": "public-key",
                                                        "size": 2048,
                                                    },
                                                },
                                            }
                                        ],
                                    },
                                    {
                                        "type": "cryptographic-asset",
                                        "bom-ref": "meta-alg-unknown",
                                        "name": "ACME-UNKNOWN-CIPHER-9000",
                                        "cryptoProperties": {
                                            "assetType": "algorithm",
                                            "algorithmProperties": {"primitive": "other"},
                                        },
                                    },
                                ],
                            }
                        ],
                    }
                ],
            }
        },
        "components": [],
        "dependencies": [
            {"ref": "meta-root-gateway", "dependsOn": ["meta-ingress-container"]},
            {"ref": "meta-ingress-container", "dependsOn": ["meta-tls-module"]},
            {
                "ref": "meta-tls-module",
                "dependsOn": ["meta-lib-openssl", "meta-cert-leaf", "meta-alg-unknown"],
            },
            {"ref": "meta-cert-leaf", "dependsOn": ["meta-pk-rsa"]},
        ],
    }

    session, engine = _make_discovery_sqlite_session()
    try:
        target = DiscoveryTargetModel(
            tenant_id="tenant-meta-nested",
            name="Nested Meta Target",
            target_type=DiscoveryTargetType.CBOM_IMPORT.value,
            target_identifier="meta/multi-level.cdx.json",
            is_authorized=True,
            allow_private_network=False,
            target_metadata={},
        )
        session.add(target)
        session.commit()

        service = DiscoveryService()
        persisted = service.discover_offline(
            tenant_id="tenant-meta-nested",
            target_id=target.id,
            source_kind=DiscoveryTargetType.CBOM_IMPORT,
            payload=multi_level_doc,
            source_location="meta/multi-level.cdx.json",
            actor_id="nested-tester",
            observed_at=observed_at,
            session=session,
        )

        # 4 non-workload assets extracted; nested workloads (gateway/container/framework) stay
        # in metadata.component and are never fabricated as crypto asset records.
        assets = persisted.snapshot.assets
        assert len(assets) == 4
        by_type = {a.asset_type: a for a in assets}
        assert set(by_type) == {
            CryptoAssetType.LIBRARY,
            CryptoAssetType.CERTIFICATE,
            CryptoAssetType.PUBLIC_KEY,
            CryptoAssetType.ALGORITHM,
        }
        assert by_type[CryptoAssetType.LIBRARY].package_name == "openssl"
        assert by_type[CryptoAssetType.LIBRARY].evidence_metadata["workload_refs"] == [
            "meta-tls-module"
        ]
        assert (
            by_type[CryptoAssetType.LIBRARY].evidence_metadata["parent_component_ref"]
            == "meta-tls-module"
        )
        assert by_type[CryptoAssetType.PUBLIC_KEY].readiness == (
            QuantumReadinessStatus.QUANTUM_VULNERABLE
        )
        assert (
            by_type[CryptoAssetType.PUBLIC_KEY].evidence_metadata["parent_component_ref"]
            == "meta-cert-leaf"
        )
        assert by_type[CryptoAssetType.ALGORITHM].normalized_algorithm == "ACME-UNKNOWN-CIPHER-9000"
        assert by_type[CryptoAssetType.ALGORITHM].readiness == QuantumReadinessStatus.UNKNOWN
        assert by_type[CryptoAssetType.ALGORITHM].cryptographic_mode == CryptographicMode.UNKNOWN

        exported_1 = service.export_snapshot_cbom(
            snapshot_id=persisted.snapshot.snapshot_id,
            tenant_id="tenant-meta-nested",
            session=session,
        )
        validate_cyclonedx_cbom(exported_1)

        # metadata.component retains workload tree without duplicating crypto/library nodes
        meta_root = exported_1["metadata"]["component"]
        assert meta_root["bom-ref"] == "meta-root-gateway"
        meta_container = meta_root["components"][0]
        assert meta_container["bom-ref"] == "meta-ingress-container"
        meta_fw = meta_container["components"][0]
        assert meta_fw["bom-ref"] == "meta-tls-module"
        assert "components" not in meta_fw or meta_fw["components"] == []

        # Complete re-import -> normalize -> export preserves all 4 assets, refs, and edges
        reimported = importer.discover(exported_1, source_location="meta/reimport.cdx.json")
        assert len(reimported) == 4
        renormalized = normalizer.normalize_many(reimported)
        exported_2 = builder.build(
            renormalized,
            target_identifier="meta/multi-level.cdx.json",
            generated_at=observed_at,
        )
        assert exported_2["metadata"]["component"] == exported_1["metadata"]["component"]
        deps_1 = {d["ref"]: sorted(d["dependsOn"]) for d in exported_1["dependencies"]}
        deps_2 = {d["ref"]: sorted(d["dependsOn"]) for d in exported_2["dependencies"]}
        assert deps_1 == deps_2
        assert len(deps_1["meta-tls-module"]) == 3
    finally:
        session.close()
        engine.dispose()

    # 3. Unknown component types, duplicate bom-refs, and malformed nesting fail safely
    unknown_type_doc = {
        **single_level_doc,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": "meta-app-root",
                "name": "root",
                "components": [
                    {
                        "type": "unknown-custom-component",
                        "bom-ref": "bad-type-1",
                        "name": "weird-thing",
                    }
                ],
            }
        },
        "dependencies": [],
    }
    with pytest.raises(ValidationDomainError):
        importer.discover(unknown_type_doc, source_location="meta/unknown-type.cdx.json")

    dup_ref_doc = {
        **single_level_doc,
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "meta-alg-mlkem",
                "name": "ML-KEM-768",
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
    with pytest.raises(ValidationDomainError, match="Duplicate bom-ref"):
        importer.discover(dup_ref_doc, source_location="meta/dup-ref.cdx.json")

    malformed_nested_doc = {
        **single_level_doc,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": "meta-app-root",
                "name": "root",
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "bad-crypto",
                        "name": "missing-props",
                    }
                ],
            }
        },
        "dependencies": [],
    }
    with pytest.raises(ValidationDomainError):
        importer.discover(malformed_nested_doc, source_location="meta/malformed-nested.cdx.json")


def test_cyclonedx16_import_omitted_top_level_components_preserves_metadata_assets() -> None:
    """L1: Optional top-level components may be omitted in valid CycloneDX 1.6 CBOMs."""
    importer = CbomImportAdapter()
    service = DiscoveryService()

    doc_omitted_with_meta = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:7a8b9c0d-1111-4222-8333-444455556666",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": "app-no-top-components",
                "name": "edge-gateway",
                "components": [
                    {
                        "type": "cryptographic-asset",
                        "bom-ref": "meta-only-mlkem",
                        "name": "ML-KEM-768",
                        "cryptoProperties": {
                            "assetType": "algorithm",
                            "algorithmProperties": {
                                "primitive": "kem",
                                "parameterSetIdentifier": "768",
                            },
                        },
                    }
                ],
            }
        },
    }

    observed = importer.discover(
        doc_omitted_with_meta,
        source_location="meta/omitted-top-components.cdx.json",
    )
    assert len(observed) == 1
    assert observed[0].asset_type == CryptoAssetType.ALGORITHM
    assert observed[0].evidence_metadata["workload_refs"] == ["app-no-top-components"]

    normalized, _, exported = service.analyze_offline(
        source_kind=DiscoveryTargetType.CBOM_IMPORT,
        target_identifier="omitted-components-target",
        source_location="meta/omitted-top-components.cdx.json",
        payload=doc_omitted_with_meta,
    )
    assert len(normalized) == 1
    assert exported["metadata"]["component"]["bom-ref"] == "app-no-top-components"
    validate_cyclonedx_cbom(exported)

    empty_doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:7a8b9c0d-2222-4222-8333-444455556666",
        "version": 1,
    }
    assert importer.discover(empty_doc, source_location="meta/omitted-empty.cdx.json") == []


@pytest.mark.parametrize("bad_components", ["not-a-list", {"a": 1}, 42, None])
def test_cyclonedx16_import_rejects_invalid_non_list_top_level_components(
    bad_components: Any,
) -> None:
    """L1: Invalid or null non-array top-level components values must fail safely."""
    importer = CbomImportAdapter()
    invalid_doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:7a8b9c0d-3333-4222-8333-444455556666",
        "version": 1,
        "components": bad_components,
    }
    with pytest.raises(ValidationDomainError):
        importer.discover(invalid_doc, source_location="meta/invalid-components-type.cdx.json")


def test_cyclonedx16_import_preserves_nested_workload_under_non_workload_metadata_component() -> (
    None
):
    """L2: Intermediate workloads under non-workload metadata children survive round-trip."""
    service = DiscoveryService()
    importer = CbomImportAdapter()
    observed_at = datetime(2026, 12, 16, 15, 0, tzinfo=UTC)

    mixed_hierarchy_doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:8b9c0d1e-4444-4555-8666-777788889999",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": "root-app",
                "name": "portal-app",
                "components": [
                    {
                        "type": "container",
                        "bom-ref": "direct-container",
                        "name": "ingress-container",
                    },
                    {
                        "type": "library",
                        "bom-ref": "meta-lib",
                        "name": "tls-wrapper",
                        "version": "2.1.0",
                        "components": [
                            {
                                "type": "container",
                                "bom-ref": "sub-container",
                                "name": "worker-container",
                                "components": [
                                    {
                                        "type": "framework",
                                        "bom-ref": "sub-fw",
                                        "name": "crypto-worker-fw",
                                        "components": [
                                            {
                                                "type": "cryptographic-asset",
                                                "bom-ref": "sub-alg",
                                                "name": "ML-KEM-768",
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
                                ],
                            }
                        ],
                    },
                ],
            }
        },
        "dependencies": [
            {"ref": "root-app", "dependsOn": ["direct-container", "meta-lib"]},
            {"ref": "meta-lib", "dependsOn": ["sub-container"]},
            {"ref": "sub-container", "dependsOn": ["sub-fw"]},
            {"ref": "sub-fw", "dependsOn": ["sub-alg"]},
        ],
    }

    observed = importer.discover(
        mixed_hierarchy_doc,
        source_location="meta/nested-workload.cdx.json",
        observed_at=observed_at,
    )
    assert len(observed) == 2
    by_name = {item.raw_algorithm_name: item for item in observed}
    assert by_name["tls-wrapper"].asset_type == CryptoAssetType.LIBRARY
    assert by_name["tls-wrapper"].evidence_metadata["workload_refs"] == ["root-app"]
    assert by_name["ML-KEM-768"].asset_type == CryptoAssetType.ALGORITHM
    assert by_name["ML-KEM-768"].evidence_metadata["workload_refs"] == ["sub-fw"]

    doc_ctx = observed[0].cbom_document_context
    assert doc_ctx is not None
    # direct-container belongs to metadata_component; only sub-container & sub-fw belong here.
    wl_refs_in_ctx = [w["bom_ref"] for w in doc_ctx["workload_components"]]
    assert sorted(wl_refs_in_ctx) == ["sub-container", "sub-fw"]
    assert "root-app" not in wl_refs_in_ctx
    assert "direct-container" not in wl_refs_in_ctx

    session, engine = _make_discovery_sqlite_session()
    try:
        target = DiscoveryTargetModel(
            tenant_id="tenant-l2",
            name="Nested Workload Target",
            target_type=DiscoveryTargetType.CBOM_IMPORT.value,
            target_identifier="nested-workload-target",
            is_authorized=True,
            allow_private_network=False,
            target_metadata={},
        )
        session.add(target)
        session.commit()

        result = service.discover_offline(
            tenant_id="tenant-l2",
            target_id=target.id,
            source_kind=DiscoveryTargetType.CBOM_IMPORT,
            payload=mixed_hierarchy_doc,
            source_location="meta/nested-workload.cdx.json",
            actor_id="auditor",
            observed_at=observed_at,
            session=session,
        )
        exported_1 = service.export_snapshot_cbom(
            snapshot_id=result.snapshot.snapshot_id,
            tenant_id="tenant-l2",
            session=session,
        )
        validate_cyclonedx_cbom(exported_1)

        meta_comp_1 = exported_1["metadata"]["component"]
        assert meta_comp_1["bom-ref"] == "root-app"
        assert [c["bom-ref"] for c in meta_comp_1["components"]] == ["direct-container"]

        sub_container_node = next(
            c for c in exported_1["components"] if c.get("bom-ref") == "sub-container"
        )
        assert sub_container_node["type"] == "container"
        assert [c["bom-ref"] for c in sub_container_node["components"]] == ["sub-fw"]

        top_refs_1 = [c.get("bom-ref") for c in exported_1["components"]]
        assert "direct-container" not in top_refs_1
        assert "root-app" not in top_refs_1

        lib_ref = next(
            c["bom-ref"] for c in exported_1["components"] if c.get("name") == "tls-wrapper"
        )
        alg_ref = next(
            c["bom-ref"] for c in exported_1["components"] if c.get("name") == "ML-KEM-768"
        )
        deps_1 = {d["ref"]: set(d["dependsOn"]) for d in exported_1["dependencies"]}
        assert lib_ref in deps_1["root-app"]
        assert "direct-container" in deps_1["root-app"]
        assert "sub-container" in deps_1[lib_ref]
        assert "sub-fw" in deps_1["sub-container"]
        assert alg_ref in deps_1["sub-fw"]

        _, _, exported_2 = service.analyze_offline(
            source_kind=DiscoveryTargetType.CBOM_IMPORT,
            target_identifier="nested-workload-target",
            source_location="meta/nested-workload-rt.cdx.json",
            payload=exported_1,
            observed_at=observed_at,
        )
        validate_cyclonedx_cbom(exported_2)
        deps_2 = {d["ref"]: sorted(d["dependsOn"]) for d in exported_2["dependencies"]}
        assert deps_2 == {k: sorted(v) for k, v in deps_1.items()}
    finally:
        session.close()
        engine.dispose()


def test_cyclonedx16_nested_unknown_component_type_under_metadata_rejected() -> None:
    """L2: Unknown component types nested under metadata.component must fail closed."""
    importer = CbomImportAdapter()
    invalid_nested = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:8b9c0d1e-5555-4555-8666-777788889999",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": "root-app",
                "name": "portal-app",
                "components": [
                    {
                        "type": "library",
                        "bom-ref": "meta-lib",
                        "name": "wrapper",
                        "components": [
                            {
                                "type": "custom-unknown-node",
                                "bom-ref": "bad-node",
                                "name": "should-fail",
                            }
                        ],
                    }
                ],
            }
        },
    }
    with pytest.raises(ValidationDomainError):
        importer.discover(invalid_nested, source_location="meta/nested-unknown.cdx.json")


def test_discovery_service_analyze_offline_avoids_redundant_cbom_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """L3: analyze_offline must not duplicate validate_cyclonedx_cbom after CycloneDxCbomBuilder."""
    import app.modules.discovery.adapters.cbom_import as cbom_import_mod
    import app.modules.discovery.cbom as cbom_mod
    import app.modules.discovery.service as service_mod

    call_sources: list[str] = []
    original_validate = cbom_mod.validate_cyclonedx_cbom

    def _counting_validate(doc: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        call_sources.append(str(doc.get("bomFormat", "")))
        return original_validate(doc, **kwargs)

    monkeypatch.setattr(cbom_mod, "validate_cyclonedx_cbom", _counting_validate)
    monkeypatch.setattr(cbom_import_mod, "validate_cyclonedx_cbom", _counting_validate)
    monkeypatch.setattr(service_mod, "validate_cyclonedx_cbom", _counting_validate)

    service = DiscoveryService()
    sample_cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": "urn:uuid:9c0d1e2f-6666-4777-8888-999900001111",
        "version": 1,
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "alg-aes",
                "name": "AES-256-GCM",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "primitive": "ae",
                        "parameterSetIdentifier": "256",
                    },
                },
            }
        ],
    }

    call_sources.clear()
    service.analyze_offline(
        source_kind=DiscoveryTargetType.CBOM_IMPORT,
        target_identifier="perf-cbom-target",
        source_location="perf/cbom.json",
        payload=sample_cbom,
    )
    # Two genuine trust boundaries only: untrusted import validation + built CBOM validation.
    assert len(call_sources) == 2

    call_sources.clear()
    service.analyze_offline(
        source_kind=DiscoveryTargetType.TLS_CONFIG,
        target_identifier="perf-tls-target",
        source_location="perf/tls.json",
        payload={"protocols": ["TLSv1.3"], "ciphers": ["TLS_AES_256_GCM_SHA384"]},
    )
    # Single validation inside CycloneDxCbomBuilder.build().
    assert len(call_sources) == 1

    class _CustomBuilderProxy:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def build(self, *args: Any, **kwargs: Any) -> dict[str, Any]:
            return dict(self._inner.build(*args, **kwargs))

    custom_service = DiscoveryService(
        cbom_builder=_CustomBuilderProxy(service._cbom_builder),  # type: ignore[arg-type]
    )
    call_sources.clear()
    custom_service.analyze_offline(
        source_kind=DiscoveryTargetType.TLS_CONFIG,
        target_identifier="perf-custom-builder",
        source_location="perf/tls.json",
        payload={"protocols": ["TLSv1.3"], "ciphers": ["TLS_AES_256_GCM_SHA384"]},
    )
    # Custom/untrusted builder still triggers defense-in-depth service validation.
    assert len(call_sources) == 2


def test_discovery_service_export_snapshot_enforces_size_limit_before_schema_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """L3: export_snapshot_cbom rejects oversized documents before expensive schema validation."""
    import app.modules.discovery.cbom as cbom_mod
    import app.modules.discovery.service as service_mod

    service = DiscoveryService()
    session, engine = _make_discovery_sqlite_session()
    observed_at = datetime(2026, 12, 16, 15, 0, tzinfo=UTC)
    try:
        target = DiscoveryTargetModel(
            tenant_id="tenant-l3-export",
            name="Export Limit Target",
            target_type=DiscoveryTargetType.TLS_CONFIG.value,
            target_identifier="export-limit-target",
            is_authorized=True,
            allow_private_network=False,
            target_metadata={},
        )
        session.add(target)
        session.commit()

        result = service.discover_offline(
            tenant_id="tenant-l3-export",
            target_id=target.id,
            source_kind=DiscoveryTargetType.TLS_CONFIG,
            payload={"protocols": ["TLSv1.3"], "ciphers": ["TLS_AES_256_GCM_SHA384"]},
            source_location="tls/limit.json",
            actor_id="auditor",
            observed_at=observed_at,
            session=session,
        )

        validate_calls = 0
        original_validate = cbom_mod.validate_cyclonedx_cbom

        def _counting_validate(doc: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
            nonlocal validate_calls
            validate_calls += 1
            return original_validate(doc, **kwargs)

        monkeypatch.setattr(service_mod, "validate_cyclonedx_cbom", _counting_validate)

        with pytest.raises(ValidationDomainError, match="exceeds maximum export size"):
            service.export_snapshot_cbom(
                snapshot_id=result.snapshot.snapshot_id,
                tenant_id="tenant-l3-export",
                max_export_bytes=32,
                session=session,
            )
        assert validate_calls == 0

        exported = service.export_snapshot_cbom(
            snapshot_id=result.snapshot.snapshot_id,
            tenant_id="tenant-l3-export",
            session=session,
        )
        assert exported["bomFormat"] == "CycloneDX"
        assert validate_calls == 1
    finally:
        session.close()
        engine.dispose()
