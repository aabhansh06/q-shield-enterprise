"""Unit tests for Discovery & CBOM contracts and evidence invariants."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.domain.types import CryptographicMode, PrimitiveRole, QuantumReadinessStatus, RiskSeverity
from app.modules.discovery import (
    CbomAssetSummary,
    CbomSnapshot,
    CbomSnapshotSummary,
    CryptoAssetType,
    DiscoveredAsset,
    DiscoveredAssetCreate,
    DiscoveryJob,
    DiscoveryJobStatus,
    DiscoveryTarget,
    DiscoveryTargetCreate,
    DiscoveryTargetType,
    DiscoveryTriggerType,
)

pytestmark = pytest.mark.unit


def test_discovery_target_create_validates_fields_and_blocks_secrets() -> None:
    target = DiscoveryTargetCreate(
        name="Edge Gateway TLS",
        target_type=DiscoveryTargetType.TLS_ENDPOINT,
        target_identifier="edge.example.com:443",
        is_authorized=True,
        target_metadata={"environment": "staging", "owner": "netsec"},
    )
    assert target.allow_private_network is False
    assert target.target_metadata == {"environment": "staging", "owner": "netsec"}

    with pytest.raises(ValidationError):
        DiscoveryTargetCreate(
            name="   ",
            target_type=DiscoveryTargetType.TLS_ENDPOINT,
            target_identifier="edge.example.com:443",
        )

    with pytest.raises(ValidationError):
        DiscoveryTargetCreate.model_validate(
            {
                "name": "Spoofed",
                "target_type": "tls_endpoint",
                "target_identifier": "edge.example.com:443",
                "tenant_id": "evil-tenant",
            }
        )

    with pytest.raises(ValidationError):
        DiscoveryTargetCreate(
            name="Bad Meta",
            target_type=DiscoveryTargetType.X509_ARTIFACT,
            target_identifier="gateway.pem",
            target_metadata={
                "blob": "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----"
            },
        )


def test_discovered_asset_distinguishes_observed_vs_inferred_evidence() -> None:
    now = datetime.now(UTC)

    observed = DiscoveredAssetCreate(
        asset_type=CryptoAssetType.CERTIFICATE,
        source_type="x509_pem",
        source_location="certs/edge.pem",
        observed_at=now,
        is_inferred=False,
        raw_algorithm_name="ECDSA",
        oid_or_iana_id="1.2.840.10045.3.1.7",
        key_size_bits=256,
        curve_name="P-256",
        signature_scheme="ecdsa-with-SHA384",
        signature_oid="1.2.840.10045.4.3.3",
        cert_subject="CN=edge.example.com",
        cert_issuer="CN=Example CA",
        cert_sha256_fingerprint="A" * 64,
        normalized_algorithm="ECDSA-P-256",
        algorithm_family="ECDSA",
        primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
        cryptographic_mode=CryptographicMode.CLASSICAL,
        parameter_set="ECDSA-P-256",
        readiness=QuantumReadinessStatus.QUANTUM_VULNERABLE,
        severity=RiskSeverity.HIGH,
        recommended_replacement="ML-DSA-65",
        rationale="Classical ECDSA signature vulnerable to Shor's algorithm.",
    )
    assert observed.cert_sha256_fingerprint == "a" * 64
    assert observed.is_inferred is False
    assert observed.inference_basis is None

    inferred = DiscoveredAssetCreate(
        asset_type=CryptoAssetType.LIBRARY,
        source_type="dependency_manifest",
        source_location="backend/pyproject.toml",
        observed_at=now,
        is_inferred=True,
        inference_basis="package_manifest:cryptography>=43",
        raw_algorithm_name="cryptography",
        package_name="cryptography",
        package_version="51.0.1",
        package_ecosystem="pypi",
        normalized_algorithm="UNKNOWN",
        primitive_role=PrimitiveRole.OTHER,
        cryptographic_mode=CryptographicMode.UNKNOWN,
        readiness=QuantumReadinessStatus.UNKNOWN,
        severity=RiskSeverity.INFO,
        rationale="Library presence does not establish runtime algorithm usage.",
    )
    assert inferred.is_inferred is True

    # Inconsistent inference metadata must fail validation.
    with pytest.raises(ValidationError):
        DiscoveredAssetCreate(
            asset_type=CryptoAssetType.LIBRARY,
            source_type="dependency_manifest",
            source_location="pyproject.toml",
            observed_at=now,
            is_inferred=True,
            inference_basis=None,
            raw_algorithm_name="cryptography",
            normalized_algorithm="UNKNOWN",
            rationale="Missing basis",
        )
    with pytest.raises(ValidationError):
        DiscoveredAssetCreate(
            asset_type=CryptoAssetType.ALGORITHM,
            source_type="tls_config",
            source_location="nginx.conf",
            observed_at=now,
            is_inferred=False,
            inference_basis="should_not_be_set",
            raw_algorithm_name="X25519",
            normalized_algorithm="X25519",
            rationale="Invalid basis when not inferred",
        )


def test_discovery_contracts_preserve_legacy_summaries_and_exclude_private_keys() -> None:
    assert "private_key" not in {t.value for t in CryptoAssetType}

    now = datetime.now(UTC)
    target = DiscoveryTarget(
        target_id=uuid4(),
        tenant_id="tenant-alpha",
        name="Gateway",
        target_type=DiscoveryTargetType.TLS_ENDPOINT,
        target_identifier="tls.example.com:443",
        is_authorized=True,
        created_at=now,
        updated_at=now,
    )
    job = DiscoveryJob(
        job_id=uuid4(),
        tenant_id="tenant-alpha",
        target_id=target.target_id,
        status=DiscoveryJobStatus.COMPLETED,
        trigger_type=DiscoveryTriggerType.MANUAL,
        request_id="req-1",
        created_at=now,
        updated_at=now,
    )
    asset = DiscoveredAsset(
        asset_id=uuid4(),
        tenant_id="tenant-alpha",
        snapshot_id=uuid4(),
        asset_type=CryptoAssetType.PUBLIC_KEY,
        source_type="x509_pem",
        source_location="edge.pem",
        observed_at=now,
        is_inferred=False,
        raw_algorithm_name="ML-DSA-65",
        normalized_algorithm="ML-DSA-65",
        primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
        cryptographic_mode=CryptographicMode.POST_QUANTUM,
        readiness=QuantumReadinessStatus.QUANTUM_SAFE,
        severity=RiskSeverity.INFO,
        rationale="NIST FIPS 204",
        created_at=now,
        updated_at=now,
    )
    snapshot = CbomSnapshot(
        snapshot_id=asset.snapshot_id,
        tenant_id="tenant-alpha",
        target_id=target.target_id,
        job_id=job.job_id,
        serial_number=f"urn:uuid:{asset.snapshot_id}",
        snapshot_version=1,
        asset_count=1,
        assets=(asset,),
        created_at=now,
        updated_at=now,
    )
    assert snapshot.spec_version == "1.6"
    assert snapshot.bom_format == "CycloneDX"

    summary = CbomSnapshotSummary(
        snapshot_id=snapshot.snapshot_id,
        target_identifier=target.target_identifier,
        created_at=now,
        assets=(
            CbomAssetSummary(
                asset_id=asset.asset_id,
                location=asset.source_location,
                algorithm_name=asset.normalized_algorithm,
                readiness=asset.readiness,
            ),
        ),
    )
    assert len(summary.assets) == 1
