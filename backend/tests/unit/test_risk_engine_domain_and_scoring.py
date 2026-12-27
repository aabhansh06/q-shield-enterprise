"""Unit tests for HNDL Risk Engine domain rules, policies, standards, and 5-dimension scoring."""

from __future__ import annotations

import math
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
from app.modules.discovery.contracts import CryptoAssetType, DiscoveredAsset
from app.modules.risk_engine import (
    CURRENT_HNDL_METHODOLOGY_VERSION,
    DEFAULT_HNDL_BASELINE_POLICY,
    STANDARDS_CATALOG,
    AssetBusinessContextInput,
    AssetCriticalityRules,
    AssetCriticalityTier,
    ConfidenceLevel,
    ConfidentialityLifetimeRules,
    DataSensitivityTier,
    ExternalExposureLevel,
    HndlAssessmentEngine,
    HndlDimensionName,
    HndlDimensionWeights,
    HndlExposureCategory,
    HndlRecommendationCategory,
    HndlRiskPolicyConfig,
    MissingEvidencePolicy,
    SeverityThresholds,
    StandardsBasisType,
)


def _make_asset(
    *,
    raw_algorithm_name: str,
    normalized_algorithm: str | None = None,
    asset_type: CryptoAssetType = CryptoAssetType.ALGORITHM,
    primitive_role: PrimitiveRole = PrimitiveRole.KEY_AGREEMENT,
    cryptographic_mode: CryptographicMode = CryptographicMode.CLASSICAL,
    readiness: QuantumReadinessStatus = QuantumReadinessStatus.QUANTUM_VULNERABLE,
    parameter_set: str | None = None,
    oid_or_iana_id: str | None = None,
    key_size_bits: int | None = None,
    curve_name: str | None = None,
    signature_scheme: str | None = None,
    signature_oid: str | None = None,
    cipher_suite: str | None = None,
    tls_version: str | None = None,
    source_type: str = "tls_config",
    source_location: str = "edge-gateway.example/tls.conf",
    is_inferred: bool = False,
    inference_basis: str | None = None,
    evidence_metadata: dict[str, object] | None = None,
) -> DiscoveredAsset:
    now = datetime.now(tz=UTC)
    return DiscoveredAsset(
        asset_id=uuid4(),
        tenant_id="tenant-alpha",
        snapshot_id=uuid4(),
        asset_type=asset_type,
        source_type=source_type,
        source_location=source_location,
        observed_at=now,
        is_inferred=is_inferred,
        inference_basis=inference_basis,
        raw_algorithm_name=raw_algorithm_name,
        oid_or_iana_id=oid_or_iana_id,
        key_size_bits=key_size_bits,
        curve_name=curve_name,
        signature_scheme=signature_scheme,
        signature_oid=signature_oid,
        tls_version=tls_version,
        cipher_suite=cipher_suite,
        normalized_algorithm=normalized_algorithm or raw_algorithm_name,
        primitive_role=primitive_role,
        cryptographic_mode=cryptographic_mode,
        parameter_set=parameter_set,
        readiness=readiness,
        severity=RiskSeverity.MEDIUM,
        rationale="Discovery Crypto Engine baseline classification.",
        evidence_metadata=dict(evidence_metadata or {}),
        created_at=now,
        updated_at=now,
    )


def test_standards_catalog_records_authoritative_nist_provenance() -> None:
    expected_ids = {
        "NIST-FIPS-203",
        "NIST-FIPS-204",
        "NIST-FIPS-205",
        "NIST-IR-8547",
        "NIST-FIPS-197",
    }
    assert expected_ids == set(STANDARDS_CATALOG.keys())
    assert STANDARDS_CATALOG["NIST-FIPS-203"].basis_type == StandardsBasisType.MANDATORY_STANDARD
    assert STANDARDS_CATALOG["NIST-FIPS-203"].publication_date == "2024-08-13"
    assert STANDARDS_CATALOG["NIST-IR-8547"].basis_type == StandardsBasisType.TRANSITION_GUIDANCE
    assert STANDARDS_CATALOG["NIST-IR-8547"].publication_date == "2026-10-27"
    assert "csrc.nist.gov" in STANDARDS_CATALOG["NIST-FIPS-204"].url


def test_policy_validation_enforces_weights_thresholds_and_fail_closed_defaults() -> None:
    assert DEFAULT_HNDL_BASELINE_POLICY.methodology_version == CURRENT_HNDL_METHODOLOGY_VERSION
    assert "does not assert quantum computer arrival dates" in (
        DEFAULT_HNDL_BASELINE_POLICY.baseline_disclaimer
    )
    assert DEFAULT_HNDL_BASELINE_POLICY.missing_evidence_policy.allow_unknown_as_low_risk is False

    # Weights must sum to 1.0
    with pytest.raises(ValidationError, match=r"sum to 1\.0"):
        HndlDimensionWeights(
            cryptographic_quantum_vulnerability=0.5,
            hndl_data_exposure=0.5,
            business_impact=0.5,
        )

    # Severity thresholds must be strictly monotonic
    with pytest.raises(ValidationError, match="critical_min > high_min > medium_min > low_min"):
        SeverityThresholds(critical_min=60.0, high_min=70.0, medium_min=35.0, low_min=15.0)

    # Non-finite values rejected
    with pytest.raises(ValidationError):
        SeverityThresholds(critical_min=math.nan)

    with pytest.raises(ValidationError):
        AssetCriticalityRules(criticality_weight=0.7, exposure_weight=0.7)

    with pytest.raises(ValidationError):
        ConfidentialityLifetimeRules(
            high_lifetime_years_threshold=2.0,
            medium_lifetime_years_threshold=5.0,
        )

    with pytest.raises(ValidationError):
        MissingEvidencePolicy.model_validate({"allow_unknown_as_low_risk": True})

    # Extra unknown policy attributes rejected
    with pytest.raises(ValidationError):
        HndlRiskPolicyConfig.model_validate({"unknown_flag": True})


def test_threshold_boundary_classification() -> None:
    thresholds = DEFAULT_HNDL_BASELINE_POLICY.thresholds
    assert thresholds.classify(80.0) == RiskSeverity.CRITICAL
    assert thresholds.classify(79.99) == RiskSeverity.HIGH
    assert thresholds.classify(60.0) == RiskSeverity.HIGH
    assert thresholds.classify(59.99) == RiskSeverity.MEDIUM
    assert thresholds.classify(35.0) == RiskSeverity.MEDIUM
    assert thresholds.classify(34.99) == RiskSeverity.LOW
    assert thresholds.classify(15.0) == RiskSeverity.LOW
    assert thresholds.classify(14.99) == RiskSeverity.INFO


def test_engine_scores_quantum_vulnerable_key_establishment_with_long_lifetime_as_critical() -> (
    None
):
    engine = HndlAssessmentEngine()
    asset = _make_asset(
        raw_algorithm_name="X25519",
        parameter_set="X25519",
        oid_or_iana_id="0x001D",
        primitive_role=PrimitiveRole.KEY_AGREEMENT,
        cryptographic_mode=CryptographicMode.CLASSICAL,
        readiness=QuantumReadinessStatus.QUANTUM_VULNERABLE,
    )
    ctx = AssetBusinessContextInput(
        data_sensitivity=DataSensitivityTier.CRITICAL_REGULATED,
        confidentiality_lifetime_years=15.0,
        expected_migration_years=4.0,
        asset_criticality=AssetCriticalityTier.CRITICAL,
        external_exposure=ExternalExposureLevel.PUBLIC_INTERNET,
        workload_depends_on_vulnerable_kem=True,
    )

    finding = engine.assess_asset(asset, context=ctx)

    assert finding.exposure_category == HndlExposureCategory.KEY_ESTABLISHMENT_CONFIDENTIALITY
    assert finding.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
    assert finding.overall_severity == RiskSeverity.CRITICAL
    assert finding.quantum_vulnerability_score >= 90.0
    assert finding.hndl_data_exposure_score >= 90.0
    assert finding.business_impact_score == 100.0
    assert finding.migration_urgency_score >= 90.0
    assert finding.confidence_level == ConfidenceLevel.HIGH
    assert finding.confidentiality_evaluation.status == "exposed"
    assert finding.confidentiality_evaluation.long_lived_hndl_exposure is True
    assert set(finding.dimension_scores.keys()) == set(HndlDimensionName)
    assert any(
        rec.category == HndlRecommendationCategory.PRIORITIZE_KEY_ESTABLISHMENT_MIGRATION
        for rec in finding.recommendations
    )
    ref_ids = {ref.source_id for ref in finding.standards_references}
    assert {"NIST-FIPS-203", "NIST-IR-8547"}.issubset(ref_ids)


def test_engine_distinguishes_hybrid_and_pure_pqc_kem_with_anti_downgrade_guidance() -> None:
    engine = HndlAssessmentEngine()
    ctx = AssetBusinessContextInput(
        data_sensitivity=DataSensitivityTier.CONFIDENTIAL,
        confidentiality_lifetime_years=10.0,
        expected_migration_years=2.0,
        asset_criticality=AssetCriticalityTier.HIGH,
        external_exposure=ExternalExposureLevel.PUBLIC_INTERNET,
    )

    hybrid_asset = _make_asset(
        raw_algorithm_name="X25519MLKEM768",
        parameter_set="X25519MLKEM768",
        oid_or_iana_id="0x11EC",
        primitive_role=PrimitiveRole.HYBRID_KEY_AGREEMENT,
        cryptographic_mode=CryptographicMode.HYBRID,
        readiness=QuantumReadinessStatus.HYBRID,
    )
    pqc_asset = _make_asset(
        raw_algorithm_name="ML-KEM-768",
        parameter_set="ML-KEM-768",
        oid_or_iana_id="2.16.840.1.101.3.4.4.2",
        primitive_role=PrimitiveRole.KEM,
        cryptographic_mode=CryptographicMode.POST_QUANTUM,
        readiness=QuantumReadinessStatus.QUANTUM_SAFE,
    )

    hybrid_finding = engine.assess_asset(hybrid_asset, context=ctx)
    pqc_finding = engine.assess_asset(pqc_asset, context=ctx)

    assert hybrid_finding.readiness == QuantumReadinessStatus.HYBRID
    assert hybrid_finding.confidentiality_evaluation.status == "mitigated"
    assert hybrid_finding.quantum_vulnerability_score < 35.0
    assert any(
        rec.category == HndlRecommendationCategory.MAINTAIN_HYBRID_ANTI_DOWNGRADE_CONTROLS
        for rec in hybrid_finding.recommendations
    )

    assert pqc_finding.readiness == QuantumReadinessStatus.QUANTUM_SAFE
    assert pqc_finding.confidentiality_evaluation.status == "mitigated"
    assert pqc_finding.quantum_vulnerability_score <= 15.0
    assert pqc_finding.overall_severity in {RiskSeverity.LOW, RiskSeverity.INFO}


def test_pqc3_aes256_gcm_never_marked_safe_without_verified_pqc_kem() -> None:
    """Verify PQC-3: AES-256-GCM depends on key establishment provenance."""
    engine = HndlAssessmentEngine()
    aes_asset = _make_asset(
        raw_algorithm_name="AES-256-GCM",
        parameter_set="AES-256-GCM",
        key_size_bits=256,
        primitive_role=PrimitiveRole.SYMMETRIC_AEAD,
        cryptographic_mode=CryptographicMode.CLASSICAL,
        readiness=QuantumReadinessStatus.UNKNOWN,
        source_location="payments/nginx.conf",
    )
    base_ctx = AssetBusinessContextInput(
        data_sensitivity=DataSensitivityTier.RESTRICTED,
        confidentiality_lifetime_years=10.0,
        expected_migration_years=3.0,
        asset_criticality=AssetCriticalityTier.HIGH,
        external_exposure=ExternalExposureLevel.PARTNER_EXPOSED,
    )

    # Case 1: Missing KEM provenance -> fail closed, NOT INFO/LOW
    unverified_finding = engine.assess_asset(aes_asset, context=base_ctx)
    assert unverified_finding.exposure_category == HndlExposureCategory.SYMMETRIC_ENCRYPTION_CHAIN
    assert unverified_finding.overall_severity in {
        RiskSeverity.MEDIUM,
        RiskSeverity.HIGH,
        RiskSeverity.CRITICAL,
    }
    assert unverified_finding.quantum_vulnerability_score >= 60.0
    assert unverified_finding.confidentiality_evaluation.status == "indeterminate"
    assert unverified_finding.missing_evidence

    # Case 2: Linked to observed quantum-vulnerable X25519 on same workload -> escalated exposure
    x25519_asset = _make_asset(
        raw_algorithm_name="X25519",
        parameter_set="X25519",
        oid_or_iana_id="0x001D",
        primitive_role=PrimitiveRole.KEY_AGREEMENT,
        source_location="payments/nginx.conf",
    )
    kem_map = engine.build_workload_kem_map([x25519_asset, aes_asset])
    vuln_chain_finding = engine.assess_asset(
        aes_asset, context=base_ctx, workload_kem_context=kem_map
    )
    assert vuln_chain_finding.overall_severity in {RiskSeverity.HIGH, RiskSeverity.CRITICAL}
    assert vuln_chain_finding.quantum_vulnerability_score >= 80.0
    assert vuln_chain_finding.confidentiality_evaluation.status == "exposed"
    assert vuln_chain_finding.confidentiality_evaluation.protection_relies_on_quantum_vulnerable_pkc

    # Case 3: Linked to observed ML-KEM-768 on same workload -> mitigated chain
    mlkem_asset = _make_asset(
        raw_algorithm_name="ML-KEM-768",
        parameter_set="ML-KEM-768",
        oid_or_iana_id="2.16.840.1.101.3.4.4.2",
        primitive_role=PrimitiveRole.KEM,
        cryptographic_mode=CryptographicMode.POST_QUANTUM,
        readiness=QuantumReadinessStatus.QUANTUM_SAFE,
        source_location="payments/nginx.conf",
    )
    pqc_kem_map = engine.build_workload_kem_map([mlkem_asset, aes_asset])
    safe_chain_finding = engine.assess_asset(
        aes_asset, context=base_ctx, workload_kem_context=pqc_kem_map
    )
    assert safe_chain_finding.confidentiality_evaluation.status == "mitigated"
    assert safe_chain_finding.quantum_vulnerability_score <= 20.0
    assert any(ref.source_id == "NIST-FIPS-197" for ref in safe_chain_finding.standards_references)


def test_digital_signatures_and_unverified_certificates_separated_from_hndl_confidentiality() -> (
    None
):
    engine = HndlAssessmentEngine()
    cert_sig_asset = _make_asset(
        raw_algorithm_name="ECDSA",
        normalized_algorithm="ECDSA",
        asset_type=CryptoAssetType.CERTIFICATE,
        primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
        cryptographic_mode=CryptographicMode.CLASSICAL,
        readiness=QuantumReadinessStatus.QUANTUM_VULNERABLE,
        curve_name="P-256",
        signature_scheme="ecdsa-with-SHA256",
        signature_oid="1.2.840.10045.4.3.2",
        source_type="x509_certificate",
        source_location="edge-gateway.pem",
        evidence_metadata={"issuer_key_verified": False},
    )
    ctx = AssetBusinessContextInput(
        data_sensitivity=DataSensitivityTier.CONFIDENTIAL,
        confidentiality_lifetime_years=10.0,
        expected_migration_years=3.0,
        asset_criticality=AssetCriticalityTier.HIGH,
        external_exposure=ExternalExposureLevel.PUBLIC_INTERNET,
    )

    finding = engine.assess_asset(cert_sig_asset, context=ctx)
    assert finding.exposure_category == HndlExposureCategory.DIGITAL_SIGNATURE_PKI
    assert finding.confidentiality_evaluation.status == "non_confidentiality"
    assert any("issuer signing" in item.lower() for item in finding.missing_evidence)
    assert any(
        rec.category == HndlRecommendationCategory.PLAN_PQC_SIGNATURE_PKI_MIGRATION
        for rec in finding.recommendations
    )
    ref_ids = {ref.source_id for ref in finding.standards_references}
    assert {"NIST-FIPS-204", "NIST-FIPS-205", "NIST-IR-8547"}.issubset(ref_ids)

    # Post-quantum ML-DSA certificate should be low quantum vulnerability
    mldsa_asset = _make_asset(
        raw_algorithm_name="ML-DSA-65",
        parameter_set="ML-DSA-65",
        oid_or_iana_id="2.16.840.1.101.3.4.3.18",
        asset_type=CryptoAssetType.CERTIFICATE,
        primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
        cryptographic_mode=CryptographicMode.POST_QUANTUM,
        readiness=QuantumReadinessStatus.QUANTUM_SAFE,
        source_type="x509_certificate",
        source_location="pqc-root.pem",
    )
    pqc_sig_finding = engine.assess_asset(mldsa_asset, context=ctx)
    assert pqc_sig_finding.quantum_vulnerability_score <= 15.0
    assert pqc_sig_finding.overall_severity in {RiskSeverity.LOW, RiskSeverity.INFO}


def test_unknown_and_inferred_assets_fail_closed_and_preserve_uncertainty() -> None:
    engine = HndlAssessmentEngine()

    unknown_asset = _make_asset(
        raw_algorithm_name="PROPRIETARY_OBSCURE_CIPHER",
        normalized_algorithm="PROPRIETARY_OBSCURE_CIPHER",
        primitive_role=PrimitiveRole.OTHER,
        cryptographic_mode=CryptographicMode.UNKNOWN,
        readiness=QuantumReadinessStatus.UNKNOWN,
        source_type="cbom_import",
    )
    unknown_finding = engine.assess_asset(unknown_asset)
    assert unknown_finding.exposure_category == HndlExposureCategory.UNKNOWN_EXPOSURE
    assert unknown_finding.overall_severity in {
        RiskSeverity.MEDIUM,
        RiskSeverity.HIGH,
        RiskSeverity.CRITICAL,
    }
    assert unknown_finding.confidence_level in {
        ConfidenceLevel.LOW,
        ConfidenceLevel.INSUFFICIENT_EVIDENCE,
    }
    assert unknown_finding.missing_evidence
    assert any(
        rec.category == HndlRecommendationCategory.INVESTIGATE_UNKNOWN_CRYPTO_ASSET
        for rec in unknown_finding.recommendations
    )

    inferred_lib = _make_asset(
        raw_algorithm_name="cryptography",
        normalized_algorithm="cryptography",
        asset_type=CryptoAssetType.LIBRARY,
        primitive_role=PrimitiveRole.OTHER,
        cryptographic_mode=CryptographicMode.UNKNOWN,
        readiness=QuantumReadinessStatus.UNKNOWN,
        source_type="dependency_manifest",
        source_location="backend/pyproject.toml",
        is_inferred=True,
        inference_basis="Manifest declares cryptographic package; active algorithms unverified.",
    )
    inferred_finding = engine.assess_asset(inferred_lib)
    assert (
        inferred_finding.exposure_category == HndlExposureCategory.CRYPTOGRAPHIC_LIBRARY_DEPENDENCY
    )
    assert inferred_finding.overall_severity != RiskSeverity.INFO
    assert inferred_finding.overall_severity != RiskSeverity.LOW
    assert any(f.evidence_status == "inferred" for f in inferred_finding.factors)


def test_conflicting_evidence_and_missing_confidentiality_lifetime_handling() -> None:
    engine = HndlAssessmentEngine()
    asset = _make_asset(
        raw_algorithm_name="X25519",
        parameter_set="X25519",
        oid_or_iana_id="0x001D",
        primitive_role=PrimitiveRole.KEY_AGREEMENT,
        source_location="api/nginx.conf",
    )
    # Missing lifetime with confidential data tier triggers explicit missing evidence & guidance
    no_lifetime_ctx = AssetBusinessContextInput(
        data_sensitivity=DataSensitivityTier.CONFIDENTIAL,
        confidentiality_lifetime_years=None,
        asset_criticality=AssetCriticalityTier.HIGH,
        external_exposure=ExternalExposureLevel.PUBLIC_INTERNET,
    )
    no_lifetime_finding = engine.assess_asset(asset, context=no_lifetime_ctx)
    assert no_lifetime_finding.confidentiality_evaluation.status == "indeterminate"
    assert no_lifetime_finding.confidentiality_evaluation.confidentiality_lifetime_years is None
    assert any(
        "confidentiality lifetime" in item.lower() for item in no_lifetime_finding.missing_evidence
    )
    assert any(
        rec.category == HndlRecommendationCategory.OBTAIN_CONFIDENTIALITY_LIFETIME_EVIDENCE
        for rec in no_lifetime_finding.recommendations
    )

    # Conflicting attestation: PUBLIC sensitivity + 15y lifetime + claims no vulnerable KEM
    conflict_ctx = AssetBusinessContextInput(
        data_sensitivity=DataSensitivityTier.PUBLIC,
        confidentiality_lifetime_years=15.0,
        asset_criticality=AssetCriticalityTier.MEDIUM,
        external_exposure=ExternalExposureLevel.INTERNAL_SEGMENTED,
        workload_depends_on_vulnerable_kem=False,
        migration_constraints=("legacy_hsm_firmware", "third_party_partner_sla"),
    )
    kem_map = engine.build_workload_kem_map([asset])
    conflict_finding = engine.assess_asset(
        asset, context=conflict_ctx, workload_kem_context=kem_map
    )
    assert conflict_finding.conflicting_evidence
    assert conflict_finding.confidence_score < 80.0
    assert any(
        rec.category == HndlRecommendationCategory.REVIEW_MIGRATION_DEPENDENCY_CONSTRAINTS
        for rec in conflict_finding.recommendations
    )


def test_reproducibility_same_evidence_and_policy_produce_identical_finding() -> None:
    engine = HndlAssessmentEngine()
    asset = _make_asset(
        raw_algorithm_name="RSA",
        normalized_algorithm="RSA",
        parameter_set="RSA-2048",
        key_size_bits=2048,
        oid_or_iana_id="1.2.840.113549.1.1.1",
        primitive_role=PrimitiveRole.KEY_TRANSPORT,
        cryptographic_mode=CryptographicMode.CLASSICAL,
        readiness=QuantumReadinessStatus.QUANTUM_VULNERABLE,
    )
    ctx = AssetBusinessContextInput(
        data_sensitivity=DataSensitivityTier.RESTRICTED,
        confidentiality_lifetime_years=8.0,
        expected_migration_years=2.5,
        asset_criticality=AssetCriticalityTier.HIGH,
        external_exposure=ExternalExposureLevel.PARTNER_EXPOSED,
    )

    first = engine.assess_asset(asset, context=ctx)
    second = engine.assess_asset(asset, context=ctx)

    assert first.model_dump(exclude={"created_at"}) == second.model_dump(exclude={"created_at"})


def test_m3_non_confidentiality_signatures_never_emit_hndl_ciphertext_exposure() -> None:
    """Verify M3: ECDSA and RSA signatures never trigger encrypted-data HNDL guidance."""
    engine = HndlAssessmentEngine()
    ctx = AssetBusinessContextInput(
        data_sensitivity=DataSensitivityTier.CRITICAL_REGULATED,
        confidentiality_lifetime_years=15.0,
        expected_migration_years=3.0,
        asset_criticality=AssetCriticalityTier.CRITICAL,
        external_exposure=ExternalExposureLevel.PUBLIC_INTERNET,
    )

    ecdsa_cert = _make_asset(
        raw_algorithm_name="ECDSA",
        normalized_algorithm="ECDSA",
        asset_type=CryptoAssetType.CERTIFICATE,
        primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
        cryptographic_mode=CryptographicMode.CLASSICAL,
        readiness=QuantumReadinessStatus.QUANTUM_VULNERABLE,
        curve_name="P-256",
        signature_scheme="ecdsa-with-SHA256",
        signature_oid="1.2.840.10045.4.3.2",
        source_type="x509_certificate",
        source_location="gateway-cert.pem",
    )
    rsa_sig = _make_asset(
        raw_algorithm_name="RSASSA-PSS-2048",
        normalized_algorithm="RSASSA-PSS-2048",
        parameter_set="RSASSA-PSS-2048",
        oid_or_iana_id="1.2.840.113549.1.1.10",
        key_size_bits=2048,
        asset_type=CryptoAssetType.ALGORITHM,
        primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
        cryptographic_mode=CryptographicMode.CLASSICAL,
        readiness=QuantumReadinessStatus.QUANTUM_VULNERABLE,
        source_type="x509_certificate",
        source_location="code-sign.pem",
    )
    for sig_asset in (ecdsa_cert, rsa_sig):
        finding = engine.assess_asset(sig_asset, context=ctx)
        assert finding.exposure_category == HndlExposureCategory.DIGITAL_SIGNATURE_PKI
        assert finding.confidentiality_evaluation.status == "non_confidentiality"
        assert finding.confidentiality_evaluation.long_lived_hndl_exposure is False
        assert not any(
            rec.category == HndlRecommendationCategory.REVIEW_LONG_LIVED_ENCRYPTED_DATA
            for rec in finding.recommendations
        )
        assert any(
            rec.category == HndlRecommendationCategory.PLAN_PQC_SIGNATURE_PKI_MIGRATION
            for rec in finding.recommendations
        )

    # Contrast: genuinely encrypted key-establishment asset still receives long-lived data rec
    kem_asset = _make_asset(
        raw_algorithm_name="X25519",
        parameter_set="X25519",
        oid_or_iana_id="0x001D",
        primitive_role=PrimitiveRole.KEY_AGREEMENT,
    )
    kem_finding = engine.assess_asset(kem_asset, context=ctx)
    assert kem_finding.confidentiality_evaluation.status == "exposed"
    assert kem_finding.confidentiality_evaluation.long_lived_hndl_exposure is True
    assert any(
        rec.category == HndlRecommendationCategory.REVIEW_LONG_LIVED_ENCRYPTED_DATA
        for rec in kem_finding.recommendations
    )


def test_l1_workload_kem_matching_avoids_fragment_leakage_and_catches_conflicts() -> None:
    """Verify L1: unrelated #fragment CBOM components never share KEM; conflicts flagged."""
    engine = HndlAssessmentEngine()
    ctx = AssetBusinessContextInput(
        data_sensitivity=DataSensitivityTier.RESTRICTED,
        confidentiality_lifetime_years=10.0,
        expected_migration_years=2.0,
        asset_criticality=AssetCriticalityTier.HIGH,
        external_exposure=ExternalExposureLevel.PUBLIC_INTERNET,
    )

    comp_a_x25519 = _make_asset(
        raw_algorithm_name="X25519",
        parameter_set="X25519",
        oid_or_iana_id="0x001D",
        primitive_role=PrimitiveRole.KEY_AGREEMENT,
        source_type="cbom_import",
        source_location="inventory/cbom.json#comp-a",
        evidence_metadata={"workload_refs": ["urn:workload:a"]},
    )
    comp_b_aes = _make_asset(
        raw_algorithm_name="AES-256-GCM",
        parameter_set="AES-256-GCM",
        key_size_bits=256,
        primitive_role=PrimitiveRole.SYMMETRIC_AEAD,
        cryptographic_mode=CryptographicMode.CLASSICAL,
        readiness=QuantumReadinessStatus.UNKNOWN,
        source_type="cbom_import",
        source_location="inventory/cbom.json#comp-b",
        evidence_metadata={"workload_refs": ["urn:workload:b"]},
    )
    comp_a_aes = _make_asset(
        raw_algorithm_name="AES-256-GCM",
        parameter_set="AES-256-GCM",
        key_size_bits=256,
        primitive_role=PrimitiveRole.SYMMETRIC_AEAD,
        cryptographic_mode=CryptographicMode.CLASSICAL,
        readiness=QuantumReadinessStatus.UNKNOWN,
        source_type="cbom_import",
        source_location="inventory/cbom.json#comp-a-cipher",
        evidence_metadata={"workload_refs": ["urn:workload:a"]},
    )
    comp_c_mlkem = _make_asset(
        raw_algorithm_name="ML-KEM-768",
        parameter_set="ML-KEM-768",
        oid_or_iana_id="2.16.840.1.101.3.4.4.2",
        primitive_role=PrimitiveRole.KEM,
        cryptographic_mode=CryptographicMode.POST_QUANTUM,
        readiness=QuantumReadinessStatus.QUANTUM_SAFE,
        source_type="cbom_import",
        source_location="inventory/cbom.json#comp-c",
        evidence_metadata={"workload_refs": ["urn:workload:c"]},
    )
    comp_c_aes = _make_asset(
        raw_algorithm_name="AES-256-GCM",
        parameter_set="AES-256-GCM",
        key_size_bits=256,
        primitive_role=PrimitiveRole.SYMMETRIC_AEAD,
        cryptographic_mode=CryptographicMode.CLASSICAL,
        readiness=QuantumReadinessStatus.UNKNOWN,
        source_type="cbom_import",
        source_location="inventory/cbom.json#comp-c-cipher",
        evidence_metadata={"workload_refs": ["urn:workload:c"]},
    )

    kem_map = engine.build_workload_kem_map([comp_a_x25519, comp_c_mlkem])

    # Comp B shares filename "inventory/cbom.json" but is distinct (#comp-b) -> MUST stay unlinked
    finding_b = engine.assess_asset(comp_b_aes, context=ctx, workload_kem_context=kem_map)
    assert finding_b.confidentiality_evaluation.status == "indeterminate"
    assert finding_b.confidentiality_evaluation.protection_relies_on_quantum_vulnerable_pkc is None

    # Comp A AES shares explicit workload_refs -> linked to X25519 (exposed)
    finding_a = engine.assess_asset(comp_a_aes, context=ctx, workload_kem_context=kem_map)
    assert finding_a.confidentiality_evaluation.status == "exposed"
    assert finding_a.confidentiality_evaluation.protection_relies_on_quantum_vulnerable_pkc is True

    # Comp C AES linked to ML-KEM-768 -> mitigated unless context contradicts it
    finding_c = engine.assess_asset(comp_c_aes, context=ctx, workload_kem_context=kem_map)
    assert finding_c.confidentiality_evaluation.status == "mitigated"

    contradictory_ctx = ctx.model_copy(update={"workload_depends_on_vulnerable_kem": True})
    conflict_c = engine.assess_asset(
        comp_c_aes, context=contradictory_ctx, workload_kem_context=kem_map
    )
    assert conflict_c.conflicting_evidence
    assert conflict_c.confidentiality_evaluation.status == "conflicting"
    assert conflict_c.quantum_vulnerability_score >= 60.0
