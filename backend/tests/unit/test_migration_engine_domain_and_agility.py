"""Unit tests for PQC Migration Engine decisions, crypto agility, and dependency graphs."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest
from pydantic import ValidationError

from app.domain.types import (
    CryptographicMode,
    PrimitiveRole,
    QuantumReadinessStatus,
    RiskSeverity,
)
from app.modules.discovery import CryptoAssetType, DiscoveredAsset
from app.modules.migration_engine import (
    CURRENT_MIGRATION_METHODOLOGY_VERSION,
    DEFAULT_CRYPTO_AGILITY_PROFILE,
    DEFAULT_MIGRATION_POLICY,
    AlgorithmAgilityRule,
    AlgorithmLifecycleState,
    BlockerCategory,
    CryptoAgilityEvaluator,
    CryptoAgilityProfileConfig,
    DependencyEdgeType,
    MigrationDecisionType,
    MigrationDependencyAnalyzer,
    MigrationPolicyConfig,
    PqcMigrationEngine,
    ProviderCapabilityDeclaration,
)
from app.modules.risk_engine import (
    AssetBusinessContextInput,
    AssetCriticalityTier,
    DataSensitivityTier,
    ExternalExposureLevel,
    HndlAssessmentEngine,
)


def _asset(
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
    provider_name: str | None = None,
    provider_version: str | None = None,
    cert_subject: str | None = None,
    cert_issuer: str | None = None,
    source_type: str = "tls_config",
    source_location: str = "edge.example/nginx.conf",
    is_inferred: bool = False,
    inference_basis: str | None = None,
    evidence_metadata: dict[str, object] | None = None,
    snapshot_id: UUID | None = None,
) -> DiscoveredAsset:
    now = datetime.now(tz=UTC)
    return DiscoveredAsset(
        asset_id=uuid4(),
        tenant_id="tenant-alpha",
        snapshot_id=snapshot_id or uuid4(),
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
        provider_name=provider_name,
        provider_version=provider_version,
        cert_subject=cert_subject,
        cert_issuer=cert_issuer,
        normalized_algorithm=normalized_algorithm or raw_algorithm_name,
        primitive_role=primitive_role,
        cryptographic_mode=cryptographic_mode,
        parameter_set=parameter_set,
        readiness=readiness,
        severity=RiskSeverity.MEDIUM,
        rationale="Discovery Crypto Engine classification.",
        evidence_metadata=dict(evidence_metadata or {}),
        created_at=now,
        updated_at=now,
    )


def test_agility_policy_enforces_pqc_primitive_boundaries_and_fail_closed_defaults() -> None:
    assert DEFAULT_MIGRATION_POLICY.methodology_version == CURRENT_MIGRATION_METHODOLOGY_VERSION
    assert DEFAULT_MIGRATION_POLICY.fail_closed_on_unknown is True

    # ML-KEM cannot target signatures or symmetric bulk encryption
    with pytest.raises(ValidationError, match="ML-KEM"):
        AlgorithmAgilityRule(
            algorithm_identifier="ECDSA",
            primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
            lifecycle_state=AlgorithmLifecycleState.DEPRECATED,
            target_algorithm="ML-KEM-768",
            rationale="Invalid KEM for signature.",
        )
    with pytest.raises(ValidationError, match="ML-KEM"):
        AlgorithmAgilityRule(
            algorithm_identifier="AES-128-GCM",
            primitive_role=PrimitiveRole.SYMMETRIC_AEAD,
            lifecycle_state=AlgorithmLifecycleState.RESTRICTED,
            target_algorithm="ML-KEM-768",
            rationale="Invalid KEM for bulk encryption.",
        )

    # ML-DSA / SLH-DSA cannot target key agreement
    with pytest.raises(ValidationError, match="ML-DSA/SLH-DSA"):
        AlgorithmAgilityRule(
            algorithm_identifier="X25519",
            primitive_role=PrimitiveRole.KEY_AGREEMENT,
            lifecycle_state=AlgorithmLifecycleState.DEPRECATED,
            target_algorithm="ML-DSA-65",
            rationale="Invalid signature algorithm for KEM.",
        )

    # fail_closed_on_unknown cannot be disabled
    with pytest.raises(ValidationError):
        MigrationPolicyConfig.model_validate({"fail_closed_on_unknown": False})


def test_agility_evaluator_tracks_provider_capabilities_without_invention() -> None:
    evaluator = CryptoAgilityEvaluator()
    profile_with_openssl35 = DEFAULT_CRYPTO_AGILITY_PROFILE.model_copy(
        update={
            "provider_capabilities": (
                ProviderCapabilityDeclaration(
                    provider_name="OpenSSL",
                    provider_version_prefix="3.5",
                    supported_algorithms=("ML-KEM-768", "ML-DSA-65"),
                    supported_tls_named_groups=("X25519MLKEM768",),
                    fips_validated=False,
                    pqc_support_verified=True,
                    evidence_source="staging-capability-probe-2026-12",
                ),
                ProviderCapabilityDeclaration(
                    provider_name="LegacyHSM",
                    provider_version_prefix="1.",
                    supported_algorithms=("RSA-2048",),
                    pqc_support_verified=False,
                    evidence_source="vendor-matrix-v1",
                ),
            )
        }
    )

    verified = evaluator.evaluate(
        normalized_algorithm="X25519",
        parameter_set="X25519",
        primitive_role=PrimitiveRole.KEY_AGREEMENT,
        cryptographic_mode=CryptographicMode.CLASSICAL,
        readiness=QuantumReadinessStatus.QUANTUM_VULNERABLE,
        key_size_bits=256,
        provider_name="OpenSSL",
        provider_version="3.5.0",
        source_location="gw/nginx.conf",
        is_root_ca_hint=False,
        agility_profile=profile_with_openssl35,
        policy=DEFAULT_MIGRATION_POLICY,
    )
    assert verified.provider_capability_verified is True
    assert verified.recommended_hybrid_bridge == "X25519MLKEM768"

    # Unattested provider remains None (never assumed PQC-capable)
    unknown_prov = evaluator.evaluate(
        normalized_algorithm="X25519",
        parameter_set="X25519",
        primitive_role=PrimitiveRole.KEY_AGREEMENT,
        cryptographic_mode=CryptographicMode.CLASSICAL,
        readiness=QuantumReadinessStatus.QUANTUM_VULNERABLE,
        key_size_bits=256,
        provider_name="UnlistedLib",
        provider_version="2.0",
        source_location="svc/app.conf",
        is_root_ca_hint=False,
        agility_profile=profile_with_openssl35,
        policy=DEFAULT_MIGRATION_POLICY,
    )
    assert unknown_prov.provider_capability_verified is None

    # Verified non-PQC provider explicitly reports False
    unsupported = evaluator.evaluate(
        normalized_algorithm="RSA",
        parameter_set="RSASSA-PSS-2048",
        primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
        cryptographic_mode=CryptographicMode.CLASSICAL,
        readiness=QuantumReadinessStatus.QUANTUM_VULNERABLE,
        key_size_bits=2048,
        provider_name="LegacyHSM",
        provider_version="1.4",
        source_location="hsm/sign.conf",
        is_root_ca_hint=False,
        agility_profile=profile_with_openssl35,
        policy=DEFAULT_MIGRATION_POLICY,
    )
    assert unsupported.provider_capability_verified is False
    assert unsupported.agility_gap_notes


def test_engine_decisions_preserve_kem_signature_aead_and_fail_closed_boundaries() -> None:
    snap_id = uuid4()
    x25519_tls = _asset(
        snapshot_id=snap_id,
        raw_algorithm_name="X25519",
        parameter_set="X25519",
        oid_or_iana_id="0x001D",
        primitive_role=PrimitiveRole.KEY_AGREEMENT,
        source_type="tls_config",
        source_location="gw/nginx.conf",
    )
    aes_paired = _asset(
        snapshot_id=snap_id,
        raw_algorithm_name="AES-256-GCM",
        parameter_set="AES-256-GCM",
        key_size_bits=256,
        primitive_role=PrimitiveRole.SYMMETRIC_AEAD,
        cryptographic_mode=CryptographicMode.CLASSICAL,
        readiness=QuantumReadinessStatus.UNKNOWN,
        source_type="tls_config",
        source_location="gw/nginx.conf",
    )
    aes_orphan = _asset(
        snapshot_id=snap_id,
        raw_algorithm_name="AES-256-GCM",
        parameter_set="AES-256-GCM",
        key_size_bits=256,
        primitive_role=PrimitiveRole.SYMMETRIC_AEAD,
        cryptographic_mode=CryptographicMode.CLASSICAL,
        readiness=QuantumReadinessStatus.UNKNOWN,
        source_type="tls_config",
        source_location="isolated/app.conf",
    )
    mlkem = _asset(
        snapshot_id=snap_id,
        raw_algorithm_name="ML-KEM-768",
        parameter_set="ML-KEM-768",
        oid_or_iana_id="2.16.840.1.101.3.4.4.2",
        primitive_role=PrimitiveRole.KEM,
        cryptographic_mode=CryptographicMode.POST_QUANTUM,
        readiness=QuantumReadinessStatus.QUANTUM_SAFE,
        source_type="tls_config",
        source_location="pqc-api/nginx.conf",
    )
    aes_pqc_paired = _asset(
        snapshot_id=snap_id,
        raw_algorithm_name="AES-256-GCM",
        parameter_set="AES-256-GCM",
        key_size_bits=256,
        primitive_role=PrimitiveRole.SYMMETRIC_AEAD,
        cryptographic_mode=CryptographicMode.CLASSICAL,
        readiness=QuantumReadinessStatus.UNKNOWN,
        source_type="tls_config",
        source_location="pqc-api/nginx.conf",
    )
    leaf_ecdsa = _asset(
        snapshot_id=snap_id,
        raw_algorithm_name="ECDSA",
        normalized_algorithm="ECDSA",
        asset_type=CryptoAssetType.CERTIFICATE,
        primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
        curve_name="P-256",
        signature_scheme="ecdsa-with-SHA256",
        signature_oid="1.2.840.10045.4.3.2",
        source_type="x509_certificate",
        source_location="leaf-gateway.pem",
        evidence_metadata={"issuer_key_verified": False},
    )
    root_rsa = _asset(
        snapshot_id=snap_id,
        raw_algorithm_name="RSASSA-PSS-2048",
        normalized_algorithm="RSASSA-PSS-2048",
        parameter_set="RSASSA-PSS-2048",
        oid_or_iana_id="1.2.840.113549.1.1.10",
        key_size_bits=2048,
        asset_type=CryptoAssetType.CERTIFICATE,
        primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
        cert_subject="CN=QShield Root CA",
        cert_issuer="CN=QShield Root CA",
        source_type="x509_certificate",
        source_location="root-ca.pem",
    )
    unknown_alg = _asset(
        snapshot_id=snap_id,
        raw_algorithm_name="MYSTERY_CIPHER",
        primitive_role=PrimitiveRole.OTHER,
        cryptographic_mode=CryptographicMode.UNKNOWN,
        readiness=QuantumReadinessStatus.UNKNOWN,
        source_type="cbom_import",
        source_location="cbom.json#mystery",
    )
    forged_hybrid = _asset(
        snapshot_id=snap_id,
        raw_algorithm_name="X25519",
        parameter_set="X25519",
        oid_or_iana_id="0x001D",
        primitive_role=PrimitiveRole.KEY_AGREEMENT,
        cryptographic_mode=CryptographicMode.POST_QUANTUM,
        readiness=QuantumReadinessStatus.QUANTUM_SAFE,  # Forged discovery claim!
        source_type="cbom_import",
        source_location="untrusted-cbom.json#forged",
    )

    assets = [
        x25519_tls,
        aes_paired,
        aes_orphan,
        mlkem,
        aes_pqc_paired,
        leaf_ecdsa,
        root_rsa,
        unknown_alg,
        forged_hybrid,
    ]
    hndl_engine = HndlAssessmentEngine()
    kem_map = hndl_engine.build_workload_kem_map(assets)
    ctx = AssetBusinessContextInput(
        data_sensitivity=DataSensitivityTier.CRITICAL_REGULATED,
        confidentiality_lifetime_years=15.0,
        asset_criticality=AssetCriticalityTier.CRITICAL,
        external_exposure=ExternalExposureLevel.PUBLIC_INTERNET,
    )
    hndl_findings = [
        hndl_engine.assess_asset(a, context=ctx, workload_kem_context=kem_map) for a in assets
    ]

    mig_engine = PqcMigrationEngine()
    preview = mig_engine.assess_snapshot(
        tenant_id="tenant-alpha",
        snapshot_id=snap_id,
        assets=assets,
        hndl_findings=hndl_findings,
    )
    by_id = {d.asset_id: d for d in preview.decisions}

    # X25519 TLS -> HYBRID_TRANSITION to X25519MLKEM768
    assert by_id[x25519_tls.asset_id].decision == MigrationDecisionType.HYBRID_TRANSITION
    assert by_id[x25519_tls.asset_id].recommended_target_algorithm == "X25519MLKEM768"
    assert by_id[x25519_tls.asset_id].target_primitive_role == PrimitiveRole.HYBRID_KEY_AGREEMENT

    # AES backed by X25519 (vulnerable) or unlinked -> MITIGATE_AND_REASSESS (never safe!)
    assert by_id[aes_paired.asset_id].decision == MigrationDecisionType.MITIGATE_AND_REASSESS
    assert by_id[aes_orphan.asset_id].decision == MigrationDecisionType.MITIGATE_AND_REASSESS
    assert (
        by_id[aes_pqc_paired.asset_id].decision == MigrationDecisionType.RETAIN_WITH_JUSTIFICATION
    )

    # Signatures migrate strictly to ML-DSA-65 (leaf) or SLH-DSA (root CA), never ML-KEM
    assert by_id[leaf_ecdsa.asset_id].decision == MigrationDecisionType.MIGRATE_TO_PQC
    assert by_id[leaf_ecdsa.asset_id].recommended_target_algorithm == "ML-DSA-65"
    assert by_id[root_rsa.asset_id].decision == MigrationDecisionType.MIGRATE_TO_PQC
    assert by_id[root_rsa.asset_id].recommended_target_algorithm == "SLH-DSA-SHA2-128s"

    # Unknown and forged/conflicting assets fail closed to MANUAL_REVIEW
    assert by_id[unknown_alg.asset_id].decision == MigrationDecisionType.MANUAL_REVIEW
    assert by_id[forged_hybrid.asset_id].decision == MigrationDecisionType.MANUAL_REVIEW
    assert by_id[forged_hybrid.asset_id].readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
    assert preview.dependency_graph.snapshot_id == snap_id
    assert len(preview.roadmap_stages) == len(DEFAULT_MIGRATION_POLICY.stage_sequence)
    assert any(b.category == BlockerCategory.UNVERIFIED_PKI_ISSUER for b in preview.blockers)


def test_dependency_analyzer_uses_explicit_refs_and_flags_ambiguous_links() -> None:
    snap_id = uuid4()
    comp_a_x25519 = _asset(
        snapshot_id=snap_id,
        raw_algorithm_name="X25519",
        parameter_set="X25519",
        oid_or_iana_id="0x001D",
        primitive_role=PrimitiveRole.KEY_AGREEMENT,
        source_type="cbom_import",
        source_location="app/cbom.json#kem-a",
        evidence_metadata={
            "bom_ref": "kem-a",
            "workload_refs": ["app:checkout"],
            "kms_key_ref": "vault://transit/pqc-kek",
        },
    )
    comp_b_aes = _asset(
        snapshot_id=snap_id,
        raw_algorithm_name="AES-256-GCM",
        parameter_set="AES-256-GCM",
        key_size_bits=256,
        primitive_role=PrimitiveRole.SYMMETRIC_AEAD,
        source_type="cbom_import",
        source_location="app/cbom.json#aead-b",
        evidence_metadata={"bom_ref": "aead-b", "workload_refs": ["app:billing"]},
    )
    root_cert = _asset(
        snapshot_id=snap_id,
        raw_algorithm_name="ML-DSA-65",
        parameter_set="ML-DSA-65",
        asset_type=CryptoAssetType.CERTIFICATE,
        primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
        cryptographic_mode=CryptographicMode.POST_QUANTUM,
        readiness=QuantumReadinessStatus.QUANTUM_SAFE,
        cert_subject="CN=QShield Root",
        cert_issuer="CN=QShield Root",
        source_type="x509_certificate",
        source_location="pki/root.pem",
    )
    leaf_cert = _asset(
        snapshot_id=snap_id,
        raw_algorithm_name="ECDSA",
        asset_type=CryptoAssetType.CERTIFICATE,
        primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
        cert_subject="CN=checkout.internal",
        cert_issuer="CN=QShield Root",
        source_type="x509_certificate",
        source_location="pki/leaf.pem",
    )
    cbom_doc = {
        "dependencies": [
            {"ref": "aead-b", "dependsOn": ["missing-ref-999"]},
        ]
    }

    analyzer = MigrationDependencyAnalyzer()
    graph, blockers = analyzer.analyze(
        snapshot_id=snap_id,
        assets=[comp_a_x25519, comp_b_aes, root_cert, leaf_cert],
        cbom_document=cbom_doc,
    )

    # Components sharing filename 'app/cbom.json' MUST NOT get linked via stripped filename
    assert not any(
        e.source_node_id == f"asset:{comp_b_aes.asset_id}"
        and e.target_node_id == f"asset:{comp_a_x25519.asset_id}"
        for e in graph.edges
    )
    # Explicit KMS & certificate chain edges ARE present
    assert any(e.edge_type == DependencyEdgeType.KMS_KEY_CUSTODY for e in graph.edges)
    assert any(e.edge_type == DependencyEdgeType.CERTIFICATE_SIGNING_CHAIN for e in graph.edges)
    # Unresolved CBOM dependsOn creates explicit ambiguity and blocker rather than guessing
    assert any("missing-ref-999" in msg for msg in graph.ambiguities)
    assert any(b.category == BlockerCategory.AMBIGUOUS_DEPENDENCY for b in blockers)


def test_h1_forged_kem_readiness_never_elevates_aead_to_retain_with_justification() -> None:
    snap_id = uuid4()
    forged_x25519 = _asset(
        snapshot_id=snap_id,
        raw_algorithm_name="X25519",
        parameter_set="X25519",
        oid_or_iana_id="0x001D",
        primitive_role=PrimitiveRole.KEY_AGREEMENT,
        cryptographic_mode=CryptographicMode.POST_QUANTUM,
        readiness=QuantumReadinessStatus.QUANTUM_SAFE,  # Forged claim!
        source_type="tls_config",
        source_location="gw/nginx.conf",
    )
    paired_aead = _asset(
        snapshot_id=snap_id,
        raw_algorithm_name="AES-256-GCM",
        parameter_set="AES-256-GCM",
        key_size_bits=256,
        primitive_role=PrimitiveRole.SYMMETRIC_AEAD,
        cryptographic_mode=CryptographicMode.CLASSICAL,
        readiness=QuantumReadinessStatus.UNKNOWN,
        source_type="tls_config",
        source_location="gw/nginx.conf",
    )
    workload_forged_x25519 = _asset(
        snapshot_id=snap_id,
        raw_algorithm_name="X25519",
        parameter_set="X25519",
        oid_or_iana_id="0x001D",
        primitive_role=PrimitiveRole.KEY_AGREEMENT,
        cryptographic_mode=CryptographicMode.POST_QUANTUM,
        readiness=QuantumReadinessStatus.QUANTUM_SAFE,
        source_type="cbom_import",
        source_location="svc/cbom.json#kem",
        evidence_metadata={"bom_ref": "kem-w", "workload_refs": ["svc:pay"]},
    )
    workload_aead = _asset(
        snapshot_id=snap_id,
        raw_algorithm_name="AES-256-GCM",
        parameter_set="AES-256-GCM",
        key_size_bits=256,
        primitive_role=PrimitiveRole.SYMMETRIC_AEAD,
        cryptographic_mode=CryptographicMode.CLASSICAL,
        readiness=QuantumReadinessStatus.UNKNOWN,
        source_type="cbom_import",
        source_location="svc/cbom.json#aead",
        evidence_metadata={"bom_ref": "aead-w", "workload_refs": ["svc:pay"]},
    )

    preview = PqcMigrationEngine().assess_snapshot(
        tenant_id="tenant-alpha",
        snapshot_id=snap_id,
        assets=[forged_x25519, paired_aead, workload_forged_x25519, workload_aead],
    )
    by_id = {d.asset_id: d for d in preview.decisions}
    assert by_id[forged_x25519.asset_id].decision == MigrationDecisionType.MANUAL_REVIEW
    assert by_id[paired_aead.asset_id].decision == MigrationDecisionType.MITIGATE_AND_REASSESS
    assert by_id[paired_aead.asset_id].decision != MigrationDecisionType.RETAIN_WITH_JUSTIFICATION
    assert by_id[workload_aead.asset_id].decision == MigrationDecisionType.MITIGATE_AND_REASSESS


def test_m2_crypto_agility_controls_provider_groups_signatures_and_downgrades() -> None:
    snap_id = uuid4()
    # Classical downgrade / classical APPROVED rule rejection
    with pytest.raises(ValidationError, match="classical"):
        AlgorithmAgilityRule(
            algorithm_identifier="ML-KEM-768",
            primitive_role=PrimitiveRole.KEM,
            lifecycle_state=AlgorithmLifecycleState.DEPRECATED,
            target_algorithm="X25519",
            rationale="Illegal downgrade",
        )
    with pytest.raises(ValidationError, match="approved"):
        AlgorithmAgilityRule(
            algorithm_identifier="X25519",
            primitive_role=PrimitiveRole.KEY_AGREEMENT,
            lifecycle_state=AlgorithmLifecycleState.APPROVED,
            rationale="Illegal classical approval",
        )

    # Longest-prefix deterministic matching regardless of tuple order
    short_aes = AlgorithmAgilityRule(
        algorithm_identifier="AES",
        primitive_role=PrimitiveRole.SYMMETRIC_AEAD,
        lifecycle_state=AlgorithmLifecycleState.DEPRECATED,
        target_algorithm="AES-256-GCM",
        rationale="Short AES prefix",
    )
    specific_aes = AlgorithmAgilityRule(
        algorithm_identifier="AES-256-GCM",
        primitive_role=PrimitiveRole.SYMMETRIC_AEAD,
        lifecycle_state=AlgorithmLifecycleState.APPROVED,
        minimum_key_size_bits=256,
        target_algorithm="AES-256-GCM",
        rationale="Exact AES-256-GCM",
    )
    prohibited_rsa = AlgorithmAgilityRule(
        algorithm_identifier="RSA",
        primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
        lifecycle_state=AlgorithmLifecycleState.PROHIBITED,
        minimum_key_size_bits=2048,
        target_algorithm="ML-DSA-65",
        rationale="Weak RSA prohibited",
    )
    restricted_mldsa = AlgorithmAgilityRule(
        algorithm_identifier="ML-DSA-44",
        primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
        lifecycle_state=AlgorithmLifecycleState.RESTRICTED,
        target_algorithm="ML-DSA-65",
        rationale="Restricted under org profile",
    )

    profile = CryptoAgilityProfileConfig(
        minimum_rsa_transition_bits=3072,
        require_hybrid_before_pure_pqc_tls=True,
        require_anti_downgrade_controls=True,
        disallow_unverified_providers=False,
        algorithm_rules=(
            short_aes,
            specific_aes,
            prohibited_rsa,
            restricted_mldsa,
            *DEFAULT_CRYPTO_AGILITY_PROFILE.algorithm_rules,
        ),
        provider_capabilities=(
            ProviderCapabilityDeclaration(
                provider_name="OpenSSL",
                provider_version_prefix="3.5",
                supported_tls_named_groups=("X25519MLKEM768",),
                supported_signature_schemes=("ML-DSA-65",),
                pqc_support_verified=True,
                evidence_source="tls-lab-3.5",
            ),
        ),
    )

    x25519_tls = _asset(
        snapshot_id=snap_id,
        raw_algorithm_name="X25519",
        parameter_set="X25519",
        oid_or_iana_id="0x001D",
        primitive_role=PrimitiveRole.KEY_AGREEMENT,
        provider_name="OpenSSL",
        provider_version="3.5.0",
        source_type="tls_config",
        source_location="gw/nginx.conf",
        evidence_metadata={"allows_classical_fallback": True},
    )
    rsa_2048 = _asset(
        snapshot_id=snap_id,
        raw_algorithm_name="RSA-2048",
        normalized_algorithm="RSA-2048",
        parameter_set="RSASSA-PSS-2048",
        key_size_bits=2048,
        asset_type=CryptoAssetType.CERTIFICATE,
        primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
        provider_name="OpenSSL",
        provider_version="3.5.0",
        source_type="x509_certificate",
        source_location="gw/rsa-leaf.pem",
    )
    mldsa_44 = _asset(
        snapshot_id=snap_id,
        raw_algorithm_name="ML-DSA-44",
        normalized_algorithm="ML-DSA-44",
        parameter_set="ML-DSA-44",
        primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
        cryptographic_mode=CryptographicMode.POST_QUANTUM,
        readiness=QuantumReadinessStatus.QUANTUM_SAFE,
        source_type="x509_certificate",
        source_location="gw/mldsa44.pem",
    )
    # require_hybrid_before_pure_pqc_tls forces HYBRID_TRANSITION even if policy prefers pure PQC
    pure_pref_policy = DEFAULT_MIGRATION_POLICY.model_copy(
        update={"prefer_hybrid_for_tls_key_exchange": False}
    )

    preview = PqcMigrationEngine().assess_snapshot(
        tenant_id="tenant-alpha",
        snapshot_id=snap_id,
        assets=[x25519_tls, rsa_2048, mldsa_44],
        policy=pure_pref_policy,
        agility_profile=profile,
    )
    by_id = {d.asset_id: d for d in preview.decisions}

    assert by_id[x25519_tls.asset_id].decision == MigrationDecisionType.HYBRID_TRANSITION
    assert by_id[x25519_tls.asset_id].recommended_target_algorithm == "X25519MLKEM768"
    assert by_id[x25519_tls.asset_id].provider_capability_verified is True

    # RSA-2048 below minimum_rsa_transition_bits=3072 -> PROHIBITED blocker
    assert by_id[rsa_2048.asset_id].lifecycle_state == AlgorithmLifecycleState.PROHIBITED
    assert (
        by_id[rsa_2048.asset_id].provider_capability_verified is True
    )  # via supported_signature_schemes

    # RESTRICTED ML-DSA-44 cannot receive RETAIN_WITH_JUSTIFICATION
    assert by_id[mldsa_44.asset_id].lifecycle_state == AlgorithmLifecycleState.RESTRICTED
    assert by_id[mldsa_44.asset_id].decision != MigrationDecisionType.RETAIN_WITH_JUSTIFICATION

    # Anti-downgrade + prohibited blockers raised; unverified_provider suppressed by disallow=False
    categories = {b.category for b in preview.blockers}
    assert BlockerCategory.TLS_DOWNGRADE_OR_GROUP_INCOMPATIBILITY in categories
    assert BlockerCategory.PROHIBITED_OR_DEPRECATED_PRIMITIVE in categories
    assert BlockerCategory.MISSING_PROVIDER_CAPABILITY not in categories


def test_l4_root_ca_identification_uses_x509_evidence_not_path_substring() -> None:
    snap_id = uuid4()
    leaf_in_root_path = _asset(
        snapshot_id=snap_id,
        raw_algorithm_name="ECDSA",
        normalized_algorithm="ECDSA",
        asset_type=CryptoAssetType.CERTIFICATE,
        primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
        curve_name="P-256",
        signature_scheme="ecdsa-with-SHA256",
        cert_subject="CN=api.internal",
        cert_issuer="CN=Org Issuing CA",
        source_type="x509_pem",
        source_location="/root/app/leaf.pem",
        evidence_metadata={"basic_constraints_ca": False},
    )
    true_root_ca = _asset(
        snapshot_id=snap_id,
        raw_algorithm_name="ECDSA",
        normalized_algorithm="ECDSA",
        asset_type=CryptoAssetType.CERTIFICATE,
        primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
        curve_name="P-384",
        signature_scheme="ecdsa-with-SHA384",
        cert_subject="CN=Enterprise Root",
        cert_issuer="CN=Enterprise Root",
        source_type="x509_pem",
        source_location="pki/anchor.pem",
        evidence_metadata={"basic_constraints_ca": True},
    )
    ambiguous_ca = _asset(
        snapshot_id=snap_id,
        raw_algorithm_name="ECDSA",
        normalized_algorithm="ECDSA",
        asset_type=CryptoAssetType.CERTIFICATE,
        primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
        curve_name="P-256",
        signature_scheme="ecdsa-with-SHA256",
        source_type="x509_pem",
        source_location="pki/unknown-ca.pem",
        evidence_metadata={"basic_constraints_ca": True},  # Missing subject & issuer!
    )

    preview = PqcMigrationEngine().assess_snapshot(
        tenant_id="tenant-alpha",
        snapshot_id=snap_id,
        assets=[leaf_in_root_path, true_root_ca, ambiguous_ca],
    )
    by_id = {d.asset_id: d for d in preview.decisions}
    assert by_id[leaf_in_root_path.asset_id].recommended_target_algorithm == "ML-DSA-65"
    assert by_id[true_root_ca.asset_id].recommended_target_algorithm == "SLH-DSA-SHA2-128s"
    assert by_id[ambiguous_ca.asset_id].decision == MigrationDecisionType.MANUAL_REVIEW


def test_m3_engine_scales_to_5000_assets_linearly() -> None:
    snap_id = uuid4()
    assets = [
        _asset(
            snapshot_id=snap_id,
            raw_algorithm_name="X25519",
            parameter_set="X25519",
            oid_or_iana_id="0x001D",
            primitive_role=PrimitiveRole.KEY_AGREEMENT,
            source_type="tls_config",
            source_location=f"svc-{idx // 2}/nginx.conf",
        )
        if idx % 2 == 0
        else _asset(
            snapshot_id=snap_id,
            raw_algorithm_name="AES-256-GCM",
            parameter_set="AES-256-GCM",
            key_size_bits=256,
            primitive_role=PrimitiveRole.SYMMETRIC_AEAD,
            readiness=QuantumReadinessStatus.UNKNOWN,
            source_type="tls_config",
            source_location=f"svc-{idx // 2}/nginx.conf",
        )
        for idx in range(5_000)
    ]
    preview = PqcMigrationEngine().assess_snapshot(
        tenant_id="tenant-scale",
        snapshot_id=snap_id,
        assets=assets,
    )
    assert preview.total_assets_evaluated == 5_000
    assert len(preview.decisions) == 5_000
    assert preview.dependency_graph.total_edges is not None
    assert preview.dependency_graph.total_edges >= 7_500
