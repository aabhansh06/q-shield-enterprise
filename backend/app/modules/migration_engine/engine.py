"""Policy-driven PQC Migration Planning & Roadmap Assessment Engine."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any
from uuid import UUID

from app.domain.types import (
    PrimitiveRole,
    QuantumReadinessStatus,
    RiskSeverity,
)
from app.modules.crypto_engine import (
    AlgorithmAssessmentRequest,
    AlgorithmAssessmentResult,
    CryptoEnginePort,
    CryptoEngineService,
)
from app.modules.discovery import CryptoAssetType, DiscoveredAsset
from app.modules.migration_engine.agility import (
    DEFAULT_CRYPTO_AGILITY_PROFILE,
    DEFAULT_MIGRATION_POLICY,
    AgilityEvaluationResult,
    CryptoAgilityEvaluator,
    CryptoAgilityProfileConfig,
    MigrationPolicyConfig,
)
from app.modules.migration_engine.contracts import (
    AlgorithmLifecycleState,
    BlockerCategory,
    MigrationAssessmentPreview,
    MigrationAssetDecision,
    MigrationBlockerRecord,
    MigrationDecisionType,
    MigrationDependencyGraph,
    MigrationRoadmapStageSummary,
    MigrationStage,
)
from app.modules.migration_engine.dependencies import MigrationDependencyAnalyzer
from app.modules.risk_engine import (
    HndlAssetFinding,
    StandardsReference,
    get_standards_references,
)

_KEY_ESTABLISHMENT_ROLES: frozenset[PrimitiveRole] = frozenset(
    {
        PrimitiveRole.KEM,
        PrimitiveRole.KEY_AGREEMENT,
        PrimitiveRole.HYBRID_KEY_AGREEMENT,
        PrimitiveRole.KEY_TRANSPORT,
        PrimitiveRole.ASYMMETRIC_ENCRYPTION,
    }
)

_STAGE_OBJECTIVES: dict[MigrationStage, tuple[str, tuple[str, ...], tuple[str, ...]]] = {
    MigrationStage.DISCOVERY_VALIDATION: (
        "Validate cryptographic asset evidence, certificate issuers, and missing metadata.",
        ("Authoritative CBOM snapshot available.",),
        ("Unknown primitives and unverified certificates flagged or resolved.",),
    ),
    MigrationStage.INVENTORY_AND_CLASSIFICATION: (
        "Complete Crypto Engine primitive classification and resolve ambiguous CBOM components.",
        ("Discovery validation completed.",),
        ("All primitives mapped to canonical identifiers and FIPS roles.",),
    ),
    MigrationStage.DEPENDENCY_ANALYSIS: (
        "Resolve symmetric key-wrapping chains, KMS links, and shared library dependencies.",
        ("Inventory classification completed.",),
        ("No unresolved symmetric KEM chains or ambiguous CBOM dependency edges remain.",),
    ),
    MigrationStage.CRYPTO_AGILITY_PREPARATION: (
        "Upgrade or attest PQC-capable cryptographic providers, HSM firmware, and agility layers.",
        ("Dependency graph and provider gap inventory verified.",),
        ("Required providers carry verified ML-KEM/ML-DSA/SLH-DSA capability evidence.",),
    ),
    MigrationStage.HYBRID_TRANSITION: (
        "Deploy hybrid key establishment (X25519MLKEM768) with strict anti-downgrade controls.",
        ("Provider capability and fallback policy verified.",),
        ("TLS Lab probes confirm hybrid negotiation and fail-closed/audited anti-downgrade.",),
    ),
    MigrationStage.PQC_MIGRATION: (
        "Transition classical key establishment, signatures, and PKI anchors to FIPS 203/204/205.",
        ("Crypto agility and interoperability prerequisites satisfied.",),
        ("Target PQC primitives active without classical fallback.",),
    ),
    MigrationStage.INTEROPERABILITY_VALIDATION: (
        "Validate cross-implementation TLS, PKI chain, AEAD/KDF, and consumer interoperability.",
        ("Hybrid or pure-PQC configuration deployed in test/staging.",),
        ("Cross-implementation test suite and downgrade regression checks pass.",),
    ),
    MigrationStage.PRODUCTION_READINESS_REVIEW: (
        "Verify rollback playbooks, monitoring, live PostgreSQL persistence, and sign-off.",
        ("Interoperability validation passed.",),
        ("Formal security and operational readiness approval recorded.",),
    ),
    MigrationStage.COMPLETED: (
        "Maintain verified quantum-safe cryptographic posture under continuous monitoring.",
        ("Production readiness review approved.",),
        ("All target assets retain justified quantum-safe or approved hybrid posture.",),
    ),
}


class PqcMigrationEngine:
    """Deterministic, policy-driven PQC migration planning engine."""

    def __init__(
        self,
        crypto_engine: CryptoEnginePort | None = None,
        dependency_analyzer: MigrationDependencyAnalyzer | None = None,
        agility_evaluator: CryptoAgilityEvaluator | None = None,
    ) -> None:
        self._crypto_engine: CryptoEnginePort = (
            crypto_engine if crypto_engine is not None else CryptoEngineService()
        )
        self._dependency_analyzer = (
            dependency_analyzer
            if dependency_analyzer is not None
            else MigrationDependencyAnalyzer()
        )
        self._agility_evaluator = (
            agility_evaluator if agility_evaluator is not None else CryptoAgilityEvaluator()
        )

    def assess_snapshot(
        self,
        *,
        tenant_id: str,
        snapshot_id: UUID,
        assets: Sequence[DiscoveredAsset],
        cbom_document: dict[str, Any] | None = None,
        hndl_findings: Sequence[HndlAssetFinding] = (),
        risk_assessment_id: UUID | None = None,
        policy_id: UUID | None = None,
        agility_profile_id: UUID | None = None,
        policy: MigrationPolicyConfig = DEFAULT_MIGRATION_POLICY,
        agility_profile: CryptoAgilityProfileConfig = DEFAULT_CRYPTO_AGILITY_PROFILE,
    ) -> MigrationAssessmentPreview:
        """Analyze assets, dependencies, HNDL findings, and agility rules into a plan preview."""
        graph, dep_blockers = self._dependency_analyzer.analyze(
            snapshot_id=snapshot_id,
            assets=assets,
            cbom_document=cbom_document,
        )
        finding_by_asset = {f.asset_id: f for f in hndl_findings}
        node_by_id = {n.node_id: n for n in graph.nodes}
        adjacency_by_node = self._build_adjacency_index(graph)

        # Evaluate every asset through authoritative CryptoEnginePort before chain propagation.
        crypto_evals = {asset.asset_id: self._delegate_crypto_assessment(asset) for asset in assets}
        kem_context_by_asset = self._summarize_kem_chains(
            assets=assets,
            graph=graph,
            crypto_evals=crypto_evals,
            finding_by_asset=finding_by_asset,
        )

        all_blockers: dict[str, MigrationBlockerRecord] = {b.blocker_key: b for b in dep_blockers}
        raw_decisions: list[MigrationAssetDecision] = []

        for asset in assets:
            hndl = finding_by_asset.get(asset.asset_id)
            crypto_eval = crypto_evals[asset.asset_id]
            node = node_by_id.get(f"asset:{asset.asset_id}")
            linked_kem_readiness, linked_kem_ref = kem_context_by_asset.get(
                asset.asset_id, (None, None)
            )
            is_root_ca, is_ambiguous_ca = self._classify_certificate_ca_role(asset)
            agility_eval = self._agility_evaluator.evaluate(
                normalized_algorithm=crypto_eval.normalized_algorithm,
                parameter_set=crypto_eval.parameter_set,
                primitive_role=crypto_eval.primitive_role,
                cryptographic_mode=crypto_eval.cryptographic_mode,
                readiness=crypto_eval.readiness,
                key_size_bits=asset.key_size_bits,
                provider_name=asset.provider_name,
                provider_version=asset.provider_version,
                source_location=asset.source_location,
                is_root_ca_hint=is_root_ca,
                agility_profile=agility_profile,
                policy=policy,
                is_tls_key_exchange=(asset.source_type == "tls_config"),
                signature_scheme=asset.signature_scheme,
            )
            decision, asset_blockers = self._evaluate_single_asset(
                asset=asset,
                crypto_eval=crypto_eval,
                agility_eval=agility_eval,
                hndl=hndl,
                wave_order=node.wave_order if node is not None else 0,
                linked_kem_readiness=linked_kem_readiness,
                linked_kem_ref=linked_kem_ref,
                dependency_node_ids=adjacency_by_node.get(f"asset:{asset.asset_id}", ()),
                policy=policy,
                agility_profile=agility_profile,
                is_root_ca=is_root_ca,
                is_ambiguous_ca=is_ambiguous_ca,
            )
            for blk in asset_blockers:
                all_blockers.setdefault(blk.blocker_key, blk)
            raw_decisions.append(decision)

        # Deterministic ranking: highest priority_score first, earlier wave order, source_location
        sorted_decisions = sorted(
            raw_decisions,
            key=lambda d: (
                -d.priority_score,
                self._wave_for_decision(d, node_by_id),
                d.source_location,
                str(d.asset_id),
            ),
        )
        ranked_decisions = tuple(
            dec.model_copy(update={"priority_rank": idx + 1})
            for idx, dec in enumerate(sorted_decisions)
        )
        blockers_tuple = tuple(all_blockers[k] for k in sorted(all_blockers.keys()))
        roadmap = self._build_roadmap(
            decisions=ranked_decisions,
            blockers=blockers_tuple,
            policy=policy,
        )

        decision_counts = {dt.value: 0 for dt in MigrationDecisionType}
        for dec in ranked_decisions:
            decision_counts[dec.decision.value] += 1

        blocker_counts: dict[str, int] = {s.value: 0 for s in RiskSeverity}
        for blk in blockers_tuple:
            blocker_counts[blk.severity.value] += 1

        std_map: dict[str, StandardsReference] = {}
        for dec in ranked_decisions:
            for ref in dec.standards_references:
                std_map.setdefault(ref.source_id, ref)

        return MigrationAssessmentPreview(
            tenant_id=tenant_id,
            snapshot_id=snapshot_id,
            risk_assessment_id=risk_assessment_id,
            policy_id=policy_id,
            policy_name=policy.policy_name,
            policy_version=policy.policy_version,
            agility_profile_id=agility_profile_id,
            agility_profile_name=agility_profile.profile_name,
            agility_profile_version=agility_profile.profile_version,
            methodology_version=policy.methodology_version,
            total_assets_evaluated=len(ranked_decisions),
            total_blockers=len(blockers_tuple),
            decisions_truncated=False,
            blockers_truncated=False,
            decision_counts=decision_counts,
            blocker_counts=blocker_counts,
            roadmap_stages=roadmap,
            dependency_graph=graph.model_copy(
                update={
                    "total_nodes": len(graph.nodes),
                    "total_edges": len(graph.edges),
                    "edges_truncated": False,
                }
            ),
            blockers=blockers_tuple,
            decisions=ranked_decisions,
            standards_references=tuple(std_map.values()),
            methodology_notes=(
                policy.baseline_disclaimer,
                (
                    "Migration decisions preserve strict separation between FIPS 203 ML-KEM "
                    "key encapsulation, FIPS 204/205 digital signatures, and symmetric AEAD."
                ),
            ),
        )

    def _delegate_crypto_assessment(self, asset: DiscoveredAsset) -> AlgorithmAssessmentResult:
        usage_context = str(
            asset.evidence_metadata.get("usage_context")
            or (
                "certificate_signature"
                if asset.asset_type == CryptoAssetType.CERTIFICATE
                else "tls_key_exchange"
                if asset.asset_type == CryptoAssetType.PROTOCOL
                else "dependency_inventory"
                if asset.asset_type == CryptoAssetType.LIBRARY
                else "unknown_context"
            )
        )[:64]
        return self._crypto_engine.assess_algorithm(
            AlgorithmAssessmentRequest(
                algorithm_name=asset.normalized_algorithm or asset.raw_algorithm_name,
                key_size_bits=asset.key_size_bits,
                usage_context=usage_context,
                primitive_role=asset.primitive_role,
                parameter_set=asset.parameter_set,
                oid_or_iana_id=asset.oid_or_iana_id,
                curve_name=asset.curve_name,
                signature_scheme=asset.signature_scheme,
                provider_name=asset.provider_name,
                provider_version=asset.provider_version,
            )
        )

    def _evaluate_single_asset(
        self,
        *,
        asset: DiscoveredAsset,
        crypto_eval: AlgorithmAssessmentResult,
        agility_eval: AgilityEvaluationResult,
        hndl: HndlAssetFinding | None,
        wave_order: int,
        linked_kem_readiness: QuantumReadinessStatus | None,
        linked_kem_ref: str | None,
        dependency_node_ids: tuple[str, ...],
        policy: MigrationPolicyConfig,
        agility_profile: CryptoAgilityProfileConfig,
        is_root_ca: bool = False,
        is_ambiguous_ca: bool = False,
    ) -> tuple[MigrationAssetDecision, list[MigrationBlockerRecord]]:
        blockers: list[MigrationBlockerRecord] = []
        prerequisites: list[str] = []
        validations: list[str] = []
        rollbacks: list[str] = [
            "Retain immutable pre-migration configuration backup and verify rollback window.",
        ]
        assumptions: list[str] = []
        evidence_refs: list[str] = [
            f"discovery_asset:{asset.asset_id}",
            f"cbom_snapshot:{asset.snapshot_id}",
            f"source:{asset.source_location}",
        ]
        std_ids: list[str] = ["NIST-IR-8547"]

        hndl_severity = hndl.overall_severity if hndl is not None else crypto_eval.severity
        base_priority = (
            hndl.migration_urgency_score
            if hndl is not None
            else policy.severity_weights[crypto_eval.severity]
        )

        # Check conflicting/unknown evidence first — never emit safe decision on ambiguous data
        has_readiness_conflict = (
            crypto_eval.readiness != QuantumReadinessStatus.UNKNOWN
            and asset.readiness != crypto_eval.readiness
        )
        has_hndl_conflict = hndl is not None and bool(hndl.conflicting_evidence)
        has_unverified_issuer = (
            asset.asset_type == CryptoAssetType.CERTIFICATE
            and asset.evidence_metadata.get("issuer_key_verified") is False
        )
        if has_unverified_issuer:
            blockers.append(
                MigrationBlockerRecord(
                    blocker_key=f"unverified_pki_issuer:{asset.asset_id}",
                    category=BlockerCategory.UNVERIFIED_PKI_ISSUER,
                    severity=RiskSeverity.MEDIUM,
                    asset_id=asset.asset_id,
                    title="Unverified issuer signing key in certificate evidence",
                    description=(
                        f"Standalone certificate '{asset.source_location}' does not establish "
                        "the issuing CA public key parameters."
                    ),
                    resolution_criteria=(
                        "Import the full certificate chain (intermediate and root CA) and verify "
                        "issuer public key and signature algorithm."
                    ),
                    evidence_refs=tuple(evidence_refs),
                )
            )
            prerequisites.append("Obtain and validate intermediate/root CA certificate chain.")

        if agility_eval.provider_capability_verified is False:
            blockers.append(
                MigrationBlockerRecord(
                    blocker_key=f"provider_gap:{asset.asset_id}",
                    category=BlockerCategory.MISSING_PROVIDER_CAPABILITY,
                    severity=RiskSeverity.HIGH,
                    asset_id=asset.asset_id,
                    title=f"Provider '{asset.provider_name}' lacks verified target PQC capability",
                    description=agility_eval.provider_match_note,
                    resolution_criteria=(
                        "Upgrade provider/HSM to a verified PQC-capable release and record an "
                        "attested ProviderCapabilityDeclaration in the agility profile."
                    ),
                    evidence_refs=tuple(evidence_refs),
                )
            )
            prerequisites.append(agility_eval.provider_match_note)
        elif agility_eval.provider_capability_verified is None and (
            crypto_eval.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
            or asset.asset_type == CryptoAssetType.LIBRARY
        ):
            assumptions.append(agility_eval.provider_match_note)
            if agility_profile.disallow_unverified_providers:
                blockers.append(
                    MigrationBlockerRecord(
                        blocker_key=f"unverified_provider:{asset.asset_id}",
                        category=BlockerCategory.MISSING_PROVIDER_CAPABILITY,
                        severity=RiskSeverity.MEDIUM,
                        asset_id=asset.asset_id,
                        title="Crypto provider PQC capability not yet attested",
                        description=agility_eval.provider_match_note,
                        resolution_criteria=(
                            "Verify runtime library/OpenSSL/HSM provider PQC support and add a "
                            "ProviderCapabilityDeclaration before cutover."
                        ),
                        evidence_refs=tuple(evidence_refs),
                    )
                )

        if agility_profile.require_anti_downgrade_controls and (
            asset.evidence_metadata.get("allows_classical_fallback") is True
            or asset.evidence_metadata.get("downgrade_detected") is True
        ):
            blockers.append(
                MigrationBlockerRecord(
                    blocker_key=f"tls_downgrade:{asset.asset_id}",
                    category=BlockerCategory.TLS_DOWNGRADE_OR_GROUP_INCOMPATIBILITY,
                    severity=RiskSeverity.HIGH,
                    asset_id=asset.asset_id,
                    title="TLS configuration permits classical fallback or downgrade",
                    description=(
                        f"TLS evidence at '{asset.source_location}' indicates classical "
                        "downgrade/fallback compatibility while anti-downgrade policy is active."
                    ),
                    resolution_criteria=(
                        "Disable quantum-vulnerable TLS key-exchange fallback and validate with "
                        "TLS Lab anti-downgrade probe."
                    ),
                    evidence_refs=tuple(evidence_refs),
                )
            )

        decision_type: MigrationDecisionType
        target_stage: MigrationStage
        target_alg: str | None = agility_eval.target_algorithm
        target_param: str | None = agility_eval.target_parameter_set
        target_role: PrimitiveRole | None = crypto_eval.primitive_role

        is_forged_aead_claim = (
            crypto_eval.primitive_role == PrimitiveRole.SYMMETRIC_AEAD
            and asset.readiness
            in {QuantumReadinessStatus.QUANTUM_SAFE, QuantumReadinessStatus.HYBRID}
        )
        is_recognized_aead_awaiting_chain = (
            crypto_eval.primitive_role == PrimitiveRole.SYMMETRIC_AEAD
            and crypto_eval.normalized_algorithm != "UNKNOWN"
            and crypto_eval.readiness == QuantumReadinessStatus.UNKNOWN
            and not is_forged_aead_claim
        )
        if (
            (
                crypto_eval.readiness == QuantumReadinessStatus.UNKNOWN
                and not is_recognized_aead_awaiting_chain
            )
            or has_readiness_conflict
            or has_hndl_conflict
            or is_forged_aead_claim
            or is_ambiguous_ca
        ):
            decision_type = MigrationDecisionType.MANUAL_REVIEW
            target_stage = MigrationStage.DISCOVERY_VALIDATION
            target_alg = None
            target_param = None
            target_role = None
            base_priority = max(base_priority, policy.severity_weights[RiskSeverity.MEDIUM])
            blockers.append(
                MigrationBlockerRecord(
                    blocker_key=f"unknown_or_conflict:{asset.asset_id}",
                    category=(
                        BlockerCategory.UNVERIFIED_PKI_ISSUER
                        if is_ambiguous_ca
                        else BlockerCategory.UNKNOWN_OR_CONFLICTING_EVIDENCE
                    ),
                    severity=(
                        RiskSeverity.HIGH
                        if has_readiness_conflict or is_forged_aead_claim
                        else RiskSeverity.MEDIUM
                    ),
                    asset_id=asset.asset_id,
                    title=(
                        f"Ambiguous certificate CA role for '{asset.source_location}'"
                        if is_ambiguous_ca
                        else f"Resolve incomplete or conflicting evidence for "
                        f"'{asset.raw_algorithm_name}'"
                    ),
                    description=(
                        "Certificate BasicConstraints/subject evidence is ambiguous or "
                        "contradictory; cannot reliably distinguish Root CA vs Leaf."
                        if is_ambiguous_ca
                        else crypto_eval.rationale
                    ),
                    resolution_criteria=(
                        "Supply complete X.509 BasicConstraints and subject/issuer chain."
                        if is_ambiguous_ca
                        else "Re-scan or supply canonical parameter set, OID/IANA ID, and role "
                        "evidence."
                    ),
                    evidence_refs=tuple(evidence_refs),
                )
            )
            rationale = (
                "Certificate anchor evidence is ambiguous; manual PKI verification is required "
                "before assigning ML-DSA vs SLH-DSA."
                if is_ambiguous_ca
                else "Evidence is unrecognized, incomplete, or conflicting; manual verification is "
                "required before selecting target PQC primitives."
            )
            validations.append("Verify canonical OID, parameter set, and primitive role.")
        elif asset.asset_type == CryptoAssetType.LIBRARY:
            decision_type = MigrationDecisionType.MANUAL_REVIEW
            target_stage = MigrationStage.CRYPTO_AGILITY_PREPARATION
            target_alg = None
            target_param = None
            target_role = None
            rationale = (
                f"Inferred library dependency '{asset.package_name or asset.normalized_algorithm}' "
                "indicates cryptographic package presence only; verify active runtime algorithms "
                "and FIPS 203/204/205 provider support."
            )
            validations.append(
                "Audit library runtime cipher/KEM/signature usage in application code."
            )
        elif crypto_eval.primitive_role == PrimitiveRole.SYMMETRIC_AEAD:
            std_ids.extend(["NIST-FIPS-197", "NIST-FIPS-203"])
            if linked_kem_ref:
                evidence_refs.append(linked_kem_ref)
            if (
                asset.key_size_bits is not None
                and asset.key_size_bits < agility_profile.minimum_symmetric_bits
            ):
                decision_type = MigrationDecisionType.REPLACE_OR_UPGRADE
                target_stage = MigrationStage.CRYPTO_AGILITY_PREPARATION
                target_alg = "AES-256-GCM"
                target_param = "AES-256-GCM"
                rationale = (
                    f"Symmetric cipher uses {asset.key_size_bits}-bit key below minimum 256-bit "
                    "policy requirement; upgrade to AES-256-GCM and pair with FIPS 203 KEM."
                )
            elif linked_kem_readiness in {
                QuantumReadinessStatus.QUANTUM_SAFE,
                QuantumReadinessStatus.HYBRID,
            }:
                decision_type = MigrationDecisionType.RETAIN_WITH_JUSTIFICATION
                target_stage = MigrationStage.PRODUCTION_READINESS_REVIEW
                target_alg = "AES-256-GCM"
                target_param = "AES-256-GCM"
                rationale = (
                    f"AES-256-GCM is backed by verified {linked_kem_readiness.value} key "
                    "establishment; retain with strict 96-bit unique-nonce discipline and KDF."
                )
            else:
                decision_type = MigrationDecisionType.MITIGATE_AND_REASSESS
                target_stage = MigrationStage.DEPENDENCY_ANALYSIS
                target_alg = "AES-256-GCM"
                target_param = "AES-256-GCM"
                base_priority = max(base_priority, policy.severity_weights[RiskSeverity.MEDIUM])
                blockers.append(
                    MigrationBlockerRecord(
                        blocker_key=f"symmetric_kem_missing:{asset.asset_id}",
                        category=BlockerCategory.SYMMETRIC_KEM_CHAIN_MISSING,
                        severity=RiskSeverity.HIGH,
                        asset_id=asset.asset_id,
                        title="Verify or migrate key-establishment wrapping for symmetric AEAD",
                        description=(
                            "AES-256-GCM alone does not establish quantum safety without "
                            "PQC/hybrid key encapsulation (PQC-3)."
                        ),
                        resolution_criteria=(
                            "Link workload key exchange/wrapping to FIPS 203 ML-KEM or "
                            "X25519MLKEM768 and verify KDF key derivation."
                        ),
                        evidence_refs=tuple(evidence_refs),
                    )
                )
                rationale = (
                    "AES-256-GCM lacks verified post-quantum or hybrid key-establishment "
                    "provenance; mitigate key-exchange dependencies before claiming quantum safety."
                )
            validations.append("Verify unique nonce/IV generation and approved KDF key derivation.")
        elif crypto_eval.primitive_role in _KEY_ESTABLISHMENT_ROLES:
            std_ids.append("NIST-FIPS-203")
            if crypto_eval.readiness == QuantumReadinessStatus.QUANTUM_SAFE:
                decision_type = MigrationDecisionType.RETAIN_WITH_JUSTIFICATION
                target_stage = MigrationStage.INTEROPERABILITY_VALIDATION
                target_alg = crypto_eval.normalized_algorithm
                target_param = crypto_eval.parameter_set
                rationale = (
                    f"Key establishment '{crypto_eval.normalized_algorithm}' satisfies FIPS 203 "
                    "post-quantum standards; retain with KDF and interoperability validation."
                )
            elif crypto_eval.readiness == QuantumReadinessStatus.HYBRID:
                decision_type = MigrationDecisionType.RETAIN_WITH_JUSTIFICATION
                target_stage = MigrationStage.INTEROPERABILITY_VALIDATION
                target_alg = crypto_eval.normalized_algorithm
                target_param = crypto_eval.parameter_set
                rationale = (
                    f"Hybrid key agreement '{crypto_eval.normalized_algorithm}' mitigates HNDL "
                    "interception; enforce strict anti-downgrade controls and plan pure-PQC track."
                )
                validations.append(
                    "Execute TLS Lab probe confirming hybrid negotiation fails closed on downgrade."
                )
            elif crypto_eval.normalized_algorithm == "X25519" or (
                asset.source_type == "tls_config"
                and (
                    policy.prefer_hybrid_for_tls_key_exchange
                    or agility_profile.require_hybrid_before_pure_pqc_tls
                )
            ):
                decision_type = MigrationDecisionType.HYBRID_TRANSITION
                target_stage = MigrationStage.HYBRID_TRANSITION
                target_alg = agility_eval.recommended_hybrid_bridge or "X25519MLKEM768"
                target_param = target_alg
                target_role = PrimitiveRole.HYBRID_KEY_AGREEMENT
                rationale = (
                    f"Classical key agreement '{crypto_eval.normalized_algorithm}' is vulnerable "
                    "to passive HNDL capture; transition TLS key exchange to hybrid X25519MLKEM768 "
                    "(FIPS 203 ML-KEM-768 + X25519) with anti-downgrade enforcement."
                )
                validations.append(
                    "Confirm TLS 1.3 peer & client interoperability with NamedGroup X25519MLKEM768."
                )
                rollbacks.append(
                    "Document explicit security exception before permitting temporary classical "
                    "X25519 fallback."
                )
            else:
                decision_type = MigrationDecisionType.MIGRATE_TO_PQC
                target_stage = MigrationStage.PQC_MIGRATION
                target_alg = target_alg or "ML-KEM-768"
                target_param = target_param or "ML-KEM-768"
                target_role = PrimitiveRole.KEM
                rationale = (
                    f"Classical key transport/establishment '{crypto_eval.normalized_algorithm}' "
                    f"requires migration to FIPS 203 {target_alg}."
                )
                validations.append(f"Validate {target_alg} key encapsulation + HKDF key schedule.")
        elif crypto_eval.primitive_role == PrimitiveRole.DIGITAL_SIGNATURE:
            std_ids.extend(["NIST-FIPS-204", "NIST-FIPS-205"])
            if crypto_eval.readiness == QuantumReadinessStatus.QUANTUM_SAFE:
                decision_type = MigrationDecisionType.RETAIN_WITH_JUSTIFICATION
                target_stage = MigrationStage.INTEROPERABILITY_VALIDATION
                target_alg = crypto_eval.normalized_algorithm
                target_param = crypto_eval.parameter_set
                rationale = (
                    f"PQC digital signature '{crypto_eval.normalized_algorithm}' conforms to "
                    "NIST FIPS 204/205."
                )
            else:
                decision_type = MigrationDecisionType.MIGRATE_TO_PQC
                target_stage = MigrationStage.PQC_MIGRATION
                target_alg = target_alg or ("SLH-DSA-SHA2-128s" if is_root_ca else "ML-DSA-65")
                target_param = target_param or target_alg
                target_role = PrimitiveRole.DIGITAL_SIGNATURE
                if asset.asset_type == CryptoAssetType.CERTIFICATE:
                    prerequisites.append(
                        "Verify CA, HSM, OS trust store, and TLS consumers support PQC "
                        "certificates."
                    )
                rationale = (
                    f"Classical signature/PKI asset '{crypto_eval.normalized_algorithm}' requires "
                    f"migration to {target_alg} independently from ephemeral TLS key exchange."
                )
                validations.append(
                    f"Verify end-to-end certificate/signature chain verification under "
                    f"{target_alg}."
                )
        else:
            decision_type = MigrationDecisionType.MANUAL_REVIEW
            target_stage = MigrationStage.INVENTORY_AND_CLASSIFICATION
            target_alg = None
            target_param = None
            target_role = None
            rationale = (
                f"Primitive '{crypto_eval.normalized_algorithm}' role "
                f"'{crypto_eval.primitive_role.value}' requires manual crypto-agility review."
            )

        # Enforce PROHIBITED / RESTRICTED organizational lifecycle policy rules explicitly.
        if agility_eval.lifecycle_state == AlgorithmLifecycleState.PROHIBITED:
            base_priority = max(base_priority, policy.severity_weights[RiskSeverity.HIGH])
            blockers.append(
                MigrationBlockerRecord(
                    blocker_key=f"prohibited_primitive:{asset.asset_id}",
                    category=BlockerCategory.PROHIBITED_OR_DEPRECATED_PRIMITIVE,
                    severity=RiskSeverity.HIGH,
                    asset_id=asset.asset_id,
                    title=f"Prohibited algorithm/key size '{crypto_eval.normalized_algorithm}'",
                    description=(
                        "; ".join(agility_eval.agility_gap_notes)
                        or f"Active agility profile prohibits '{crypto_eval.normalized_algorithm}'."
                    )[:1024],
                    resolution_criteria=(
                        f"Decommission '{crypto_eval.normalized_algorithm}' and migrate to "
                        f"approved target '{target_alg or 'PQC replacement'}'."
                    ),
                    evidence_refs=tuple(evidence_refs),
                )
            )
            if decision_type == MigrationDecisionType.RETAIN_WITH_JUSTIFICATION:
                decision_type = (
                    MigrationDecisionType.REPLACE_OR_UPGRADE
                    if target_alg is not None
                    else MigrationDecisionType.MANUAL_REVIEW
                )
                target_stage = MigrationStage.CRYPTO_AGILITY_PREPARATION
        elif agility_eval.lifecycle_state == AlgorithmLifecycleState.RESTRICTED:
            blockers.append(
                MigrationBlockerRecord(
                    blocker_key=f"restricted_primitive:{asset.asset_id}",
                    category=BlockerCategory.PROHIBITED_OR_DEPRECATED_PRIMITIVE,
                    severity=RiskSeverity.MEDIUM,
                    asset_id=asset.asset_id,
                    title=f"Restricted primitive '{crypto_eval.normalized_algorithm}'",
                    description=(
                        "; ".join(agility_eval.agility_gap_notes)
                        or f"Active agility profile restricts '{crypto_eval.normalized_algorithm}'."
                    )[:1024],
                    resolution_criteria=(
                        "Satisfy agility key-size/mode restrictions or transition to approved "
                        "target."
                    ),
                    evidence_refs=tuple(evidence_refs),
                )
            )
            if decision_type == MigrationDecisionType.RETAIN_WITH_JUSTIFICATION:
                decision_type = MigrationDecisionType.MITIGATE_AND_REASSESS
                target_stage = MigrationStage.CRYPTO_AGILITY_PREPARATION

        if (
            any(
                b.category == BlockerCategory.TLS_DOWNGRADE_OR_GROUP_INCOMPATIBILITY
                for b in blockers
            )
            and decision_type == MigrationDecisionType.RETAIN_WITH_JUSTIFICATION
        ):
            decision_type = MigrationDecisionType.MITIGATE_AND_REASSESS
            target_stage = MigrationStage.HYBRID_TRANSITION

        if agility_eval.provider_capability_verified is False and (
            decision_type
            in {MigrationDecisionType.MIGRATE_TO_PQC, MigrationDecisionType.HYBRID_TRANSITION}
        ):
            # Require resolving confirmed provider gap before target cutover.
            prerequisites.append("Remediate provider PQC support gap before target cutover.")

        if hndl is not None and hndl.confidentiality_evaluation.long_lived_hndl_exposure is True:
            base_priority = min(100.0, base_priority + 5.0)
            prerequisites.append(
                "Prioritize cutover ahead of data confidentiality retention horizon."
            )

        if asset.evidence_metadata.get("migration_constraints"):
            for raw_c in asset.evidence_metadata["migration_constraints"]:
                if isinstance(raw_c, str) and raw_c.strip():
                    blockers.append(
                        MigrationBlockerRecord(
                            blocker_key=f"constraint:{asset.asset_id}:{raw_c[:48]}",
                            category=BlockerCategory.EXTERNAL_MIGRATION_CONSTRAINT,
                            severity=RiskSeverity.MEDIUM,
                            asset_id=asset.asset_id,
                            title=f"External migration constraint: {raw_c[:80]}",
                            description=f"Asset declares blocking constraint '{raw_c}'.",
                            resolution_criteria=(
                                "Resolve external vendor/HSM dependency constraint."
                            ),
                            evidence_refs=tuple(evidence_refs),
                        )
                    )

        std_refs = get_standards_references(*std_ids)
        confidence_note = (
            f"HNDL confidence={hndl.confidence_level.value} ({hndl.confidence_score})"
            if hndl is not None
            else (
                "Derived directly from Crypto Engine classification and Discovery observation "
                "(no HNDL risk assessment linked)."
            )
        )
        decision = MigrationAssetDecision(
            snapshot_id=asset.snapshot_id,
            asset_id=asset.asset_id,
            source_type=asset.source_type,
            source_location=asset.source_location,
            normalized_algorithm=crypto_eval.normalized_algorithm,
            parameter_set=crypto_eval.parameter_set,
            primitive_role=crypto_eval.primitive_role,
            cryptographic_mode=crypto_eval.cryptographic_mode,
            readiness=crypto_eval.readiness,
            lifecycle_state=agility_eval.lifecycle_state,
            hndl_severity=hndl_severity,
            priority_rank=1,
            priority_score=round(max(0.0, min(100.0, base_priority)), 2),
            decision=decision_type,
            target_stage=target_stage,
            recommended_target_algorithm=target_alg,
            recommended_target_parameter_set=target_param,
            target_primitive_role=target_role,
            provider_capability_verified=agility_eval.provider_capability_verified,
            rationale=rationale[:2048],
            prerequisites=tuple(dict.fromkeys(prerequisites)),
            validation_requirements=tuple(dict.fromkeys(validations)),
            rollback_requirements=tuple(dict.fromkeys(rollbacks)),
            blocker_keys=tuple(b.blocker_key for b in blockers),
            dependency_node_ids=dependency_node_ids,
            assumptions=tuple(dict.fromkeys(assumptions)),
            confidence_note=confidence_note[:512],
            evidence_refs=tuple(dict.fromkeys(evidence_refs)),
            standards_references=std_refs,
            evidence_metadata={
                "asset_type": asset.asset_type.value,
                "bom_ref": asset.evidence_metadata.get("bom_ref"),
                "cert_sha256_fingerprint": asset.cert_sha256_fingerprint,
                "oid_or_iana_id": asset.oid_or_iana_id,
                "wave_order": wave_order,
                "policy_name": policy.policy_name,
                "policy_version": policy.policy_version,
                "agility_profile_name": agility_profile.profile_name,
                "agility_profile_version": agility_profile.profile_version,
            },
        )
        return decision, blockers

    @staticmethod
    def _summarize_kem_chains(
        *,
        assets: Sequence[DiscoveredAsset],
        graph: MigrationDependencyGraph,
        crypto_evals: dict[UUID, AlgorithmAssessmentResult],
        finding_by_asset: dict[UUID, HndlAssetFinding],
    ) -> dict[UUID, tuple[QuantumReadinessStatus, str]]:
        """Derive AEAD key-establishment readiness using ONLY verified Crypto Engine results."""
        node_by_id = {n.node_id: n for n in graph.nodes}
        priority = {
            QuantumReadinessStatus.QUANTUM_VULNERABLE: 4,
            QuantumReadinessStatus.UNKNOWN: 3,
            QuantumReadinessStatus.HYBRID: 2,
            QuantumReadinessStatus.QUANTUM_SAFE: 1,
        }
        asset_by_id = {a.asset_id: a for a in assets}

        # Never trust forged/conflicting DiscoveredAsset.readiness in downstream KEM chain checks.
        authoritative_readiness: dict[UUID, QuantumReadinessStatus] = {}
        for asset in assets:
            ce = crypto_evals[asset.asset_id]
            hndl = finding_by_asset.get(asset.asset_id)
            has_conflict = (
                ce.readiness != QuantumReadinessStatus.UNKNOWN and asset.readiness != ce.readiness
            ) or (hndl is not None and bool(hndl.conflicting_evidence))
            authoritative_readiness[asset.asset_id] = (
                QuantumReadinessStatus.UNKNOWN if has_conflict else ce.readiness
            )

        # Group co-located TLS/workload assets owned by the same non-ambiguous parent node.
        workload_members: dict[str, list[UUID]] = {}
        from app.modules.migration_engine.contracts import DependencyEdgeType, DependencyNodeKind

        for edge in graph.edges:
            if edge.is_ambiguous:
                continue
            if edge.edge_type == DependencyEdgeType.WORKLOAD_OWNERSHIP:
                src = node_by_id.get(edge.source_node_id)
                tgt = node_by_id.get(edge.target_node_id)
                if (
                    src is not None
                    and tgt is not None
                    and tgt.asset_id is not None
                    and src.node_kind
                    in {
                        DependencyNodeKind.APPLICATION_WORKLOAD,
                        DependencyNodeKind.TLS_CONFIGURATION,
                    }
                ):
                    workload_members.setdefault(src.node_id, []).append(tgt.asset_id)

        kem_by_asset: dict[UUID, tuple[QuantumReadinessStatus, str]] = {}

        def _consider_kem(aead_id: UUID, kem_asset: DiscoveredAsset) -> None:
            ce_kem = crypto_evals[kem_asset.asset_id]
            if ce_kem.primitive_role not in _KEY_ESTABLISHMENT_ROLES:
                return
            kem_readiness = authoritative_readiness[kem_asset.asset_id]
            prev = kem_by_asset.get(aead_id)
            if prev is None or priority[kem_readiness] > priority[prev[0]]:
                kem_by_asset[aead_id] = (
                    kem_readiness,
                    f"dependency_kem:{kem_asset.asset_id} ({ce_kem.normalized_algorithm})",
                )

        for edge in graph.edges:
            if edge.is_ambiguous:
                continue
            src = node_by_id.get(edge.source_node_id)
            tgt = node_by_id.get(edge.target_node_id)
            if src is None or tgt is None or src.asset_id is None or tgt.asset_id is None:
                continue
            src_ce = crypto_evals.get(src.asset_id)
            tgt_asset = asset_by_id.get(tgt.asset_id)
            if (
                src_ce is not None
                and tgt_asset is not None
                and src_ce.primitive_role == PrimitiveRole.SYMMETRIC_AEAD
            ):
                _consider_kem(src.asset_id, tgt_asset)

        for member_ids in workload_members.values():
            aead_ids = [
                aid
                for aid in member_ids
                if crypto_evals[aid].primitive_role == PrimitiveRole.SYMMETRIC_AEAD
            ]
            kem_assets = [
                asset_by_id[aid]
                for aid in member_ids
                if crypto_evals[aid].primitive_role in _KEY_ESTABLISHMENT_ROLES
            ]
            for aead_id in aead_ids:
                for kem_asset in kem_assets:
                    _consider_kem(aead_id, kem_asset)

        return kem_by_asset

    @staticmethod
    def _build_adjacency_index(graph: MigrationDependencyGraph) -> dict[str, tuple[str, ...]]:
        """Precompute node adjacency lists in O(|edges|) without quadratic scans."""
        adj: dict[str, list[str]] = {}
        seen: dict[str, set[str]] = {}
        for edge in graph.edges:
            s_node = edge.source_node_id
            t_node = edge.target_node_id
            if t_node not in seen.setdefault(s_node, set()):
                seen[s_node].add(t_node)
                adj.setdefault(s_node, []).append(t_node)
            if s_node not in seen.setdefault(t_node, set()):
                seen[t_node].add(s_node)
                adj.setdefault(t_node, []).append(s_node)
        return {nid: tuple(targets) for nid, targets in adj.items()}

    @staticmethod
    def _classify_certificate_ca_role(asset: DiscoveredAsset) -> tuple[bool, bool]:
        """Classify certificate as (is_root_ca, is_ambiguous_ca) from X.509 facts only."""
        if asset.asset_type != CryptoAssetType.CERTIFICATE:
            return False, False
        basic_constraints_ca = asset.evidence_metadata.get("basic_constraints_ca")
        explicit_root = asset.evidence_metadata.get("is_root_ca")
        if explicit_root is True and basic_constraints_ca is False:
            return False, True
        if basic_constraints_ca is False:
            return False, False
        if explicit_root is True:
            return True, False
        if basic_constraints_ca is True:
            if asset.cert_subject and asset.cert_issuer:
                return asset.cert_subject.strip() == asset.cert_issuer.strip(), False
            return False, True
        if asset.cert_subject and asset.cert_issuer:
            return asset.cert_subject.strip() == asset.cert_issuer.strip(), False
        return False, False

    @staticmethod
    def _wave_for_decision(dec: MigrationAssetDecision, node_by_id: dict[str, Any]) -> int:
        node = node_by_id.get(f"asset:{dec.asset_id}")
        return int(node.wave_order) if node is not None else 0

    @staticmethod
    def _build_roadmap(
        *,
        decisions: tuple[MigrationAssetDecision, ...],
        blockers: tuple[MigrationBlockerRecord, ...],
        policy: MigrationPolicyConfig,
    ) -> tuple[MigrationRoadmapStageSummary, ...]:
        from app.modules.migration_engine.contracts import MigrationDecisionType

        blockers_by_asset: dict[UUID, list[MigrationBlockerRecord]] = {}
        for blk in blockers:
            if blk.asset_id is not None:
                blockers_by_asset.setdefault(blk.asset_id, []).append(blk)

        stages: list[MigrationRoadmapStageSummary] = []
        for idx, stage in enumerate(policy.stage_sequence, start=1):
            stage_decs = [d for d in decisions if d.target_stage == stage]
            breakdown = {dt.value: 0 for dt in MigrationDecisionType}
            blocking_cnt = 0
            for d in stage_decs:
                breakdown[d.decision.value] += 1
                if blockers_by_asset.get(d.asset_id):
                    blocking_cnt += 1
            objective, entry, exit_c = _STAGE_OBJECTIVES.get(
                stage,
                (f"Execute migration stage {stage.value}.", (), ()),
            )
            stages.append(
                MigrationRoadmapStageSummary(
                    stage=stage,
                    order_index=idx,
                    objective=objective,
                    asset_count=len(stage_decs),
                    blocking_count=blocking_cnt,
                    entry_criteria=entry,
                    exit_criteria=exit_c,
                    decision_breakdown=breakdown,
                    top_asset_ids=tuple(d.asset_id for d in stage_decs[:20]),
                )
            )
        return tuple(stages)
