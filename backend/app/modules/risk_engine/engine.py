"""Deterministic, explainable HNDL Risk Assessment Engine.

Evaluates Discovery assets using Crypto Engine public classification, organizational
HNDL policy versions, and business/confidentiality-lifetime evidence without inventing
quantum arrival dates or cryptographic break probabilities.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from app.domain.types import (
    CryptographicMode,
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
from app.modules.discovery.contracts import CryptoAssetType, DiscoveredAsset
from app.modules.risk_engine.contracts import (
    AssetBusinessContextInput,
    AssetCriticalityTier,
    ConfidenceLevel,
    DataSensitivityTier,
    ExternalExposureLevel,
    HndlAssetFinding,
    HndlConfidentialityEvaluation,
    HndlDimensionName,
    HndlDimensionScore,
    HndlExposureCategory,
    HndlRecommendation,
    HndlRecommendationCategory,
    HndlRiskFactor,
)
from app.modules.risk_engine.policy import (
    DEFAULT_HNDL_BASELINE_POLICY,
    HndlRiskPolicyConfig,
)
from app.modules.risk_engine.standards import StandardsReference, get_standards_references

_KEY_ESTABLISHMENT_ROLES: frozenset[PrimitiveRole] = frozenset(
    {
        PrimitiveRole.KEM,
        PrimitiveRole.KEY_AGREEMENT,
        PrimitiveRole.HYBRID_KEY_AGREEMENT,
        PrimitiveRole.KEY_TRANSPORT,
        PrimitiveRole.ASYMMETRIC_ENCRYPTION,
    }
)

_BASELINE_QUANTUM_VULN_SCORES: dict[QuantumReadinessStatus, float] = {
    QuantumReadinessStatus.QUANTUM_VULNERABLE: 90.0,
    QuantumReadinessStatus.HYBRID: 30.0,
    QuantumReadinessStatus.QUANTUM_SAFE: 10.0,
    QuantumReadinessStatus.UNKNOWN: 65.0,
}

_CONFIDENCE_FLOOR_HIGH = 80.0
_CONFIDENCE_FLOOR_MEDIUM = 55.0
_CONFIDENCE_FLOOR_LOW = 30.0


def _clamp(value: float, low: float = 0.0, high: float = 100.0) -> float:
    return round(max(low, min(high, value)), 2)


def _confidence_tier(score: float) -> ConfidenceLevel:
    if score >= _CONFIDENCE_FLOOR_HIGH:
        return ConfidenceLevel.HIGH
    if score >= _CONFIDENCE_FLOOR_MEDIUM:
        return ConfidenceLevel.MEDIUM
    if score >= _CONFIDENCE_FLOOR_LOW:
        return ConfidenceLevel.LOW
    return ConfidenceLevel.INSUFFICIENT_EVIDENCE


def _max_severity(a: RiskSeverity, b: RiskSeverity) -> RiskSeverity:
    rank = {
        RiskSeverity.INFO: 0,
        RiskSeverity.LOW: 1,
        RiskSeverity.MEDIUM: 2,
        RiskSeverity.HIGH: 3,
        RiskSeverity.CRITICAL: 4,
    }
    return a if rank[a] >= rank[b] else b


class HndlAssessmentEngine:
    """Deterministic HNDL risk evaluator integrating Crypto Engine classification."""

    def __init__(self, crypto_engine: CryptoEnginePort | None = None) -> None:
        self._crypto_engine: CryptoEnginePort = (
            crypto_engine if crypto_engine is not None else CryptoEngineService()
        )

    def build_workload_kem_map(
        self,
        assets: Sequence[DiscoveredAsset],
    ) -> dict[str, tuple[QuantumReadinessStatus, CryptographicMode, str]]:
        """Summarize key-establishment readiness observed per source location or workload ref."""
        observed: dict[str, tuple[QuantumReadinessStatus, CryptographicMode, str]] = {}
        priority = {
            QuantumReadinessStatus.QUANTUM_VULNERABLE: 4,
            QuantumReadinessStatus.UNKNOWN: 3,
            QuantumReadinessStatus.HYBRID: 2,
            QuantumReadinessStatus.QUANTUM_SAFE: 1,
        }
        for asset in assets:
            if asset.primitive_role not in _KEY_ESTABLISHMENT_ROLES and not (
                asset.asset_type == CryptoAssetType.PROTOCOL and asset.cipher_suite is not None
            ):
                continue
            keys: list[str] = []
            raw_workloads = asset.evidence_metadata.get("workload_refs")
            if isinstance(raw_workloads, list):
                for item in raw_workloads:
                    if isinstance(item, str) and item.strip():
                        keys.append(f"workload:{item.strip()}")
            bom_ref = asset.evidence_metadata.get("bom_ref")
            if isinstance(bom_ref, str) and bom_ref.strip():
                keys.append(f"bom_ref:{bom_ref.strip()}")
            # Match exact source_location only; never strip '#fragment' across distinct CBOM nodes.
            keys.append(f"location:{asset.source_location}")
            keys.append(asset.source_location)
            for key in keys:
                prev = observed.get(key)
                if prev is None or priority[asset.readiness] > priority[prev[0]]:
                    observed[key] = (
                        asset.readiness,
                        asset.cryptographic_mode,
                        f"asset:{asset.asset_id} ({asset.normalized_algorithm})",
                    )
        return observed

    def assess_asset(
        self,
        asset: DiscoveredAsset,
        *,
        policy: HndlRiskPolicyConfig = DEFAULT_HNDL_BASELINE_POLICY,
        context: AssetBusinessContextInput | None = None,
        workload_kem_context: dict[str, tuple[QuantumReadinessStatus, CryptographicMode, str]]
        | None = None,
    ) -> HndlAssetFinding:
        """Produce an explainable, reproducible HNDL finding for one Discovery asset."""
        ctx = context if context is not None else AssetBusinessContextInput()
        crypto_assessment = self._delegate_crypto_assessment(asset)

        exposure_category = self._classify_exposure_category(
            asset=asset, assessment=crypto_assessment
        )
        missing_evidence: list[str] = []
        conflicting_evidence: list[str] = []
        assumptions: list[str] = []
        linked_kem, kem_conflicts = self._resolve_linked_kem_context(
            asset=asset,
            ctx=ctx,
            workload_kem_context=workload_kem_context or {},
        )
        conflicting_evidence.extend(kem_conflicts)
        evidence_refs: list[str] = [
            f"discovery_asset:{asset.asset_id}",
            f"cbom_snapshot:{asset.snapshot_id}",
            f"source:{asset.source_location}",
        ]

        # 1. Cryptographic Quantum Vulnerability dimension
        quantum_vuln_score, vuln_factors = self._evaluate_quantum_vulnerability(
            asset=asset,
            assessment=crypto_assessment,
            exposure_category=exposure_category,
            linked_kem=linked_kem,
            policy=policy,
            missing_evidence=missing_evidence,
            conflicting_evidence=conflicting_evidence,
            evidence_refs=evidence_refs,
        )

        # 2. Confidentiality Lifetime & HNDL Data Exposure dimension
        confidentiality_eval, hndl_exposure_score, exposure_factors = (
            self._evaluate_hndl_data_exposure(
                asset=asset,
                assessment=crypto_assessment,
                exposure_category=exposure_category,
                linked_kem=linked_kem,
                ctx=ctx,
                policy=policy,
                missing_evidence=missing_evidence,
                conflicting_evidence=conflicting_evidence,
                assumptions=assumptions,
                evidence_refs=evidence_refs,
            )
        )

        # 3. Business Impact dimension
        business_impact_score, business_factors = self._evaluate_business_impact(
            ctx=ctx,
            policy=policy,
            missing_evidence=missing_evidence,
            assumptions=assumptions,
            evidence_refs=evidence_refs,
        )

        # 4. Migration Urgency dimension (weighted priority + dependency constraints)
        urgency_score, urgency_factors = self._evaluate_migration_urgency(
            quantum_vuln_score=quantum_vuln_score,
            hndl_exposure_score=hndl_exposure_score,
            business_impact_score=business_impact_score,
            ctx=ctx,
            policy=policy,
            missing_evidence=missing_evidence,
            conflicting_evidence=conflicting_evidence,
            evidence_refs=evidence_refs,
        )

        # 5. Assessment Confidence dimension
        confidence_score, confidence_factors = self._evaluate_confidence(
            asset=asset,
            assessment=crypto_assessment,
            exposure_category=exposure_category,
            ctx=ctx,
            policy=policy,
            missing_evidence=missing_evidence,
            conflicting_evidence=conflicting_evidence,
            evidence_refs=evidence_refs,
        )
        confidence_level = _confidence_tier(confidence_score)

        all_factors = (
            *vuln_factors,
            *exposure_factors,
            *business_factors,
            *urgency_factors,
            *confidence_factors,
        )

        # Fail-closed severity rule: UNKNOWN/conflicting evidence never becomes LOW/INFO.
        overall_severity = policy.thresholds.classify(urgency_score)
        if not policy.missing_evidence_policy.allow_unknown_as_low_risk and (
            crypto_assessment.readiness == QuantumReadinessStatus.UNKNOWN
            or exposure_category == HndlExposureCategory.UNKNOWN_EXPOSURE
            or bool(conflicting_evidence)
            or confidentiality_eval.status == "indeterminate"
        ):
            overall_severity = _max_severity(overall_severity, RiskSeverity.MEDIUM)
        if (
            exposure_category == HndlExposureCategory.CRYPTOGRAPHIC_LIBRARY_DEPENDENCY
            and crypto_assessment.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
        ):
            # Libraries without confirmed runtime usage never claim safe/info automatically.
            overall_severity = _max_severity(overall_severity, RiskSeverity.MEDIUM)

        recommendations, std_refs = self._build_recommendations(
            asset=asset,
            assessment=crypto_assessment,
            exposure_category=exposure_category,
            confidentiality_eval=confidentiality_eval,
            ctx=ctx,
            overall_severity=overall_severity,
            missing_evidence=missing_evidence,
            conflicting_evidence=conflicting_evidence,
            evidence_refs=evidence_refs,
        )

        dimension_scores = {
            HndlDimensionName.CRYPTOGRAPHIC_QUANTUM_VULNERABILITY: HndlDimensionScore(
                dimension=HndlDimensionName.CRYPTOGRAPHIC_QUANTUM_VULNERABILITY,
                score=quantum_vuln_score,
                level=policy.thresholds.classify(quantum_vuln_score),
                confidence=confidence_level,
                rationale=(
                    f"Crypto Engine classified '{crypto_assessment.normalized_algorithm}' "
                    f"(role={crypto_assessment.primitive_role.value}, "
                    f"mode={crypto_assessment.cryptographic_mode.value}, "
                    f"readiness={crypto_assessment.readiness.value})."
                ),
            ),
            HndlDimensionName.HNDL_DATA_EXPOSURE: HndlDimensionScore(
                dimension=HndlDimensionName.HNDL_DATA_EXPOSURE,
                score=hndl_exposure_score,
                level=policy.thresholds.classify(hndl_exposure_score),
                confidence=confidence_level,
                rationale=confidentiality_eval.explanation,
                assumptions=tuple(assumptions),
            ),
            HndlDimensionName.BUSINESS_IMPACT: HndlDimensionScore(
                dimension=HndlDimensionName.BUSINESS_IMPACT,
                score=business_impact_score,
                level=policy.thresholds.classify(business_impact_score),
                confidence=confidence_level,
                rationale=(
                    f"Asset criticality='{ctx.asset_criticality.value}', "
                    f"external exposure='{ctx.external_exposure.value}'."
                ),
                assumptions=tuple(assumptions),
            ),
            HndlDimensionName.MIGRATION_URGENCY: HndlDimensionScore(
                dimension=HndlDimensionName.MIGRATION_URGENCY,
                score=urgency_score,
                level=overall_severity,
                confidence=confidence_level,
                rationale=(
                    f"Weighted prioritization across quantum vulnerability ({quantum_vuln_score}), "
                    f"HNDL data exposure ({hndl_exposure_score}), business impact "
                    f"({business_impact_score}), and {len(ctx.migration_constraints)} "
                    "migration constraint(s)."
                ),
                assumptions=tuple(assumptions),
            ),
            HndlDimensionName.ASSESSMENT_CONFIDENCE: HndlDimensionScore(
                dimension=HndlDimensionName.ASSESSMENT_CONFIDENCE,
                score=confidence_score,
                level=RiskSeverity.INFO if confidence_score >= 80 else RiskSeverity.MEDIUM,
                confidence=confidence_level,
                rationale=(
                    f"Confidence tier '{confidence_level.value}' based on observed vs inferred "
                    f"discovery evidence, {len(missing_evidence)} missing item(s), and "
                    f"{len(conflicting_evidence)} conflict(s)."
                ),
            ),
        }

        finding_meta: dict[str, Any] = {
            "policy_name": policy.policy_name,
            "policy_version": policy.policy_version,
            "methodology_version": policy.methodology_version,
            "is_inferred": asset.is_inferred,
            "asset_type": asset.asset_type.value,
            "primitive_role": crypto_assessment.primitive_role.value,
            "data_sensitivity": ctx.data_sensitivity.value,
            "asset_criticality": ctx.asset_criticality.value,
            "external_exposure": ctx.external_exposure.value,
        }
        bom_ref = asset.evidence_metadata.get("bom_ref")
        if isinstance(bom_ref, str) and bom_ref.strip():
            finding_meta["bom_ref"] = bom_ref.strip()[:256]
        if asset.cert_sha256_fingerprint is not None:
            finding_meta["cert_sha256_fingerprint"] = asset.cert_sha256_fingerprint
        if asset.oid_or_iana_id is not None:
            finding_meta["oid_or_iana_id"] = asset.oid_or_iana_id
        if asset.inference_basis is not None:
            finding_meta["inference_basis"] = asset.inference_basis
        if ctx.data_retention_classification is not None:
            finding_meta["data_retention_classification"] = ctx.data_retention_classification
        if ctx.migration_constraints:
            finding_meta["migration_constraints"] = list(ctx.migration_constraints)

        return HndlAssetFinding(
            snapshot_id=asset.snapshot_id,
            asset_id=asset.asset_id,
            source_type=asset.source_type,
            source_location=asset.source_location,
            exposure_category=exposure_category,
            normalized_algorithm=crypto_assessment.normalized_algorithm,
            primitive_role=crypto_assessment.primitive_role,
            cryptographic_mode=crypto_assessment.cryptographic_mode,
            readiness=crypto_assessment.readiness,
            overall_severity=overall_severity,
            confidence_level=confidence_level,
            quantum_vulnerability_score=quantum_vuln_score,
            hndl_data_exposure_score=hndl_exposure_score,
            business_impact_score=business_impact_score,
            migration_urgency_score=urgency_score,
            confidence_score=confidence_score,
            dimension_scores=dimension_scores,
            confidentiality_evaluation=confidentiality_eval,
            factors=all_factors,
            recommendations=recommendations,
            missing_evidence=tuple(dict.fromkeys(missing_evidence)),
            conflicting_evidence=tuple(dict.fromkeys(conflicting_evidence)),
            assumptions=tuple(dict.fromkeys(assumptions)),
            evidence_refs=tuple(dict.fromkeys(evidence_refs)),
            standards_references=std_refs,
            evidence_metadata=finding_meta,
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
        req = AlgorithmAssessmentRequest(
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
        return self._crypto_engine.assess_algorithm(req)

    def _classify_exposure_category(
        self,
        *,
        asset: DiscoveredAsset,
        assessment: AlgorithmAssessmentResult,
    ) -> HndlExposureCategory:
        if asset.asset_type == CryptoAssetType.LIBRARY:
            return HndlExposureCategory.CRYPTOGRAPHIC_LIBRARY_DEPENDENCY
        if asset.asset_type == CryptoAssetType.CERTIFICATE:
            return HndlExposureCategory.DIGITAL_SIGNATURE_PKI
        if assessment.primitive_role == PrimitiveRole.DIGITAL_SIGNATURE:
            return HndlExposureCategory.DIGITAL_SIGNATURE_PKI
        if assessment.primitive_role == PrimitiveRole.SYMMETRIC_AEAD:
            return HndlExposureCategory.SYMMETRIC_ENCRYPTION_CHAIN
        if assessment.primitive_role in _KEY_ESTABLISHMENT_ROLES or (
            asset.asset_type == CryptoAssetType.PROTOCOL
            and assessment.readiness != QuantumReadinessStatus.UNKNOWN
        ):
            return HndlExposureCategory.KEY_ESTABLISHMENT_CONFIDENTIALITY
        if asset.asset_type == CryptoAssetType.PUBLIC_KEY:
            if assessment.normalized_algorithm in {"Ed25519"}:
                return HndlExposureCategory.DIGITAL_SIGNATURE_PKI
            if assessment.readiness == QuantumReadinessStatus.UNKNOWN:
                return HndlExposureCategory.UNKNOWN_EXPOSURE
            return HndlExposureCategory.KEY_ESTABLISHMENT_CONFIDENTIALITY
        return HndlExposureCategory.UNKNOWN_EXPOSURE

    def _resolve_linked_kem_context(
        self,
        *,
        asset: DiscoveredAsset,
        ctx: AssetBusinessContextInput,
        workload_kem_context: dict[str, tuple[QuantumReadinessStatus, CryptographicMode, str]],
    ) -> tuple[tuple[QuantumReadinessStatus, CryptographicMode, str] | None, list[str]]:
        candidates: list[str] = []
        raw_workloads = asset.evidence_metadata.get("workload_refs")
        if isinstance(raw_workloads, list):
            for item in raw_workloads:
                if isinstance(item, str) and item.strip():
                    candidates.append(f"workload:{item.strip()}")
                    candidates.append(item.strip())
        bom_ref = asset.evidence_metadata.get("bom_ref")
        if isinstance(bom_ref, str) and bom_ref.strip():
            candidates.append(f"bom_ref:{bom_ref.strip()}")
        # Match exact source_location only; never strip '#fragment' across distinct CBOM components.
        candidates.append(f"location:{asset.source_location}")
        candidates.append(asset.source_location)

        observed_kem: tuple[QuantumReadinessStatus, CryptographicMode, str] | None = None
        for key in candidates:
            if key in workload_kem_context:
                observed_kem = workload_kem_context[key]
                break

        conflicts: list[str] = []
        if observed_kem is not None:
            if (
                observed_kem[0] == QuantumReadinessStatus.QUANTUM_VULNERABLE
                and ctx.workload_depends_on_vulnerable_kem is False
            ):
                conflicts.append(
                    f"Workload context denies vulnerable KEM dependency, but {observed_kem[2]} "
                    "is quantum-vulnerable."
                )
            elif (
                observed_kem[0]
                in {QuantumReadinessStatus.QUANTUM_SAFE, QuantumReadinessStatus.HYBRID}
                and ctx.workload_depends_on_vulnerable_kem is True
            ):
                conflicts.append(
                    f"Workload context attests vulnerable KEM dependency, contradicting observed "
                    f"{observed_kem[0].value} key establishment {observed_kem[2]}."
                )
            return observed_kem, conflicts

        if ctx.workload_depends_on_vulnerable_kem is True:
            return (
                QuantumReadinessStatus.QUANTUM_VULNERABLE,
                CryptographicMode.CLASSICAL,
                "context_attestation:workload_depends_on_vulnerable_kem=True",
            ), conflicts
        if ctx.workload_depends_on_vulnerable_kem is False:
            return (
                QuantumReadinessStatus.QUANTUM_SAFE,
                CryptographicMode.POST_QUANTUM,
                "context_attestation:workload_depends_on_vulnerable_kem=False",
            ), conflicts
        return None, conflicts

    def _evaluate_quantum_vulnerability(
        self,
        *,
        asset: DiscoveredAsset,
        assessment: AlgorithmAssessmentResult,
        exposure_category: HndlExposureCategory,
        linked_kem: tuple[QuantumReadinessStatus, CryptographicMode, str] | None,
        policy: HndlRiskPolicyConfig,
        missing_evidence: list[str],
        conflicting_evidence: list[str],
        evidence_refs: list[str],
    ) -> tuple[float, list[HndlRiskFactor]]:
        base_score = _BASELINE_QUANTUM_VULN_SCORES[assessment.readiness]
        evidence_status: Any = "inferred" if asset.is_inferred else "observed"

        if exposure_category == HndlExposureCategory.SYMMETRIC_ENCRYPTION_CHAIN:
            if linked_kem is None:
                base_score = max(
                    base_score,
                    policy.missing_evidence_policy.symmetric_unverified_kem_floor_score,
                )
                evidence_status = "missing"
                missing_evidence.append(
                    "Symmetric cipher lacks verified key-establishment/key-wrapping evidence "
                    "(PQC-3: AES-256 alone does not imply quantum safety)."
                )
                rationale = (
                    f"Symmetric cipher '{assessment.normalized_algorithm}' lacks key-establishment "
                    "provenance and cannot be assumed quantum-safe."
                )
            elif linked_kem[0] == QuantumReadinessStatus.QUANTUM_VULNERABLE:
                base_score = max(
                    base_score,
                    policy.missing_evidence_policy.symmetric_unverified_kem_floor_score + 20.0,
                )
                evidence_refs.append(linked_kem[2])
                rationale = (
                    f"Symmetric cipher '{assessment.normalized_algorithm}' depends on "
                    f"quantum-vulnerable key establishment ({linked_kem[2]})."
                )
            elif linked_kem[0] == QuantumReadinessStatus.HYBRID:
                base_score = 30.0
                evidence_refs.append(linked_kem[2])
                rationale = (
                    f"Symmetric cipher '{assessment.normalized_algorithm}' is paired with hybrid "
                    f"key establishment ({linked_kem[2]}), requiring anti-downgrade controls."
                )
            else:
                base_score = 10.0
                evidence_refs.append(linked_kem[2])
                rationale = (
                    f"Symmetric cipher '{assessment.normalized_algorithm}' is backed by "
                    f"post-quantum key establishment ({linked_kem[2]})."
                )
            if conflicting_evidence:
                base_score = max(
                    base_score,
                    policy.missing_evidence_policy.symmetric_unverified_kem_floor_score,
                )
                evidence_status = "conflicting"
        elif assessment.readiness == QuantumReadinessStatus.UNKNOWN:
            base_score = max(base_score, policy.missing_evidence_policy.unknown_crypto_floor_score)
            evidence_status = "inferred" if asset.is_inferred else "missing"
            missing_evidence.append(
                f"Incomplete or unrecognized algorithm/parameter metadata for "
                f"'{asset.raw_algorithm_name}'."
            )
            rationale = assessment.rationale
        else:
            rationale = assessment.rationale

        if (
            asset.asset_type == CryptoAssetType.CERTIFICATE
            and asset.evidence_metadata.get("issuer_key_verified") is False
        ):
            missing_evidence.append(
                "Certificate issuer signing public key parameters are unverified in standalone "
                "certificate evidence."
            )

        if (
            assessment.readiness != QuantumReadinessStatus.UNKNOWN
            and asset.readiness != assessment.readiness
        ):
            conflicting_evidence.append(
                f"Persisted discovery readiness '{asset.readiness.value}' conflicts with fresh "
                f"Crypto Engine evaluation '{assessment.readiness.value}'."
            )
            base_score = max(base_score, policy.missing_evidence_policy.unknown_crypto_floor_score)
            evidence_status = "conflicting"

        score = _clamp(base_score)
        factor = HndlRiskFactor(
            factor_key="quantum_primitive_exposure",
            dimension=HndlDimensionName.CRYPTOGRAPHIC_QUANTUM_VULNERABILITY,
            label=f"Primitive Vulnerability ({assessment.normalized_algorithm})",
            raw_score=score,
            weight=1.0,
            weighted_contribution=score,
            evidence_status=evidence_status,
            explanation=rationale[:1024],
            evidence_refs=tuple(dict.fromkeys(evidence_refs)),
        )
        return score, [factor]

    def _evaluate_hndl_data_exposure(
        self,
        *,
        asset: DiscoveredAsset,
        assessment: AlgorithmAssessmentResult,
        exposure_category: HndlExposureCategory,
        linked_kem: tuple[QuantumReadinessStatus, CryptographicMode, str] | None,
        ctx: AssetBusinessContextInput,
        policy: HndlRiskPolicyConfig,
        missing_evidence: list[str],
        conflicting_evidence: list[str],
        assumptions: list[str],
        evidence_refs: list[str],
    ) -> tuple[HndlConfidentialityEvaluation, float, list[HndlRiskFactor]]:
        rules = policy.confidentiality_rules
        missing_policy = policy.missing_evidence_policy
        local_missing: list[str] = []
        local_conflicts: list[str] = []

        sensitivity_score = rules.data_sensitivity_scores[ctx.data_sensitivity]
        if ctx.data_sensitivity == DataSensitivityTier.UNKNOWN:
            local_missing.append("Organizational data sensitivity tier was not supplied.")
            assumptions.append(
                "Applied policy unknown-sensitivity baseline score "
                f"({sensitivity_score}) pending data classification."
            )

        expected_migration = (
            ctx.expected_migration_years
            if ctx.expected_migration_years is not None
            else rules.default_expected_migration_years
        )
        if ctx.expected_migration_years is None:
            assumptions.append(
                "Used policy baseline expected migration horizon "
                f"({rules.default_expected_migration_years} years)."
            )

        # Evaluate confidentiality lifetime cleanly without inventing numbers when absent.
        lifetime_score: float
        lifetime_status: Any = (
            "observed" if ctx.confidentiality_lifetime_years is not None else "missing"
        )
        if ctx.confidentiality_lifetime_years is None:
            lifetime_score = missing_policy.unknown_lifetime_floor_score
            local_missing.append("Data confidentiality lifetime (years) was not supplied.")
            assumptions.append(
                "Applied policy unknown-lifetime floor score without fabricating retention years."
            )
            long_lived: bool | None = None
        else:
            years = ctx.confidentiality_lifetime_years
            long_lived = years >= expected_migration
            if years >= rules.high_lifetime_years_threshold:
                lifetime_score = 95.0
            elif years >= expected_migration:
                lifetime_score = 75.0
            elif years >= rules.medium_lifetime_years_threshold:
                lifetime_score = 50.0
            elif years > 0.0:
                lifetime_score = 25.0
            else:
                lifetime_score = 10.0

        if (
            ctx.data_sensitivity == DataSensitivityTier.PUBLIC
            and ctx.confidentiality_lifetime_years is not None
            and ctx.confidentiality_lifetime_years >= rules.high_lifetime_years_threshold
        ):
            local_conflicts.append(
                "Conflicting business context: data_sensitivity='public' paired with "
                f"confidentiality_lifetime_years={ctx.confidentiality_lifetime_years}."
            )

        # Determine whether confidentiality relies on quantum-vulnerable public-key cryptography.
        relies_on_vuln_pkc: bool | None
        if exposure_category == HndlExposureCategory.KEY_ESTABLISHMENT_CONFIDENTIALITY:
            if assessment.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE:
                relies_on_vuln_pkc = True
                crypto_conf_multiplier = 1.0
                if ctx.workload_depends_on_vulnerable_kem is False:
                    local_conflicts.append(
                        f"Workload context denies vulnerable KEM dependency, but discovered "
                        f"'{asset.normalized_algorithm}' is quantum-vulnerable key establishment."
                    )
            elif assessment.readiness == QuantumReadinessStatus.HYBRID:
                relies_on_vuln_pkc = False
                crypto_conf_multiplier = 0.35
            elif assessment.readiness == QuantumReadinessStatus.QUANTUM_SAFE:
                relies_on_vuln_pkc = False
                crypto_conf_multiplier = 0.15
            else:
                relies_on_vuln_pkc = None
                crypto_conf_multiplier = 0.80
        elif exposure_category == HndlExposureCategory.SYMMETRIC_ENCRYPTION_CHAIN:
            if linked_kem is None:
                relies_on_vuln_pkc = None
                crypto_conf_multiplier = 0.85
            elif linked_kem[0] == QuantumReadinessStatus.QUANTUM_VULNERABLE:
                relies_on_vuln_pkc = True
                crypto_conf_multiplier = 1.0
            elif linked_kem[0] == QuantumReadinessStatus.HYBRID:
                relies_on_vuln_pkc = False
                crypto_conf_multiplier = 0.35
            else:
                relies_on_vuln_pkc = False
                crypto_conf_multiplier = 0.15
        elif exposure_category == HndlExposureCategory.DIGITAL_SIGNATURE_PKI:
            # Certificates/signatures primarily govern authentication/integrity & PKI migration,
            # not passive ciphertext harvesting.
            relies_on_vuln_pkc = (
                True
                if assessment.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
                else False
                if assessment.readiness
                in {QuantumReadinessStatus.QUANTUM_SAFE, QuantumReadinessStatus.HYBRID}
                else None
            )
            long_lived = False
            crypto_conf_multiplier = (
                0.45 if assessment.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE else 0.20
            )
        elif exposure_category == HndlExposureCategory.CRYPTOGRAPHIC_LIBRARY_DEPENDENCY:
            relies_on_vuln_pkc = None
            crypto_conf_multiplier = 0.55
            assumptions.append(
                "Package manifest presence identifies cryptographic capability only, not confirmed "
                "ciphertext key-exchange usage."
            )
        else:
            relies_on_vuln_pkc = None
            crypto_conf_multiplier = 0.80

        combined_raw = (0.45 * sensitivity_score) + (0.55 * lifetime_score)
        hndl_exposure_score = _clamp(combined_raw * crypto_conf_multiplier)

        if exposure_category == HndlExposureCategory.DIGITAL_SIGNATURE_PKI:
            status_val: Any = "conflicting" if local_conflicts else "non_confidentiality"
            explanation = (
                "; ".join(local_conflicts)
                if local_conflicts
                else (
                    "Digital signature/certificate asset does not directly encrypt bulk payloads "
                    "for passive harvesting, though PKI PQC migration remains required for trust "
                    "integrity."
                )
            )
        elif local_conflicts or conflicting_evidence:
            all_conflicts = [*conflicting_evidence, *local_conflicts]
            status_val = "conflicting"
            hndl_exposure_score = max(
                hndl_exposure_score, missing_policy.unknown_lifetime_floor_score
            )
            explanation = "; ".join(dict.fromkeys(all_conflicts))
        elif relies_on_vuln_pkc is True and (long_lived is True):
            status_val = "exposed"
            hndl_exposure_score = max(hndl_exposure_score, _clamp(combined_raw * 0.9))
            explanation = (
                f"Captured ciphertext relies on quantum-vulnerable PKC and has confidentiality "
                f"lifetime ({ctx.confidentiality_lifetime_years}y) >= expected migration horizon "
                f"({expected_migration}y)."
            )
        elif relies_on_vuln_pkc is None or long_lived is None:
            status_val = "indeterminate"
            hndl_exposure_score = max(
                hndl_exposure_score,
                missing_policy.unknown_lifetime_floor_score * crypto_conf_multiplier,
            )
            explanation = (
                "HNDL confidentiality exposure is indeterminate due to missing lifetime, "
                "sensitivity, or key-establishment chain evidence."
            )
        elif relies_on_vuln_pkc is False:
            status_val = "mitigated"
            explanation = (
                "Observed key establishment uses post-quantum or hybrid protection, reducing "
                "passive harvest-now decrypt-later ciphertext exposure."
            )
        else:
            status_val = (
                "exposed" if hndl_exposure_score >= policy.thresholds.medium_min else "mitigated"
            )
            explanation = (
                f"Confidentiality lifetime ({ctx.confidentiality_lifetime_years}y) is below "
                f"migration horizon ({expected_migration}y), though quantum-vulnerable PKC remains "
                "active."
            )

        missing_evidence.extend(local_missing)
        conflicting_evidence.extend(local_conflicts)

        evaluation = HndlConfidentialityEvaluation(
            data_sensitivity=ctx.data_sensitivity,
            confidentiality_lifetime_years=ctx.confidentiality_lifetime_years,
            expected_migration_years=expected_migration,
            protection_relies_on_quantum_vulnerable_pkc=relies_on_vuln_pkc,
            long_lived_hndl_exposure=long_lived,
            status=status_val,
            conflicts=tuple(local_conflicts),
            missing_evidence=tuple(local_missing),
            explanation=explanation[:1024],
        )

        factors = [
            HndlRiskFactor(
                factor_key="data_sensitivity_tier",
                dimension=HndlDimensionName.HNDL_DATA_EXPOSURE,
                label=f"Data Sensitivity ({ctx.data_sensitivity.value})",
                raw_score=sensitivity_score,
                weight=0.45,
                weighted_contribution=_clamp(0.45 * sensitivity_score),
                evidence_status="missing"
                if ctx.data_sensitivity == DataSensitivityTier.UNKNOWN
                else "observed",
                explanation=f"Policy sensitivity score for '{ctx.data_sensitivity.value}'.",
                evidence_refs=tuple(dict.fromkeys(evidence_refs)),
            ),
            HndlRiskFactor(
                factor_key="confidentiality_lifetime_horizon",
                dimension=HndlDimensionName.HNDL_DATA_EXPOSURE,
                label="Confidentiality Lifetime vs. Migration Horizon",
                raw_score=lifetime_score,
                weight=0.55,
                weighted_contribution=_clamp(0.55 * lifetime_score),
                evidence_status="conflicting" if local_conflicts else lifetime_status,
                explanation=explanation[:1024],
                evidence_refs=tuple(dict.fromkeys(evidence_refs)),
            ),
        ]
        return evaluation, _clamp(hndl_exposure_score), factors

    def _evaluate_business_impact(
        self,
        *,
        ctx: AssetBusinessContextInput,
        policy: HndlRiskPolicyConfig,
        missing_evidence: list[str],
        assumptions: list[str],
        evidence_refs: list[str],
    ) -> tuple[float, list[HndlRiskFactor]]:
        rules = policy.criticality_rules
        crit_score = rules.criticality_scores[ctx.asset_criticality]
        exp_score = rules.exposure_scores[ctx.external_exposure]

        if ctx.asset_criticality == AssetCriticalityTier.UNKNOWN:
            missing_evidence.append("Asset business criticality tier was not supplied.")
            assumptions.append(f"Applied policy baseline criticality score ({crit_score}).")
        if ctx.external_exposure == ExternalExposureLevel.UNKNOWN:
            missing_evidence.append("Asset external network exposure level was not supplied.")
            assumptions.append(f"Applied policy baseline external exposure score ({exp_score}).")

        impact_score = _clamp(
            (rules.criticality_weight * crit_score) + (rules.exposure_weight * exp_score)
        )
        factors = [
            HndlRiskFactor(
                factor_key="asset_business_criticality",
                dimension=HndlDimensionName.BUSINESS_IMPACT,
                label=f"Asset Criticality ({ctx.asset_criticality.value})",
                raw_score=crit_score,
                weight=rules.criticality_weight,
                weighted_contribution=_clamp(rules.criticality_weight * crit_score),
                evidence_status="missing"
                if ctx.asset_criticality == AssetCriticalityTier.UNKNOWN
                else "observed",
                explanation=(
                    f"Policy business criticality score for '{ctx.asset_criticality.value}'."
                ),
                evidence_refs=tuple(dict.fromkeys(evidence_refs)),
            ),
            HndlRiskFactor(
                factor_key="external_harvest_exposure",
                dimension=HndlDimensionName.BUSINESS_IMPACT,
                label=f"External Exposure ({ctx.external_exposure.value})",
                raw_score=exp_score,
                weight=rules.exposure_weight,
                weighted_contribution=_clamp(rules.exposure_weight * exp_score),
                evidence_status="missing"
                if ctx.external_exposure == ExternalExposureLevel.UNKNOWN
                else "observed",
                explanation=(
                    f"Policy operational harvesting exposure score for "
                    f"'{ctx.external_exposure.value}'."
                ),
                evidence_refs=tuple(dict.fromkeys(evidence_refs)),
            ),
        ]
        return impact_score, factors

    def _evaluate_migration_urgency(
        self,
        *,
        quantum_vuln_score: float,
        hndl_exposure_score: float,
        business_impact_score: float,
        ctx: AssetBusinessContextInput,
        policy: HndlRiskPolicyConfig,
        missing_evidence: list[str],
        conflicting_evidence: list[str],
        evidence_refs: list[str],
    ) -> tuple[float, list[HndlRiskFactor]]:
        weights = policy.weights
        base_urgency = (
            (weights.cryptographic_quantum_vulnerability * quantum_vuln_score)
            + (weights.hndl_data_exposure * hndl_exposure_score)
            + (weights.business_impact * business_impact_score)
        )
        constraint_bonus = min(15.0, float(len(ctx.migration_constraints)) * 5.0)
        urgency = _clamp(base_urgency + constraint_bonus)

        if missing_evidence or conflicting_evidence:
            urgency = max(urgency, policy.thresholds.medium_min)

        factors = [
            HndlRiskFactor(
                factor_key="weighted_hndl_prioritization",
                dimension=HndlDimensionName.MIGRATION_URGENCY,
                label="Policy-Weighted Urgency & Dependency Constraints",
                raw_score=urgency,
                weight=1.0,
                weighted_contribution=urgency,
                evidence_status="conflicting"
                if conflicting_evidence
                else ("missing" if missing_evidence else "observed"),
                explanation=(
                    f"Computed as {weights.cryptographic_quantum_vulnerability}*quantum_vuln + "
                    f"{weights.hndl_data_exposure}*hndl_exposure + "
                    f"{weights.business_impact}*business_impact + "
                    f"{constraint_bonus} constraint adjustment."
                ),
                evidence_refs=tuple(dict.fromkeys(evidence_refs)),
            )
        ]
        return urgency, factors

    def _evaluate_confidence(
        self,
        *,
        asset: DiscoveredAsset,
        assessment: AlgorithmAssessmentResult,
        exposure_category: HndlExposureCategory,
        ctx: AssetBusinessContextInput,
        policy: HndlRiskPolicyConfig,
        missing_evidence: list[str],
        conflicting_evidence: list[str],
        evidence_refs: list[str],
    ) -> tuple[float, list[HndlRiskFactor]]:
        missing_policy = policy.missing_evidence_policy
        score = 100.0
        notes: list[str] = []

        if asset.is_inferred:
            score -= missing_policy.inferred_confidence_penalty
            notes.append(
                f"Inferred observation ({asset.inference_basis}) reduced confidence by "
                f"{missing_policy.inferred_confidence_penalty}."
            )
        if (
            assessment.readiness == QuantumReadinessStatus.UNKNOWN
            or exposure_category == HndlExposureCategory.UNKNOWN_EXPOSURE
        ):
            score -= missing_policy.missing_context_confidence_penalty
            notes.append("Incomplete or unknown cryptographic metadata reduced confidence.")

        context_gaps = sum(
            1
            for flag in (
                ctx.data_sensitivity == DataSensitivityTier.UNKNOWN,
                ctx.confidentiality_lifetime_years is None,
                ctx.asset_criticality == AssetCriticalityTier.UNKNOWN,
                ctx.external_exposure == ExternalExposureLevel.UNKNOWN,
            )
            if flag
        )
        if context_gaps > 0:
            penalty = min(
                40.0,
                float(context_gaps) * (missing_policy.missing_context_confidence_penalty * 0.4),
            )
            score -= penalty
            notes.append(f"{context_gaps} missing business/lifetime field(s) reduced confidence.")

        if conflicting_evidence:
            score -= missing_policy.conflict_confidence_penalty
            notes.append(f"{len(conflicting_evidence)} evidence conflict(s) reduced confidence.")

        final_conf = _clamp(score)
        factor = HndlRiskFactor(
            factor_key="evidence_completeness_and_provenance",
            dimension=HndlDimensionName.ASSESSMENT_CONFIDENCE,
            label="Evidence Completeness & Provenance Confidence",
            raw_score=final_conf,
            weight=1.0,
            weighted_contribution=final_conf,
            evidence_status="conflicting"
            if conflicting_evidence
            else (
                "missing" if missing_evidence else ("inferred" if asset.is_inferred else "observed")
            ),
            explanation=(
                " ".join(notes) or "All required cryptographic and business inputs observed."
            )[:1024],
            evidence_refs=tuple(dict.fromkeys(evidence_refs)),
        )
        return final_conf, [factor]

    def _build_recommendations(
        self,
        *,
        asset: DiscoveredAsset,
        assessment: AlgorithmAssessmentResult,
        exposure_category: HndlExposureCategory,
        confidentiality_eval: HndlConfidentialityEvaluation,
        ctx: AssetBusinessContextInput,
        overall_severity: RiskSeverity,
        missing_evidence: list[str],
        conflicting_evidence: list[str],
        evidence_refs: list[str],
    ) -> tuple[tuple[HndlRecommendation, ...], tuple[StandardsReference, ...]]:
        recs: list[HndlRecommendation] = []
        std_ids: list[str] = ["NIST-IR-8547"]
        refs_tuple = tuple(dict.fromkeys(evidence_refs))

        if exposure_category == HndlExposureCategory.KEY_ESTABLISHMENT_CONFIDENTIALITY:
            if assessment.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE:
                std_ids.append("NIST-FIPS-203")
                replacement = assessment.recommended_replacement or "X25519MLKEM768 / ML-KEM-768"
                recs.append(
                    HndlRecommendation(
                        category=HndlRecommendationCategory.PRIORITIZE_KEY_ESTABLISHMENT_MIGRATION,
                        priority=overall_severity,
                        title="Migrate quantum-vulnerable key establishment to ML-KEM or hybrid",
                        rationale=(
                            f"Asset relies on '{assessment.normalized_algorithm}' for key "
                            f"establishment/agreement; evaluate transition toward {replacement} "
                            "and enforce anti-downgrade controls. Replacing asymmetric primitives "
                            "alone does not make the system quantum-safe without KDF/AEAD & PKI."
                        ),
                        evidence_refs=refs_tuple,
                        standards_refs=("NIST-FIPS-203", "NIST-IR-8547"),
                    )
                )
            elif assessment.readiness == QuantumReadinessStatus.HYBRID:
                std_ids.append("NIST-FIPS-203")
                recs.append(
                    HndlRecommendation(
                        category=HndlRecommendationCategory.MAINTAIN_HYBRID_ANTI_DOWNGRADE_CONTROLS,
                        priority=RiskSeverity.LOW,
                        title="Verify anti-downgrade policy for hybrid key exchange",
                        rationale=(
                            f"Observed hybrid mechanism '{assessment.normalized_algorithm}' "
                            "mitigates passive HNDL harvesting when fallback to classical groups "
                            "is blocked or audited."
                        ),
                        evidence_refs=refs_tuple,
                        standards_refs=("NIST-FIPS-203", "NIST-IR-8547"),
                    )
                )

        if exposure_category == HndlExposureCategory.SYMMETRIC_ENCRYPTION_CHAIN:
            std_ids.extend(["NIST-FIPS-197", "NIST-FIPS-203"])
            if confidentiality_eval.protection_relies_on_quantum_vulnerable_pkc is True:
                recs.append(
                    HndlRecommendation(
                        category=HndlRecommendationCategory.PRIORITIZE_KEY_ESTABLISHMENT_MIGRATION,
                        priority=overall_severity,
                        title="Eliminate quantum-vulnerable key wrapping on symmetric cipher",
                        rationale=(
                            f"Symmetric cipher '{assessment.normalized_algorithm}' protects data "
                            "whose keys depend on quantum-vulnerable public-key establishment; "
                            "AES-256 alone does not prevent HNDL compromise of encapsulated keys."
                        ),
                        evidence_refs=refs_tuple,
                        standards_refs=("NIST-FIPS-197", "NIST-FIPS-203", "NIST-IR-8547"),
                    )
                )
            elif confidentiality_eval.protection_relies_on_quantum_vulnerable_pkc is None:
                recs.append(
                    HndlRecommendation(
                        category=HndlRecommendationCategory.INVESTIGATE_UNKNOWN_CRYPTO_ASSET,
                        priority=RiskSeverity.MEDIUM,
                        title="Verify key-establishment chain protecting symmetric cipher",
                        rationale=(
                            f"Symmetric cipher '{assessment.normalized_algorithm}' lacks linked "
                            "key-establishment provenance; verify keys use FIPS 203 ML-KEM/hybrid."
                        ),
                        evidence_refs=refs_tuple,
                        standards_refs=("NIST-FIPS-197", "NIST-FIPS-203"),
                    )
                )

        if (
            confidentiality_eval.status != "non_confidentiality"
            and confidentiality_eval.long_lived_hndl_exposure is True
            and confidentiality_eval.protection_relies_on_quantum_vulnerable_pkc is True
        ):
            std_ids.append("NIST-FIPS-203")
            recs.append(
                HndlRecommendation(
                    category=HndlRecommendationCategory.REVIEW_LONG_LIVED_ENCRYPTED_DATA,
                    priority=_max_severity(overall_severity, RiskSeverity.HIGH),
                    title="Review and prioritize long-lived sensitive encrypted data exposure",
                    rationale=(
                        "Confidentiality lifetime exceeds expected migration horizon while "
                        "quantum-vulnerable key establishment remains in use."
                    ),
                    evidence_refs=refs_tuple,
                    standards_refs=("NIST-FIPS-203", "NIST-IR-8547"),
                )
            )

        if exposure_category == HndlExposureCategory.DIGITAL_SIGNATURE_PKI and (
            assessment.readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
        ):
            std_ids.extend(["NIST-FIPS-204", "NIST-FIPS-205"])
            recs.append(
                HndlRecommendation(
                    category=HndlRecommendationCategory.PLAN_PQC_SIGNATURE_PKI_MIGRATION,
                    priority=overall_severity,
                    title="Plan PQC signature and certificate chain migration (ML-DSA / SLH-DSA)",
                    rationale=(
                        f"Signature/certificate asset '{assessment.normalized_algorithm}' relies "
                        "on quantum-vulnerable authentication; plan CA, HSM, and client "
                        "transition to FIPS 204 ML-DSA (or FIPS 205 SLH-DSA for root anchors)."
                    ),
                    evidence_refs=refs_tuple,
                    standards_refs=("NIST-FIPS-204", "NIST-FIPS-205", "NIST-IR-8547"),
                )
            )

        if (
            assessment.readiness == QuantumReadinessStatus.UNKNOWN
            or exposure_category == HndlExposureCategory.UNKNOWN_EXPOSURE
            or conflicting_evidence
        ):
            recs.append(
                HndlRecommendation(
                    category=HndlRecommendationCategory.INVESTIGATE_UNKNOWN_CRYPTO_ASSET,
                    priority=_max_severity(overall_severity, RiskSeverity.MEDIUM),
                    title="Resolve unknown or conflicting cryptographic asset evidence",
                    rationale=(
                        f"Asset '{asset.raw_algorithm_name}' could not be verified conclusively; "
                        "collect canonical parameter set, OID, and full cryptographic chain data."
                    ),
                    evidence_refs=refs_tuple,
                    standards_refs=("NIST-IR-8547",),
                )
            )

        if confidentiality_eval.missing_evidence:
            recs.append(
                HndlRecommendation(
                    category=HndlRecommendationCategory.OBTAIN_CONFIDENTIALITY_LIFETIME_EVIDENCE,
                    priority=RiskSeverity.MEDIUM,
                    title="Collect confidentiality lifetime and sensitivity metadata",
                    rationale="; ".join(confidentiality_eval.missing_evidence)[:1024],
                    evidence_refs=refs_tuple,
                    standards_refs=("NIST-IR-8547",),
                )
            )

        if ctx.migration_constraints or (
            exposure_category == HndlExposureCategory.CRYPTOGRAPHIC_LIBRARY_DEPENDENCY
        ):
            recs.append(
                HndlRecommendation(
                    category=HndlRecommendationCategory.REVIEW_MIGRATION_DEPENDENCY_CONSTRAINTS,
                    priority=RiskSeverity.MEDIUM,
                    title="Assess library and dependency constraints blocking PQC transition",
                    rationale=(
                        "Confirmed migration constraints or inferred dependency library usage "
                        "require Phase 5 migration planning and provider capability verification."
                    ),
                    evidence_refs=refs_tuple,
                    standards_refs=("NIST-IR-8547",),
                    is_blocking_dependency=bool(ctx.migration_constraints),
                )
            )

        return tuple(recs), get_standards_references(*std_ids)
