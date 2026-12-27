"""Versioned, tenant-configurable HNDL risk assessment policies."""

from __future__ import annotations

import math
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.errors import ValidationDomainError
from app.core.sanitization import ensure_finite_float, validate_identifier
from app.domain.types import RiskSeverity
from app.modules.risk_engine.contracts import (
    AssetCriticalityTier,
    DataSensitivityTier,
    ExternalExposureLevel,
)

CURRENT_HNDL_METHODOLOGY_VERSION = "hndl-risk-v1.0.0"


class SeverityThresholds(BaseModel):
    """Strict monotonic score cutoffs (0..100) mapping scores to RiskSeverity."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    critical_min: float = Field(default=80.0, gt=0.0, le=100.0)
    high_min: float = Field(default=60.0, gt=0.0, le=100.0)
    medium_min: float = Field(default=35.0, gt=0.0, le=100.0)
    low_min: float = Field(default=15.0, ge=1.0, le=100.0)

    @field_validator("critical_min", "high_min", "medium_min", "low_min")
    @classmethod
    def _validate_finite(cls, value: float) -> float:
        try:
            return ensure_finite_float(value, field_label="severity_threshold")
        except ValidationDomainError as exc:
            raise ValueError(exc.message) from exc

    @model_validator(mode="after")
    def _validate_monotonic(self) -> SeverityThresholds:
        if not (self.critical_min > self.high_min > self.medium_min > self.low_min):
            raise ValueError(
                "Severity thresholds must satisfy critical_min > high_min > medium_min > low_min."
            )
        return self

    def classify(self, score: float) -> RiskSeverity:
        """Map a bounded 0..100 score onto RiskSeverity."""
        if score >= self.critical_min:
            return RiskSeverity.CRITICAL
        if score >= self.high_min:
            return RiskSeverity.HIGH
        if score >= self.medium_min:
            return RiskSeverity.MEDIUM
        if score >= self.low_min:
            return RiskSeverity.LOW
        return RiskSeverity.INFO


class HndlDimensionWeights(BaseModel):
    """Explicit normalized weights used to compute Migration Urgency ranking (never opaque risk)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    cryptographic_quantum_vulnerability: float = Field(default=0.40, gt=0.0, le=1.0)
    hndl_data_exposure: float = Field(default=0.35, gt=0.0, le=1.0)
    business_impact: float = Field(default=0.25, gt=0.0, le=1.0)

    @field_validator(
        "cryptographic_quantum_vulnerability",
        "hndl_data_exposure",
        "business_impact",
    )
    @classmethod
    def _validate_finite_weight(cls, value: float) -> float:
        try:
            return ensure_finite_float(value, field_label="dimension_weight")
        except ValidationDomainError as exc:
            raise ValueError(exc.message) from exc

    @model_validator(mode="after")
    def _validate_unit_sum(self) -> HndlDimensionWeights:
        total = (
            self.cryptographic_quantum_vulnerability
            + self.hndl_data_exposure
            + self.business_impact
        )
        if not math.isclose(total, 1.0, rel_tol=0.0, abs_tol=1e-4):
            raise ValueError("HNDL dimension weights must sum to 1.0.")
        return self


class ConfidentialityLifetimeRules(BaseModel):
    """Organization-configurable data sensitivity and confidentiality-lifetime scoring rules."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    default_expected_migration_years: float = Field(
        default=5.0,
        ge=0.5,
        le=50.0,
        description=(
            "Policy-configured planning migration horizon in years; never treated as a quantum "
            "computer arrival prediction."
        ),
    )
    high_lifetime_years_threshold: float = Field(default=10.0, ge=1.0, le=100.0)
    medium_lifetime_years_threshold: float = Field(default=3.0, ge=0.5, le=50.0)
    nist_ir_8547_deprecation_year: int = Field(default=2030, ge=2025, le=2045)
    nist_ir_8547_disallowance_year: int = Field(default=2035, ge=2026, le=2050)
    require_lifetime_evidence_for_confidential_assets: bool = True

    data_sensitivity_scores: dict[DataSensitivityTier, float] = Field(
        default_factory=lambda: {
            DataSensitivityTier.PUBLIC: 10.0,
            DataSensitivityTier.INTERNAL: 35.0,
            DataSensitivityTier.CONFIDENTIAL: 65.0,
            DataSensitivityTier.RESTRICTED: 85.0,
            DataSensitivityTier.CRITICAL_REGULATED: 100.0,
            DataSensitivityTier.UNKNOWN: 60.0,
        }
    )

    @field_validator(
        "default_expected_migration_years",
        "high_lifetime_years_threshold",
        "medium_lifetime_years_threshold",
    )
    @classmethod
    def _validate_finite(cls, value: float) -> float:
        try:
            return ensure_finite_float(value, field_label="confidentiality_rule")
        except ValidationDomainError as exc:
            raise ValueError(exc.message) from exc

    @model_validator(mode="after")
    def _validate_rules(self) -> ConfidentialityLifetimeRules:
        if self.high_lifetime_years_threshold <= self.medium_lifetime_years_threshold:
            raise ValueError(
                "high_lifetime_years_threshold must exceed medium_lifetime_years_threshold."
            )
        if self.nist_ir_8547_disallowance_year < self.nist_ir_8547_deprecation_year:
            raise ValueError(
                "nist_ir_8547_disallowance_year must be >= nist_ir_8547_deprecation_year."
            )
        if set(self.data_sensitivity_scores.keys()) != set(DataSensitivityTier):
            raise ValueError("data_sensitivity_scores must define every DataSensitivityTier.")
        for tier, score in self.data_sensitivity_scores.items():
            try:
                ensure_finite_float(score, field_label=f"data_sensitivity_scores.{tier.value}")
            except ValidationDomainError as exc:
                raise ValueError(exc.message) from exc
            if score < 0.0 or score > 100.0:
                raise ValueError(f"Score for tier '{tier.value}' must be between 0 and 100.")
        return self


class AssetCriticalityRules(BaseModel):
    """Configurable business criticality and network exposure scoring tables."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    criticality_scores: dict[AssetCriticalityTier, float] = Field(
        default_factory=lambda: {
            AssetCriticalityTier.LOW: 20.0,
            AssetCriticalityTier.MEDIUM: 45.0,
            AssetCriticalityTier.HIGH: 75.0,
            AssetCriticalityTier.CRITICAL: 100.0,
            AssetCriticalityTier.UNKNOWN: 55.0,
        }
    )
    exposure_scores: dict[ExternalExposureLevel, float] = Field(
        default_factory=lambda: {
            ExternalExposureLevel.INTERNAL_ISOLATED: 20.0,
            ExternalExposureLevel.INTERNAL_SEGMENTED: 45.0,
            ExternalExposureLevel.PARTNER_EXPOSED: 75.0,
            ExternalExposureLevel.PUBLIC_INTERNET: 100.0,
            ExternalExposureLevel.UNKNOWN: 55.0,
        }
    )
    criticality_weight: float = Field(default=0.60, gt=0.0, le=1.0)
    exposure_weight: float = Field(default=0.40, gt=0.0, le=1.0)

    @model_validator(mode="after")
    def _validate_mappings(self) -> AssetCriticalityRules:
        if not math.isclose(
            self.criticality_weight + self.exposure_weight, 1.0, rel_tol=0.0, abs_tol=1e-4
        ):
            raise ValueError("criticality_weight + exposure_weight must sum to 1.0.")
        if set(self.criticality_scores.keys()) != set(AssetCriticalityTier):
            raise ValueError("criticality_scores must define every AssetCriticalityTier.")
        if set(self.exposure_scores.keys()) != set(ExternalExposureLevel):
            raise ValueError("exposure_scores must define every ExternalExposureLevel.")
        for label, mapping in (
            ("criticality_scores", self.criticality_scores),
            ("exposure_scores", self.exposure_scores),
        ):
            for key, score in mapping.items():
                try:
                    ensure_finite_float(score, field_label=f"{label}.{key.value}")
                except ValidationDomainError as exc:
                    raise ValueError(exc.message) from exc
                if score < 0.0 or score > 100.0:
                    raise ValueError(f"{label}.{key.value} score must be between 0 and 100.")
        return self


class MissingEvidencePolicy(BaseModel):
    """Fail-closed rules ensuring UNKNOWN or missing evidence never collapses to safe/low."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    unknown_crypto_floor_score: float = Field(default=65.0, ge=35.0, le=100.0)
    unknown_lifetime_floor_score: float = Field(default=55.0, ge=35.0, le=100.0)
    symmetric_unverified_kem_floor_score: float = Field(default=60.0, ge=35.0, le=100.0)
    inferred_confidence_penalty: float = Field(default=20.0, ge=5.0, le=60.0)
    missing_context_confidence_penalty: float = Field(default=25.0, ge=5.0, le=60.0)
    conflict_confidence_penalty: float = Field(default=25.0, ge=5.0, le=60.0)
    allow_unknown_as_low_risk: Literal[False] = False

    @field_validator(
        "unknown_crypto_floor_score",
        "unknown_lifetime_floor_score",
        "symmetric_unverified_kem_floor_score",
        "inferred_confidence_penalty",
        "missing_context_confidence_penalty",
        "conflict_confidence_penalty",
    )
    @classmethod
    def _validate_finite(cls, value: float) -> float:
        try:
            return ensure_finite_float(value, field_label="missing_evidence_policy")
        except ValidationDomainError as exc:
            raise ValueError(exc.message) from exc


class HndlRiskPolicyConfig(BaseModel):
    """Versioned organizational policy governing deterministic HNDL risk assessment.

    This baseline encodes NIST transition guidance and organizational scoring parameters;
    it is a documented organizational baseline methodology and does not claim mathematical
    quantum-break probabilities or universal ground-truth risk.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    policy_name: str = Field(default="qshield-hndl-baseline", min_length=1, max_length=128)
    policy_version: str = Field(default="1.0.0", min_length=1, max_length=64)
    methodology_version: str = Field(
        default=CURRENT_HNDL_METHODOLOGY_VERSION,
        min_length=1,
        max_length=64,
    )
    baseline_disclaimer: str = Field(
        default=(
            "Baseline organizational HNDL methodology grounded in NIST FIPS 203/204/205 and "
            "NIST IR 8547 transition guidance; does not assert quantum computer arrival dates "
            "or probabilistic break forecasts."
        ),
        min_length=1,
        max_length=512,
    )
    weights: HndlDimensionWeights = Field(default_factory=HndlDimensionWeights)
    thresholds: SeverityThresholds = Field(default_factory=SeverityThresholds)
    confidentiality_rules: ConfidentialityLifetimeRules = Field(
        default_factory=ConfidentialityLifetimeRules
    )
    criticality_rules: AssetCriticalityRules = Field(default_factory=AssetCriticalityRules)
    missing_evidence_policy: MissingEvidencePolicy = Field(default_factory=MissingEvidencePolicy)

    @field_validator("policy_name", "policy_version", "methodology_version", "baseline_disclaimer")
    @classmethod
    def _validate_clean_strings(cls, value: str, info: Any) -> str:
        max_len = 512 if info.field_name == "baseline_disclaimer" else 128
        try:
            return validate_identifier(value, field_name=str(info.field_name), max_length=max_len)
        except ValidationDomainError as exc:
            raise ValueError(exc.message) from exc


DEFAULT_HNDL_BASELINE_POLICY = HndlRiskPolicyConfig()
