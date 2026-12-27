"""Declarative Crypto Agility policy, lifecycle rules, and provider capability framework."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.errors import ValidationDomainError
from app.core.sanitization import validate_identifier, validate_optional_identifier
from app.domain.types import CryptographicMode, PrimitiveRole, QuantumReadinessStatus, RiskSeverity
from app.modules.migration_engine.contracts import (
    MAX_AGILITY_RULES,
    MAX_PROVIDER_CAPABILITIES,
    AlgorithmLifecycleState,
    MigrationStage,
)

CURRENT_MIGRATION_METHODOLOGY_VERSION = "pqc-migration-v1.0.0"

DEFAULT_MIGRATION_STAGE_SEQUENCE: tuple[MigrationStage, ...] = (
    MigrationStage.DISCOVERY_VALIDATION,
    MigrationStage.INVENTORY_AND_CLASSIFICATION,
    MigrationStage.DEPENDENCY_ANALYSIS,
    MigrationStage.CRYPTO_AGILITY_PREPARATION,
    MigrationStage.HYBRID_TRANSITION,
    MigrationStage.PQC_MIGRATION,
    MigrationStage.INTEROPERABILITY_VALIDATION,
    MigrationStage.PRODUCTION_READINESS_REVIEW,
    MigrationStage.COMPLETED,
)


def _clean_text(value: str, *, field_name: str, max_length: int) -> str:
    try:
        return validate_identifier(value, field_name=field_name, max_length=max_length)
    except ValidationDomainError as exc:
        raise ValueError(exc.message) from exc


def _is_classical_vulnerable_target(alg_upper: str, role: PrimitiveRole) -> bool:
    if not alg_upper:
        return False
    if (
        alg_upper == "X25519"
        or alg_upper.startswith(
            (
                "RSA",
                "ECDSA",
                "ED25519",
                "ECDH",
                "DSA",
                "DH-",
                "MD5",
                "SHA-1",
                "SHA1",
                "3DES",
                "DES",
                "RC4",
            )
        )
        or alg_upper in {"DH", "DES"}
    ):
        return True
    return alg_upper == "AES-256-GCM" and role != PrimitiveRole.SYMMETRIC_AEAD


class AlgorithmAgilityRule(BaseModel):
    """Declarative crypto-agility lifecycle & replacement constraint for one algorithm family."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    algorithm_identifier: str = Field(min_length=1, max_length=128)
    primitive_role: PrimitiveRole
    lifecycle_state: AlgorithmLifecycleState
    minimum_key_size_bits: int | None = Field(default=None, ge=1, le=16384)
    target_algorithm: str | None = Field(default=None, min_length=1, max_length=128)
    target_parameter_set: str | None = Field(default=None, min_length=1, max_length=64)
    hybrid_bridge_algorithm: str | None = Field(default=None, min_length=1, max_length=128)
    requires_pqc_or_hybrid_kem: bool = False
    requires_anti_downgrade_controls: bool = False
    standards_ref_ids: tuple[str, ...] = ("NIST-IR-8547",)
    rationale: str = Field(min_length=1, max_length=512)

    @field_validator(
        "algorithm_identifier",
        "target_algorithm",
        "target_parameter_set",
        "hybrid_bridge_algorithm",
        "rationale",
    )
    @classmethod
    def _clean_fields(cls, value: str | None, info: Any) -> str | None:
        if value is None:
            return None
        max_len = 512 if info.field_name == "rationale" else 128
        return _clean_text(value, field_name=str(info.field_name), max_length=max_len)

    @model_validator(mode="after")
    def _enforce_pqc_primitive_boundaries(self) -> AlgorithmAgilityRule:
        ident_upper = self.algorithm_identifier.strip().upper()
        target_upper = (self.target_algorithm or "").strip().upper()
        bridge_upper = (self.hybrid_bridge_algorithm or "").strip().upper()

        if _is_classical_vulnerable_target(target_upper, self.primitive_role):
            raise ValueError(
                f"target_algorithm '{self.target_algorithm}' is a classical or weak primitive "
                "and cannot be configured as a PQC migration target."
            )
        if bridge_upper and _is_classical_vulnerable_target(bridge_upper, self.primitive_role):
            raise ValueError(
                f"hybrid_bridge_algorithm '{self.hybrid_bridge_algorithm}' cannot be a pure "
                "classical primitive."
            )
        if self.lifecycle_state == AlgorithmLifecycleState.APPROVED and (
            ident_upper == "X25519"
            or ident_upper.startswith(("RSA", "ECDSA", "ED25519", "ECDH", "DSA", "MD5", "SHA-1"))
        ):
            raise ValueError(
                f"Quantum-vulnerable classical algorithm '{self.algorithm_identifier}' cannot be "
                "marked 'approved' in a crypto-agility profile."
            )
        if target_upper.startswith("ML-KEM") and self.primitive_role in {
            PrimitiveRole.DIGITAL_SIGNATURE,
            PrimitiveRole.SYMMETRIC_AEAD,
            PrimitiveRole.HASH,
            PrimitiveRole.KDF,
        }:
            raise ValueError(
                "ML-KEM (FIPS 203) is restricted to key establishment and cannot target "
                f"role '{self.primitive_role.value}'."
            )
        if (target_upper.startswith("ML-DSA") or target_upper.startswith("SLH-DSA")) and (
            self.primitive_role
            in {
                PrimitiveRole.KEM,
                PrimitiveRole.KEY_AGREEMENT,
                PrimitiveRole.HYBRID_KEY_AGREEMENT,
                PrimitiveRole.SYMMETRIC_AEAD,
            }
        ):
            raise ValueError(
                "ML-DSA/SLH-DSA are digital signature algorithms and cannot target "
                f"role '{self.primitive_role.value}'."
            )
        return self


class ProviderCapabilityDeclaration(BaseModel):
    """Explicit organizational attestation of a cryptographic provider's verified capabilities.

    Kept strictly separate from algorithm classification; never triggers dynamic code loading
    or runtime execution of untrusted provider libraries.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    provider_name: str = Field(min_length=1, max_length=64)
    provider_version_prefix: str | None = Field(default=None, min_length=1, max_length=32)
    supported_algorithms: tuple[str, ...] = Field(default=(), max_length=64)
    supported_tls_named_groups: tuple[str, ...] = Field(default=(), max_length=64)
    supported_signature_schemes: tuple[str, ...] = Field(default=(), max_length=64)
    fips_validated: bool = False
    pqc_support_verified: bool = False
    evidence_source: str = Field(min_length=1, max_length=256)
    notes: str | None = Field(default=None, min_length=1, max_length=512)

    @field_validator("provider_name", "evidence_source")
    @classmethod
    def _clean_required(cls, value: str, info: Any) -> str:
        max_len = 256 if info.field_name == "evidence_source" else 64
        return _clean_text(value, field_name=str(info.field_name), max_length=max_len)

    @field_validator("provider_version_prefix", "notes")
    @classmethod
    def _clean_opt(cls, value: str | None, info: Any) -> str | None:
        max_len = 512 if info.field_name == "notes" else 32
        try:
            return validate_optional_identifier(
                value, field_name=str(info.field_name), max_length=max_len
            )
        except ValidationDomainError as exc:
            raise ValueError(exc.message) from exc


class CryptoAgilityProfileConfig(BaseModel):
    """Versioned crypto-agility capability and lifecycle policy profile."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    profile_name: str = Field(default="qshield-agility-baseline", min_length=1, max_length=128)
    profile_version: str = Field(default="1.0.0", min_length=1, max_length=64)
    minimum_symmetric_bits: int = Field(default=256, ge=128, le=512)
    minimum_rsa_transition_bits: int = Field(default=2048, ge=2048, le=8192)
    require_hybrid_before_pure_pqc_tls: bool = True
    require_anti_downgrade_controls: bool = True
    disallow_unverified_providers: bool = True
    algorithm_rules: tuple[AlgorithmAgilityRule, ...] = Field(
        default_factory=lambda: _default_agility_rules(),
        max_length=MAX_AGILITY_RULES,
    )
    provider_capabilities: tuple[ProviderCapabilityDeclaration, ...] = Field(
        default=(),
        max_length=MAX_PROVIDER_CAPABILITIES,
    )

    @field_validator("profile_name", "profile_version")
    @classmethod
    def _clean_profile_ids(cls, value: str, info: Any) -> str:
        max_len = 128 if info.field_name == "profile_name" else 64
        return _clean_text(value, field_name=str(info.field_name), max_length=max_len)


def _default_agility_rules() -> tuple[AlgorithmAgilityRule, ...]:
    return (
        AlgorithmAgilityRule(
            algorithm_identifier="X25519",
            primitive_role=PrimitiveRole.KEY_AGREEMENT,
            lifecycle_state=AlgorithmLifecycleState.DEPRECATED,
            target_algorithm="ML-KEM-768",
            target_parameter_set="ML-KEM-768",
            hybrid_bridge_algorithm="X25519MLKEM768",
            requires_anti_downgrade_controls=True,
            standards_ref_ids=("NIST-FIPS-203", "NIST-IR-8547"),
            rationale=(
                "Classical X25519 key agreement is quantum-vulnerable to HNDL interception; "
                "transition to X25519MLKEM768 hybrid or FIPS 203 ML-KEM-768."
            ),
        ),
        AlgorithmAgilityRule(
            algorithm_identifier="X25519MLKEM768",
            primitive_role=PrimitiveRole.HYBRID_KEY_AGREEMENT,
            lifecycle_state=AlgorithmLifecycleState.HYBRID_TRANSITION_ONLY,
            target_algorithm="ML-KEM-768",
            target_parameter_set="ML-KEM-768",
            hybrid_bridge_algorithm="X25519MLKEM768",
            requires_anti_downgrade_controls=True,
            standards_ref_ids=("NIST-FIPS-203", "NIST-IR-8547"),
            rationale=(
                "Approved hybrid key establishment combining X25519 and FIPS 203 ML-KEM-768; "
                "enforce anti-downgrade negotiation controls and plan eventual pure-PQC readiness."
            ),
        ),
        AlgorithmAgilityRule(
            algorithm_identifier="ML-KEM",
            primitive_role=PrimitiveRole.KEM,
            lifecycle_state=AlgorithmLifecycleState.APPROVED,
            target_algorithm="ML-KEM-768",
            target_parameter_set="ML-KEM-768",
            standards_ref_ids=("NIST-FIPS-203",),
            rationale="Approved FIPS 203 Module-Lattice Key-Encapsulation Mechanism.",
        ),
        AlgorithmAgilityRule(
            algorithm_identifier="RSA",
            primitive_role=PrimitiveRole.KEY_TRANSPORT,
            lifecycle_state=AlgorithmLifecycleState.DEPRECATED,
            target_algorithm="ML-KEM-768",
            target_parameter_set="ML-KEM-768",
            standards_ref_ids=("NIST-FIPS-203", "NIST-IR-8547"),
            rationale=(
                "Classical RSA key transport is quantum-vulnerable; migrate to FIPS 203 ML-KEM."
            ),
        ),
        AlgorithmAgilityRule(
            algorithm_identifier="RSA",
            primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
            lifecycle_state=AlgorithmLifecycleState.DEPRECATED,
            target_algorithm="ML-DSA-65",
            target_parameter_set="ML-DSA-65",
            standards_ref_ids=("NIST-FIPS-204", "NIST-FIPS-205", "NIST-IR-8547"),
            rationale=(
                "Classical RSA signatures are quantum-vulnerable; migrate to FIPS 204 ML-DSA "
                "(or FIPS 205 SLH-DSA for long-lived root CAs and firmware anchors)."
            ),
        ),
        AlgorithmAgilityRule(
            algorithm_identifier="ECDSA",
            primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
            lifecycle_state=AlgorithmLifecycleState.DEPRECATED,
            target_algorithm="ML-DSA-65",
            target_parameter_set="ML-DSA-65",
            standards_ref_ids=("NIST-FIPS-204", "NIST-FIPS-205", "NIST-IR-8547"),
            rationale=(
                "Classical ECDSA signatures are quantum-vulnerable; migrate to FIPS 204 ML-DSA "
                "(or FIPS 205 SLH-DSA for conservative root anchors)."
            ),
        ),
        AlgorithmAgilityRule(
            algorithm_identifier="ED25519",
            primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
            lifecycle_state=AlgorithmLifecycleState.DEPRECATED,
            target_algorithm="ML-DSA-65",
            target_parameter_set="ML-DSA-65",
            standards_ref_ids=("NIST-FIPS-204", "NIST-IR-8547"),
            rationale="Classical Ed25519 signatures are quantum-vulnerable; migrate to ML-DSA.",
        ),
        AlgorithmAgilityRule(
            algorithm_identifier="ML-DSA",
            primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
            lifecycle_state=AlgorithmLifecycleState.APPROVED,
            target_algorithm="ML-DSA-65",
            target_parameter_set="ML-DSA-65",
            standards_ref_ids=("NIST-FIPS-204",),
            rationale="Approved FIPS 204 Module-Lattice Digital Signature Standard.",
        ),
        AlgorithmAgilityRule(
            algorithm_identifier="SLH-DSA",
            primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
            lifecycle_state=AlgorithmLifecycleState.APPROVED,
            target_algorithm="SLH-DSA-SHA2-128s",
            target_parameter_set="SLH-DSA-SHA2-128s",
            standards_ref_ids=("NIST-FIPS-205",),
            rationale="Approved FIPS 205 Stateless Hash-Based Digital Signature Standard.",
        ),
        AlgorithmAgilityRule(
            algorithm_identifier="AES-256-GCM",
            primitive_role=PrimitiveRole.SYMMETRIC_AEAD,
            lifecycle_state=AlgorithmLifecycleState.APPROVED,
            minimum_key_size_bits=256,
            target_algorithm="AES-256-GCM",
            target_parameter_set="AES-256-GCM",
            requires_pqc_or_hybrid_kem=True,
            standards_ref_ids=("NIST-FIPS-197", "NIST-FIPS-203"),
            rationale=(
                "AES-256-GCM satisfies symmetric bulk AEAD strength only when symmetric keys "
                "are established or wrapped with PQC/hybrid key encapsulation."
            ),
        ),
    )


class MigrationPolicyConfig(BaseModel):
    """Versioned organizational policy governing PQC migration planning & roadmaps."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    policy_name: str = Field(default="qshield-pqc-migration-baseline", min_length=1, max_length=128)
    policy_version: str = Field(default="1.0.0", min_length=1, max_length=64)
    methodology_version: str = Field(
        default=CURRENT_MIGRATION_METHODOLOGY_VERSION, min_length=1, max_length=64
    )
    baseline_disclaimer: str = Field(
        default=(
            "Policy-driven PQC migration methodology aligned with NIST FIPS 203/204/205 and "
            "NIST IR 8547 transition guidance; does not assert fabricated completion dates, "
            "implementation costs, or unproven runtime provider support."
        ),
        min_length=1,
        max_length=512,
    )
    stage_sequence: tuple[MigrationStage, ...] = DEFAULT_MIGRATION_STAGE_SEQUENCE
    require_hndl_assessment: bool = False
    fail_closed_on_unknown: bool = True
    prefer_hybrid_for_tls_key_exchange: bool = True
    prefer_slh_dsa_for_root_anchors: bool = True
    severity_weights: dict[RiskSeverity, float] = Field(
        default_factory=lambda: {
            RiskSeverity.CRITICAL: 95.0,
            RiskSeverity.HIGH: 75.0,
            RiskSeverity.MEDIUM: 55.0,
            RiskSeverity.LOW: 25.0,
            RiskSeverity.INFO: 10.0,
        }
    )

    @field_validator("policy_name", "policy_version", "methodology_version", "baseline_disclaimer")
    @classmethod
    def _clean_strings(cls, value: str, info: Any) -> str:
        max_len = 512 if info.field_name == "baseline_disclaimer" else 128
        return _clean_text(value, field_name=str(info.field_name), max_length=max_len)

    @model_validator(mode="after")
    def _validate_policy(self) -> MigrationPolicyConfig:
        if not self.fail_closed_on_unknown:
            raise ValueError("fail_closed_on_unknown cannot be disabled in migration policy.")
        if len(set(self.stage_sequence)) != len(self.stage_sequence) or not self.stage_sequence:
            raise ValueError("stage_sequence must contain unique non-empty stages.")
        if set(self.severity_weights.keys()) != set(RiskSeverity):
            raise ValueError("severity_weights must define every RiskSeverity.")
        return self


DEFAULT_CRYPTO_AGILITY_PROFILE = CryptoAgilityProfileConfig()
DEFAULT_MIGRATION_POLICY = MigrationPolicyConfig()


class AgilityEvaluationResult(BaseModel):
    """Structured crypto-agility assessment outcome for one asset."""

    model_config = ConfigDict(frozen=True)

    lifecycle_state: AlgorithmLifecycleState
    matched_rule: AlgorithmAgilityRule | None = None
    provider_capability_verified: bool | None = None
    provider_match_note: str
    target_algorithm: str | None = None
    target_parameter_set: str | None = None
    recommended_hybrid_bridge: str | None = None
    agility_gap_notes: tuple[str, ...] = ()


class CryptoAgilityEvaluator:
    """Evaluates lifecycle state and declarative provider capabilities without fabrication."""

    def evaluate(
        self,
        *,
        normalized_algorithm: str,
        parameter_set: str | None,
        primitive_role: PrimitiveRole,
        cryptographic_mode: CryptographicMode,
        readiness: QuantumReadinessStatus,
        key_size_bits: int | None,
        provider_name: str | None,
        provider_version: str | None,
        source_location: str,
        is_root_ca_hint: bool,
        agility_profile: CryptoAgilityProfileConfig,
        policy: MigrationPolicyConfig,
        is_tls_key_exchange: bool = False,
        signature_scheme: str | None = None,
    ) -> AgilityEvaluationResult:
        """Resolve declarative lifecycle rule and provider capability verification status."""
        del signature_scheme
        rule = self._match_rule(
            normalized_algorithm=normalized_algorithm,
            parameter_set=parameter_set,
            primitive_role=primitive_role,
            rules=agility_profile.algorithm_rules,
        )

        lifecycle_state = (
            rule.lifecycle_state
            if rule is not None
            else (
                AlgorithmLifecycleState.APPROVED
                if readiness == QuantumReadinessStatus.QUANTUM_SAFE
                and cryptographic_mode == CryptographicMode.POST_QUANTUM
                else AlgorithmLifecycleState.HYBRID_TRANSITION_ONLY
                if readiness == QuantumReadinessStatus.HYBRID
                else AlgorithmLifecycleState.DEPRECATED
                if readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
                else AlgorithmLifecycleState.UNCLASSIFIED
            )
        )

        target_alg = rule.target_algorithm if rule is not None else None
        target_param = rule.target_parameter_set if rule is not None else None
        hybrid_bridge = rule.hybrid_bridge_algorithm if rule is not None else None

        # Respect FIPS 204 vs FIPS 205 role distinction for long-lived root PKI anchors.
        if (
            primitive_role == PrimitiveRole.DIGITAL_SIGNATURE
            and readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
            and is_root_ca_hint
            and policy.prefer_slh_dsa_for_root_anchors
        ):
            target_alg = "SLH-DSA-SHA2-128s"
            target_param = "SLH-DSA-SHA2-128s"

        gaps: list[str] = []
        if (
            rule is not None
            and rule.minimum_key_size_bits is not None
            and key_size_bits is not None
            and key_size_bits < rule.minimum_key_size_bits
        ):
            if lifecycle_state != AlgorithmLifecycleState.PROHIBITED:
                lifecycle_state = AlgorithmLifecycleState.RESTRICTED
            gaps.append(
                f"Observed key size ({key_size_bits} bits) violates rule minimum "
                f"({rule.minimum_key_size_bits} bits) for '{rule.algorithm_identifier}'."
            )

        if (
            primitive_role == PrimitiveRole.SYMMETRIC_AEAD
            and key_size_bits is not None
            and key_size_bits < agility_profile.minimum_symmetric_bits
        ):
            lifecycle_state = AlgorithmLifecycleState.RESTRICTED
            target_alg = "AES-256-GCM"
            target_param = "AES-256-GCM"
            gaps.append(
                f"Symmetric key size ({key_size_bits} bits) is below policy minimum "
                f"({agility_profile.minimum_symmetric_bits} bits)."
            )

        norm_upper = normalized_algorithm.strip().upper()
        if (
            (norm_upper.startswith("RSA") or norm_upper.startswith("RSASSA"))
            and key_size_bits is not None
            and key_size_bits < agility_profile.minimum_rsa_transition_bits
        ):
            lifecycle_state = AlgorithmLifecycleState.PROHIBITED
            gaps.append(
                f"RSA modulus ({key_size_bits} bits) is below agility profile transition minimum "
                f"({agility_profile.minimum_rsa_transition_bits} bits) and is prohibited."
            )

        # Match provider against the actual selected migration/operational primitive target.
        effective_provider_target = target_alg
        if primitive_role == PrimitiveRole.HYBRID_KEY_AGREEMENT:
            effective_provider_target = hybrid_bridge or normalized_algorithm
        elif (
            primitive_role
            in {
                PrimitiveRole.KEY_AGREEMENT,
                PrimitiveRole.KEY_TRANSPORT,
                PrimitiveRole.ASYMMETRIC_ENCRYPTION,
            }
            and readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
            and (
                norm_upper == "X25519"
                or (
                    is_tls_key_exchange
                    and (
                        policy.prefer_hybrid_for_tls_key_exchange
                        or agility_profile.require_hybrid_before_pure_pqc_tls
                    )
                )
            )
        ):
            effective_provider_target = hybrid_bridge or "X25519MLKEM768"

        provider_verified, provider_note = self._check_provider_capability(
            provider_name=provider_name,
            provider_version=provider_version,
            target_algorithm=effective_provider_target or hybrid_bridge,
            capabilities=agility_profile.provider_capabilities,
            source_location=source_location,
            primitive_role=primitive_role,
        )
        if provider_verified is False:
            gaps.append(provider_note)

        return AgilityEvaluationResult(
            lifecycle_state=lifecycle_state,
            matched_rule=rule,
            provider_capability_verified=provider_verified,
            provider_match_note=provider_note,
            target_algorithm=target_alg,
            target_parameter_set=target_param,
            recommended_hybrid_bridge=hybrid_bridge,
            agility_gap_notes=tuple(gaps),
        )

    @staticmethod
    def _match_rule(
        *,
        normalized_algorithm: str,
        parameter_set: str | None,
        primitive_role: PrimitiveRole,
        rules: tuple[AlgorithmAgilityRule, ...],
    ) -> AlgorithmAgilityRule | None:
        norm_upper = normalized_algorithm.strip().upper()
        param_upper = (parameter_set or "").strip().upper()
        for candidate in rules:
            ident = candidate.algorithm_identifier.strip().upper()
            if (ident == norm_upper or (param_upper and ident == param_upper)) and (
                candidate.primitive_role == primitive_role
            ):
                return candidate
        prefix_matches = [
            candidate
            for candidate in rules
            if candidate.primitive_role == primitive_role
            and (
                norm_upper.startswith(candidate.algorithm_identifier.strip().upper())
                or (
                    bool(param_upper)
                    and param_upper.startswith(candidate.algorithm_identifier.strip().upper())
                )
            )
        ]
        if prefix_matches:
            # Deterministic longest-prefix match so 'AES-256-GCM' beats 'AES' regardless of order.
            return max(
                prefix_matches,
                key=lambda c: (len(c.algorithm_identifier.strip()), c.algorithm_identifier),
            )
        return None

    @staticmethod
    def _check_provider_capability(
        *,
        provider_name: str | None,
        provider_version: str | None,
        target_algorithm: str | None,
        capabilities: tuple[ProviderCapabilityDeclaration, ...],
        source_location: str,
        primitive_role: PrimitiveRole | None = None,
    ) -> tuple[bool | None, str]:
        if provider_name is None:
            return (
                None,
                f"No provider/library metadata observed for '{source_location}'; provider PQC "
                "capability remains unverified.",
            )
        prov_norm = provider_name.strip().lower()
        matching = [
            cap
            for cap in capabilities
            if cap.provider_name.strip().lower() == prov_norm
            and (
                cap.provider_version_prefix is None
                or (
                    provider_version is not None
                    and provider_version.strip().startswith(cap.provider_version_prefix)
                )
            )
        ]
        if not matching:
            return (
                None,
                f"Provider '{provider_name}' ({provider_version or 'unversioned'}) has no "
                "declarative PQC capability attestation in the active agility profile.",
            )
        target_upper = (target_algorithm or "").strip().upper()
        for cap in matching:
            supported = {item.strip().upper() for item in cap.supported_algorithms}
            groups = {item.strip().upper() for item in cap.supported_tls_named_groups}
            sigs = {item.strip().upper() for item in cap.supported_signature_schemes}
            supports_role_target = (
                not target_upper
                or target_upper in supported
                or (primitive_role != PrimitiveRole.DIGITAL_SIGNATURE and target_upper in groups)
                or (
                    primitive_role in {PrimitiveRole.DIGITAL_SIGNATURE, None}
                    and target_upper in sigs
                )
            )
            if cap.pqc_support_verified and supports_role_target:
                return (
                    True,
                    f"Provider '{cap.provider_name}' capability attested via "
                    f"'{cap.evidence_source}'.",
                )
        return (
            False,
            f"Declared capability for provider '{provider_name}' does not verify PQC target "
            f"'{target_algorithm or 'unspecified'}'.",
        )
