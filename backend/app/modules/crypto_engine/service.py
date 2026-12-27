"""Crypto Engine assessment service implementing CryptoEnginePort."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy.orm import Session

from app.core.errors import NotFoundError
from app.core.logging import request_id_var
from app.core.security import normalize_request_id
from app.domain.types import (
    CorrelationContext,
    CryptographicMode,
    ModuleName,
    PrimitiveRole,
    QuantumReadinessStatus,
    RiskSeverity,
)
from app.modules.audit.contracts import AuditEventInput, AuditPort
from app.modules.crypto_engine.contracts import (
    AlgorithmAssessmentRequest,
    AlgorithmAssessmentResult,
    PersistedAssessmentPolicy,
    PersistedCryptoAssessment,
)
from app.modules.crypto_engine.models import (
    CryptoAlgorithmModel,
    CryptoAssessmentPolicyModel,
    CryptoAssessmentRecordModel,
)
from app.modules.crypto_engine.policy import (
    DEFAULT_ASSESSMENT_POLICY,
    AssessmentPolicy,
)
from app.modules.crypto_engine.registry import (
    ALGORITHM_CATALOG,
    AlgorithmSpec,
    EcCurveSpec,
    EcdsaSignatureSchemeSpec,
    StandardizationStatus,
    identify_incomplete_family,
    lookup_algorithm,
    lookup_ec_curve,
    lookup_ecdsa_signature_scheme,
    normalize_identifier,
)
from app.modules.crypto_engine.repository import (
    AssessmentPolicyRepository,
    CryptoAlgorithmRepository,
    CryptoAssessmentRepository,
)

_RSA_ALLOWED_EXPLICIT_ROLES: frozenset[PrimitiveRole] = frozenset(
    {
        PrimitiveRole.DIGITAL_SIGNATURE,
        PrimitiveRole.KEY_TRANSPORT,
        PrimitiveRole.ASYMMETRIC_ENCRYPTION,
        PrimitiveRole.OTHER,
    }
)
_RSA_FAMILIES: frozenset[str] = frozenset(
    {
        "RSA",
        "RSASSA-PSS",
        "RSASSA-PKCS1-v1_5",
        "RSAES-OAEP",
        "RSAES-PKCS1-v1_5",
    }
)


def _normalize_usage_context(usage_context: str) -> str:
    return usage_context.strip().lower().replace("-", "_").replace(" ", "_")


class CryptoEngineService:
    """Evaluates observed cryptographic algorithms against catalog and policy."""

    def __init__(
        self,
        policy: AssessmentPolicy | None = None,
        *,
        audit_port: AuditPort | None = None,
    ) -> None:
        self._policy = policy if policy is not None else DEFAULT_ASSESSMENT_POLICY
        self._audit_port = audit_port

    def _emit_audit_event(
        self,
        *,
        action: str,
        resource_type: str,
        resource_id: str,
        outcome: str,
        tenant_id: str,
        actor_id: str | None,
        request_id: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        if self._audit_port is None:
            return
        safe_meta = dict(metadata or {})
        safe_meta["tenant_id"] = tenant_id
        self._audit_port.record_event(
            AuditEventInput(
                source_module=ModuleName.CRYPTO_ENGINE,
                action=action,
                resource_type=resource_type,
                resource_id=resource_id[:128],
                outcome=outcome,
                metadata=safe_meta,
            ),
            context=CorrelationContext(
                request_id=normalize_request_id(request_id),
                actor_id=actor_id,
                tenant_id=tenant_id,
            ),
        )

    @property
    def policy(self) -> AssessmentPolicy:
        """Return the active declarative assessment policy."""
        return self._policy

    def assess_algorithm(self, request: AlgorithmAssessmentRequest) -> AlgorithmAssessmentResult:
        """Classify a cryptographic observation without assuming unsupported PQC."""
        norm_name = normalize_identifier(request.algorithm_name)
        if not norm_name:
            return self._unknown_result(
                normalized_algorithm="UNKNOWN",
                request=request,
                severity=self._policy.unknown_severity,
                rationale="Empty or whitespace-only algorithm identifier cannot be evaluated.",
            )

        sig_scheme = self._resolve_ecdsa_signature_evidence(request)
        if isinstance(sig_scheme, AlgorithmAssessmentResult):
            return sig_scheme

        spec = lookup_algorithm(
            request.algorithm_name,
            parameter_set=request.parameter_set,
            key_size_bits=request.key_size_bits,
            oid_or_iana_id=request.oid_or_iana_id,
        )
        # If caller supplied curve_name alongside ECDSA or an ECDSA signature scheme, resolve curve.
        if spec is None and request.curve_name is not None:
            curve_from_field = lookup_ec_curve(request.curve_name)
            if curve_from_field is not None and (
                norm_name == "ECDSA" or lookup_ecdsa_signature_scheme(request.algorithm_name)
            ):
                spec = lookup_algorithm(f"ECDSA-{curve_from_field.curve_name}")
        elif (
            spec is None
            and sig_scheme is not None
            and request.parameter_set is not None
            and lookup_ec_curve(request.parameter_set) is not None
        ):
            curve_from_param = lookup_ec_curve(request.parameter_set)
            if curve_from_param is not None:
                spec = lookup_algorithm(f"ECDSA-{curve_from_param.curve_name}")
        elif spec is None and sig_scheme is not None and request.oid_or_iana_id is not None:
            curve_from_oid = lookup_ec_curve(request.oid_or_iana_id)
            if (
                curve_from_oid is not None
                and normalize_identifier(request.oid_or_iana_id) == curve_from_oid.curve_oid
            ):
                spec = lookup_algorithm(f"ECDSA-{curve_from_oid.curve_name}")

        oid_spec = (
            lookup_algorithm(request.oid_or_iana_id) if request.oid_or_iana_id is not None else None
        )
        incomplete_family = identify_incomplete_family(request.algorithm_name)
        if (
            spec is None
            and request.parameter_set is None
            and oid_spec is not None
            and incomplete_family == oid_spec.algorithm_id
        ):
            spec = oid_spec

        # Handle standalone ECDSA signature scheme (no curve provided) or standalone EC curve/group.
        if spec is None:
            if sig_scheme is not None and not self._has_invalid_curve_override(request):
                return self._assess_ecdsa_signature_only(sig_scheme=sig_scheme, request=request)
            standalone_curve = lookup_ec_curve(request.algorithm_name)
            if standalone_curve is not None and request.parameter_set is None:
                return self._assess_standalone_curve(
                    curve=standalone_curve,
                    sig_scheme=sig_scheme,
                    request=request,
                )
            return self._handle_unresolved_algorithm(
                norm_name=norm_name,
                incomplete_family=incomplete_family,
                request=request,
            )

        if spec.algorithm_id == "ECDSA":
            curve_conflict = self._validate_ecdsa_curve_and_oid(
                spec=spec,
                sig_scheme=sig_scheme,
                oid_spec=oid_spec,
                request=request,
            )
            if curve_conflict is not None:
                return curve_conflict
        elif request.oid_or_iana_id is not None:
            norm_req_oid = normalize_identifier(request.oid_or_iana_id)
            valid_ids = {normalize_identifier(ident) for ident in spec.all_identifiers}
            if oid_spec is not None and oid_spec.parameter_set != spec.parameter_set:
                return self._conflict_result(
                    spec=spec,
                    request=request,
                    oid_override=request.oid_or_iana_id,
                    rationale=(
                        f"Ambiguous evidence: algorithm '{spec.parameter_set}' conflicts with "
                        f"OID/IANA identifier '{request.oid_or_iana_id}' "
                        f"(mapped to '{oid_spec.parameter_set}')."
                    ),
                )
            if norm_req_oid not in valid_ids:
                return self._conflict_result(
                    spec=spec,
                    request=request,
                    oid_override=request.oid_or_iana_id,
                    rationale=(
                        f"Unverified OID/IANA evidence: '{request.oid_or_iana_id}' does not "
                        f"match authoritative identifiers for '{spec.parameter_set}'."
                    ),
                )

        if (
            request.key_size_bits is not None
            and spec.key_size_bits is not None
            and request.key_size_bits != spec.key_size_bits
        ):
            return self._conflict_result(
                spec=spec,
                request=request,
                sig_scheme=sig_scheme,
                rationale=(
                    f"Parameter mismatch: '{spec.parameter_set}' requires {spec.key_size_bits}-bit "
                    f"keys, but {request.key_size_bits}-bit was reported."
                ),
            )

        if request.primitive_role is not None and not self._is_role_compatible(
            spec=spec, requested_role=request.primitive_role
        ):
            return self._conflict_result(
                spec=spec,
                request=request,
                sig_scheme=sig_scheme,
                rationale=(
                    f"Primitive role conflict: '{spec.parameter_set}' has role "
                    f"'{spec.primitive_role.value}', not '{request.primitive_role.value}'."
                ),
            )

        usage = _normalize_usage_context(request.usage_context)
        misuse_reason = self._check_usage_misuse(spec=spec, usage=usage)
        if misuse_reason is not None:
            return self._conflict_result(
                spec=spec,
                request=request,
                sig_scheme=sig_scheme,
                rationale=misuse_reason,
            )

        if (
            request.cryptographic_mode is not None
            and request.cryptographic_mode != spec.cryptographic_mode
        ):
            if spec.cryptographic_mode == CryptographicMode.CLASSICAL and (
                spec.primitive_role != PrimitiveRole.SYMMETRIC_AEAD
            ):
                return self._classical_asymmetric_result(
                    spec=spec,
                    request=request,
                    sig_scheme=sig_scheme,
                    rationale_prefix=(
                        f"Rejected conflicting mode claim '{request.cryptographic_mode.value}': "
                    ),
                )
            return self._conflict_result(
                spec=spec,
                request=request,
                sig_scheme=sig_scheme,
                rationale=(
                    f"Cryptographic mode conflict: '{spec.parameter_set}' is "
                    f"'{spec.cryptographic_mode.value}', not "
                    f"'{request.cryptographic_mode.value}'."
                ),
            )

        return self._classify_valid_spec(spec=spec, request=request, sig_scheme=sig_scheme)

    def _resolve_ecdsa_signature_evidence(
        self,
        request: AlgorithmAssessmentRequest,
    ) -> EcdsaSignatureSchemeSpec | AlgorithmAssessmentResult | None:
        sig_from_name = lookup_ecdsa_signature_scheme(request.algorithm_name)
        sig_from_oid = (
            lookup_ecdsa_signature_scheme(request.oid_or_iana_id)
            if request.oid_or_iana_id is not None
            else None
        )
        sig_from_field = (
            lookup_ecdsa_signature_scheme(request.signature_scheme)
            if request.signature_scheme is not None
            else None
        )

        if request.signature_scheme is not None and sig_from_field is None:
            return self._unknown_result(
                normalized_algorithm=normalize_identifier(request.algorithm_name) or "UNKNOWN",
                request=request,
                severity=self._policy.conflict_severity,
                rationale=(
                    f"Unrecognized signature_scheme '{request.signature_scheme}'; "
                    "failing closed to unknown."
                ),
            )

        resolved: list[EcdsaSignatureSchemeSpec] = [
            s for s in (sig_from_name, sig_from_oid, sig_from_field) if s is not None
        ]
        if len({s.scheme_name for s in resolved}) > 1:
            return self._unknown_result(
                normalized_algorithm=normalize_identifier(request.algorithm_name) or "UNKNOWN",
                request=request,
                severity=self._policy.conflict_severity,
                rationale=(
                    "Conflicting ECDSA signature scheme evidence between algorithm_name, "
                    "oid_or_iana_id, and signature_scheme."
                ),
            )
        return resolved[0] if resolved else None

    def _has_invalid_curve_override(self, request: AlgorithmAssessmentRequest) -> bool:
        if request.curve_name is not None and lookup_ec_curve(request.curve_name) is None:
            return True
        return request.parameter_set is not None and lookup_ec_curve(request.parameter_set) is None

    def _validate_ecdsa_curve_and_oid(
        self,
        *,
        spec: AlgorithmSpec,
        sig_scheme: EcdsaSignatureSchemeSpec | None,
        oid_spec: AlgorithmSpec | None,
        request: AlgorithmAssessmentRequest,
    ) -> AlgorithmAssessmentResult | None:
        if request.curve_name is not None:
            curve = lookup_ec_curve(request.curve_name)
            if curve is None or curve.curve_name != spec.curve_name:
                return self._conflict_result(
                    spec=spec,
                    request=request,
                    sig_scheme=sig_scheme,
                    rationale=(
                        f"Curve conflict: '{spec.parameter_set}' does not match "
                        f"curve_name '{request.curve_name}'."
                    ),
                )

        if request.oid_or_iana_id is not None:
            norm_req_oid = normalize_identifier(request.oid_or_iana_id)
            if sig_scheme is not None and norm_req_oid == sig_scheme.signature_oid:
                return None
            if spec.curve_oid is not None and norm_req_oid == spec.curve_oid:
                return None
            if oid_spec is not None and oid_spec.parameter_set != spec.parameter_set:
                return self._conflict_result(
                    spec=spec,
                    request=request,
                    sig_scheme=sig_scheme,
                    oid_override=request.oid_or_iana_id,
                    rationale=(
                        f"Ambiguous evidence: '{spec.parameter_set}' conflicts with "
                        f"identifier '{request.oid_or_iana_id}'."
                    ),
                )
            return self._conflict_result(
                spec=spec,
                request=request,
                sig_scheme=sig_scheme,
                oid_override=request.oid_or_iana_id,
                rationale=(
                    f"Unverified or mismatched OID/IANA identifier '{request.oid_or_iana_id}' "
                    f"for '{spec.parameter_set}' (TLS NamedGroup IDs are not signature OIDs)."
                ),
            )
        return None

    def _assess_ecdsa_signature_only(
        self,
        *,
        sig_scheme: EcdsaSignatureSchemeSpec,
        request: AlgorithmAssessmentRequest,
    ) -> AlgorithmAssessmentResult:
        if (
            request.oid_or_iana_id is not None
            and normalize_identifier(request.oid_or_iana_id) != sig_scheme.signature_oid
        ):
            return AlgorithmAssessmentResult(
                normalized_algorithm=sig_scheme.scheme_name,
                readiness=QuantumReadinessStatus.UNKNOWN,
                severity=self._policy.conflict_severity,
                recommended_replacement=None,
                rationale=(
                    f"Conflicting OID '{request.oid_or_iana_id}' for "
                    f"'{sig_scheme.scheme_name}' (expected '{sig_scheme.signature_oid}')."
                ),
                primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
                cryptographic_mode=CryptographicMode.CLASSICAL,
                parameter_set=None,
                oid_or_iana_id=request.oid_or_iana_id,
                signature_scheme=sig_scheme.scheme_name,
                signature_oid=sig_scheme.signature_oid,
                provider_name=request.provider_name,
                provider_version=request.provider_version,
            )

        if request.primitive_role not in (None, PrimitiveRole.DIGITAL_SIGNATURE):
            return AlgorithmAssessmentResult(
                normalized_algorithm=sig_scheme.scheme_name,
                readiness=QuantumReadinessStatus.UNKNOWN,
                severity=self._policy.conflict_severity,
                recommended_replacement=None,
                rationale=(
                    f"Primitive role conflict: '{sig_scheme.scheme_name}' is "
                    "digital_signature, not "
                    f"'{request.primitive_role.value if request.primitive_role else ''}'."
                ),
                primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
                cryptographic_mode=CryptographicMode.CLASSICAL,
                parameter_set=None,
                oid_or_iana_id=sig_scheme.signature_oid,
                signature_scheme=sig_scheme.scheme_name,
                signature_oid=sig_scheme.signature_oid,
                provider_name=request.provider_name,
                provider_version=request.provider_version,
            )

        usage = _normalize_usage_context(request.usage_context)
        if (
            usage in self._policy.key_establishment_contexts
            or usage in self._policy.asymmetric_encryption_contexts
            or usage in self._policy.kem_bulk_encryption_contexts
        ):
            return AlgorithmAssessmentResult(
                normalized_algorithm=sig_scheme.scheme_name,
                readiness=QuantumReadinessStatus.UNKNOWN,
                severity=self._policy.conflict_severity,
                recommended_replacement=None,
                rationale=(
                    f"Primitive misuse: '{sig_scheme.scheme_name}' is a digital signature "
                    f"scheme and cannot be used for '{usage}'."
                ),
                primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
                cryptographic_mode=CryptographicMode.CLASSICAL,
                parameter_set=None,
                oid_or_iana_id=sig_scheme.signature_oid,
                signature_scheme=sig_scheme.scheme_name,
                signature_oid=sig_scheme.signature_oid,
                provider_name=request.provider_name,
                provider_version=request.provider_version,
            )

        mode_note = ""
        severity = self._policy.unknown_severity
        if (
            request.cryptographic_mode is not None
            and request.cryptographic_mode != CryptographicMode.CLASSICAL
        ):
            mode_note = f"Rejected conflicting mode claim '{request.cryptographic_mode.value}'; "
            severity = self._policy.conflict_severity

        return AlgorithmAssessmentResult(
            normalized_algorithm=sig_scheme.scheme_name,
            readiness=QuantumReadinessStatus.UNKNOWN,
            severity=severity,
            recommended_replacement=self._policy.classical_signature_replacement,
            rationale=(
                f"{mode_note}{sig_scheme.scheme_name} ({sig_scheme.standard_reference}) "
                f"identifies the ECDSA digest/signature scheme ({sig_scheme.digest_algorithm}) "
                "only; elliptic curve evidence (P-256, P-384, or P-521) is unspecified and must "
                "not be inferred from the signature OID."
            ),
            primitive_role=PrimitiveRole.DIGITAL_SIGNATURE,
            cryptographic_mode=CryptographicMode.CLASSICAL,
            parameter_set=None,
            oid_or_iana_id=sig_scheme.signature_oid,
            curve_name=None,
            curve_oid=None,
            tls_named_group_id=None,
            signature_scheme=sig_scheme.scheme_name,
            signature_oid=sig_scheme.signature_oid,
            provider_name=request.provider_name,
            provider_version=request.provider_version,
        )

    def _assess_standalone_curve(
        self,
        *,
        curve: EcCurveSpec,
        sig_scheme: EcdsaSignatureSchemeSpec | None,
        request: AlgorithmAssessmentRequest,
    ) -> AlgorithmAssessmentResult:
        if request.oid_or_iana_id is not None:
            norm_oid = normalize_identifier(request.oid_or_iana_id)
            valid_curve_ids = {curve.curve_oid, curve.tls_named_group_id}
            if sig_scheme is None and norm_oid not in valid_curve_ids:
                return AlgorithmAssessmentResult(
                    normalized_algorithm=curve.curve_name,
                    readiness=QuantumReadinessStatus.UNKNOWN,
                    severity=self._policy.conflict_severity,
                    recommended_replacement=None,
                    rationale=(
                        f"Conflicting identifier '{request.oid_or_iana_id}' for curve "
                        f"'{curve.curve_name}'."
                    ),
                    primitive_role=PrimitiveRole.OTHER,
                    cryptographic_mode=CryptographicMode.CLASSICAL,
                    parameter_set=curve.curve_name,
                    oid_or_iana_id=request.oid_or_iana_id,
                    curve_name=curve.curve_name,
                    curve_oid=curve.curve_oid,
                    tls_named_group_id=curve.tls_named_group_id,
                    provider_name=request.provider_name,
                    provider_version=request.provider_version,
                )

        if request.key_size_bits is not None and request.key_size_bits != curve.key_size_bits:
            return AlgorithmAssessmentResult(
                normalized_algorithm=curve.curve_name,
                readiness=QuantumReadinessStatus.UNKNOWN,
                severity=self._policy.conflict_severity,
                recommended_replacement=None,
                rationale=(
                    f"Parameter mismatch: curve '{curve.curve_name}' is {curve.key_size_bits}-bit, "
                    f"not {request.key_size_bits}-bit."
                ),
                primitive_role=PrimitiveRole.OTHER,
                cryptographic_mode=CryptographicMode.CLASSICAL,
                parameter_set=curve.curve_name,
                oid_or_iana_id=curve.curve_oid,
                curve_name=curve.curve_name,
                curve_oid=curve.curve_oid,
                tls_named_group_id=curve.tls_named_group_id,
                provider_name=request.provider_name,
                provider_version=request.provider_version,
            )

        norm_name = normalize_identifier(request.algorithm_name)
        default_id = (
            curve.tls_named_group_id if norm_name == curve.tls_named_group_id else curve.curve_oid
        )
        usage = _normalize_usage_context(request.usage_context)
        if usage in self._policy.kem_bulk_encryption_contexts:
            return AlgorithmAssessmentResult(
                normalized_algorithm=curve.curve_name,
                readiness=QuantumReadinessStatus.UNKNOWN,
                severity=self._policy.conflict_severity,
                recommended_replacement=None,
                rationale=(
                    f"Primitive misuse: elliptic curve '{curve.curve_name}' cannot be used "
                    f"directly for '{usage}'."
                ),
                primitive_role=PrimitiveRole.OTHER,
                cryptographic_mode=CryptographicMode.CLASSICAL,
                parameter_set=curve.curve_name,
                oid_or_iana_id=default_id,
                curve_name=curve.curve_name,
                curve_oid=curve.curve_oid,
                tls_named_group_id=curve.tls_named_group_id,
                provider_name=request.provider_name,
                provider_version=request.provider_version,
            )

        mode_note = ""
        severity = self._policy.unknown_severity
        if (
            request.cryptographic_mode is not None
            and request.cryptographic_mode != CryptographicMode.CLASSICAL
        ):
            mode_note = f"Rejected conflicting mode claim '{request.cryptographic_mode.value}'; "
            severity = self._policy.conflict_severity

        return AlgorithmAssessmentResult(
            normalized_algorithm=curve.curve_name,
            readiness=QuantumReadinessStatus.UNKNOWN,
            severity=severity,
            recommended_replacement=None,
            rationale=(
                f"{mode_note}Curve '{curve.curve_name}' ({curve.standard_reference}) identifies "
                "classical elliptic-curve parameters only; algorithm usage (ECDSA vs ECDH) and "
                "signature digest are unspecified and must not be assumed."
            ),
            primitive_role=(
                PrimitiveRole.DIGITAL_SIGNATURE if sig_scheme is not None else PrimitiveRole.OTHER
            ),
            cryptographic_mode=CryptographicMode.CLASSICAL,
            parameter_set=curve.curve_name,
            oid_or_iana_id=sig_scheme.signature_oid if sig_scheme is not None else default_id,
            curve_name=curve.curve_name,
            curve_oid=curve.curve_oid,
            tls_named_group_id=curve.tls_named_group_id,
            signature_scheme=sig_scheme.scheme_name if sig_scheme is not None else None,
            signature_oid=sig_scheme.signature_oid if sig_scheme is not None else None,
            provider_name=request.provider_name,
            provider_version=request.provider_version,
        )

    def _handle_unresolved_algorithm(
        self,
        *,
        norm_name: str,
        incomplete_family: str | None,
        request: AlgorithmAssessmentRequest,
    ) -> AlgorithmAssessmentResult:
        has_extra_evidence = (
            (request.parameter_set is not None and bool(request.parameter_set.strip()))
            or (request.oid_or_iana_id is not None and bool(request.oid_or_iana_id.strip()))
            or request.key_size_bits is not None
            or (request.curve_name is not None and bool(request.curve_name.strip()))
        )
        rsa_oid_family = (
            identify_incomplete_family(request.oid_or_iana_id)
            if request.oid_or_iana_id is not None
            else None
        )
        rsa_param_family = (
            identify_incomplete_family(request.parameter_set)
            if request.parameter_set is not None
            else None
        )
        is_incomplete_rsa_without_bits = (
            incomplete_family in _RSA_FAMILIES
            and request.key_size_bits is None
            and (rsa_oid_family in _RSA_FAMILIES or request.oid_or_iana_id is None)
            and (rsa_param_family in _RSA_FAMILIES or request.parameter_set is None)
        )

        if incomplete_family is not None and (
            not has_extra_evidence or is_incomplete_rsa_without_bits
        ):
            return AlgorithmAssessmentResult(
                normalized_algorithm=incomplete_family,
                readiness=QuantumReadinessStatus.UNKNOWN,
                severity=self._policy.unknown_severity,
                recommended_replacement=None,
                rationale=(
                    f"{incomplete_family} requires an explicit parameter set, curve, or key size "
                    "before readiness can be validated."
                ),
                primitive_role=PrimitiveRole.OTHER,
                cryptographic_mode=CryptographicMode.UNKNOWN,
                parameter_set=None,
                oid_or_iana_id=None,
                provider_name=request.provider_name,
                provider_version=request.provider_version,
            )

        severity = (
            self._policy.conflict_severity
            if incomplete_family is not None and has_extra_evidence
            else self._policy.unknown_severity
        )
        return self._unknown_result(
            normalized_algorithm=norm_name,
            request=request,
            severity=severity,
            rationale=(
                f"Algorithm '{norm_name}' with provided parameter set, key size, or OID/IANA "
                "evidence is unrecognized, incomplete, or conflicting; failing closed to unknown."
            ),
        )

    def _is_role_compatible(self, *, spec: AlgorithmSpec, requested_role: PrimitiveRole) -> bool:
        if requested_role == spec.primitive_role:
            return True
        if spec.algorithm_id == "RSA" and spec.primitive_role == PrimitiveRole.OTHER:
            return requested_role in _RSA_ALLOWED_EXPLICIT_ROLES
        return (
            spec.primitive_role == PrimitiveRole.KEY_TRANSPORT
            and requested_role == PrimitiveRole.ASYMMETRIC_ENCRYPTION
        )

    def _resolve_output_identifier(
        self,
        *,
        spec: AlgorithmSpec,
        request: AlgorithmAssessmentRequest,
    ) -> str | None:
        if request.oid_or_iana_id is not None:
            return normalize_identifier(request.oid_or_iana_id)
        return spec.oid_or_iana_id

    def _check_usage_misuse(self, *, spec: AlgorithmSpec, usage: str) -> str | None:
        if spec.primitive_role in {
            PrimitiveRole.KEM,
            PrimitiveRole.KEY_AGREEMENT,
            PrimitiveRole.HYBRID_KEY_AGREEMENT,
        } and (
            usage in self._policy.kem_bulk_encryption_contexts
            or usage in self._policy.signature_contexts
        ):
            return (
                f"Primitive misuse: '{spec.parameter_set}' ({spec.primitive_role.value}) is for "
                "shared-secret key establishment (requiring KDF derivation before AEAD) and must "
                f"not be used directly for '{usage}'."
            )
        if spec.primitive_role in {
            PrimitiveRole.KEY_TRANSPORT,
            PrimitiveRole.ASYMMETRIC_ENCRYPTION,
        } and (
            usage in self._policy.kem_bulk_encryption_contexts
            or usage in self._policy.signature_contexts
            or usage == "key_agreement"
        ):
            return (
                f"Primitive misuse: '{spec.parameter_set}' ({spec.primitive_role.value}) is for "
                f"asymmetric key transport/encryption and cannot be used for '{usage}'."
            )
        if spec.primitive_role == PrimitiveRole.SYMMETRIC_AEAD and (
            usage in self._policy.key_establishment_contexts
            or usage in self._policy.asymmetric_encryption_contexts
            or usage in self._policy.signature_contexts
        ):
            return (
                f"Primitive misuse: '{spec.parameter_set}' is symmetric AEAD and does not "
                f"provide asymmetric key establishment or signatures for '{usage}'."
            )
        if spec.primitive_role == PrimitiveRole.DIGITAL_SIGNATURE and (
            usage in self._policy.key_establishment_contexts
            or usage in self._policy.asymmetric_encryption_contexts
            or usage in self._policy.kem_bulk_encryption_contexts
        ):
            return (
                f"Primitive misuse: '{spec.parameter_set}' is a digital signature scheme and "
                f"cannot be used for '{usage}'."
            )
        if (
            spec.algorithm_id == "RSA"
            and spec.primitive_role == PrimitiveRole.OTHER
            and (
                usage in self._policy.kem_bulk_encryption_contexts
                or usage in {"kem", "key_agreement", "key_exchange", "tls_key_exchange"}
            )
        ):
            return (
                f"Primitive misuse: '{spec.parameter_set}' does not provide symmetric AEAD, "
                f"KEM, or Diffie-Hellman key agreement for '{usage}'."
            )
        return None

    def _classical_asymmetric_result(
        self,
        *,
        spec: AlgorithmSpec,
        request: AlgorithmAssessmentRequest,
        sig_scheme: EcdsaSignatureSchemeSpec | None = None,
        rationale_prefix: str = "",
    ) -> AlgorithmAssessmentResult:
        policy_tag = f"[{self._policy.policy_name} v{self._policy.policy_version}]"

        if spec.primitive_role == PrimitiveRole.KEY_AGREEMENT:
            replacement = self._policy.x25519_replacement
            detail = (
                f"{spec.parameter_set} ({spec.standard_reference}) is classical key agreement and "
                "quantum-vulnerable standalone; pair with ML-KEM in a hybrid group "
                f"(e.g., {replacement}) or migrate to FIPS 203."
            )
        elif spec.algorithm_id == "ECDSA":
            replacement = self._policy.classical_signature_replacement
            sig_note = (
                f"Observed signature scheme: {sig_scheme.scheme_name} "
                f"({sig_scheme.digest_algorithm})."
                if sig_scheme is not None
                else "Signature digest scheme is unspecified and not assumed from the curve."
            )
            detail = (
                f"{spec.parameter_set} ({spec.standard_reference}) is a classical digital "
                f"signature scheme vulnerable to Shor's algorithm; {sig_note} Plan migration to "
                f"{replacement} (FIPS 204) or SLH-DSA (FIPS 205)."
            )
        elif spec.primitive_role == PrimitiveRole.DIGITAL_SIGNATURE:
            replacement = self._policy.classical_signature_replacement
            detail = (
                f"{spec.parameter_set} ({spec.standard_reference}) is a classical digital "
                "signature scheme vulnerable to Shor's algorithm; plan migration to "
                f"{replacement} (FIPS 204) or SLH-DSA (FIPS 205)."
            )
        elif spec.primitive_role in {
            PrimitiveRole.KEY_TRANSPORT,
            PrimitiveRole.ASYMMETRIC_ENCRYPTION,
        }:
            replacement = self._policy.classical_key_transport_replacement
            weakness_note = (
                " Additionally, PKCS #1 v1.5 encryption is classically vulnerable to "
                "Bleichenbacher padding-oracle attacks and deprecated."
                if spec.standardization_status == StandardizationStatus.DEPRECATED
                else ""
            )
            detail = (
                f"{spec.parameter_set} ({spec.standard_reference}) is classical asymmetric key "
                f"transport/encryption vulnerable to Shor's algorithm.{weakness_note} Migrate key "
                f"establishment to {replacement} (FIPS 203) + KDF + AES-256-GCM."
            )
        else:
            replacement = self._policy.classical_rsa_generic_replacement
            detail = (
                f"{spec.parameter_set} ({spec.standard_reference}) is classical RSA and "
                "quantum-vulnerable; exact padding, hash, and usage (RSASSA-PSS, "
                "RSASSA-PKCS1-v1_5, RSAES-OAEP, or RSAES-PKCS1-v1_5) are unspecified and "
                "must not be assumed."
            )

        return AlgorithmAssessmentResult(
            normalized_algorithm=spec.parameter_set,
            readiness=self._policy.classical_asymmetric_readiness,
            severity=self._policy.classical_asymmetric_severity,
            recommended_replacement=replacement,
            rationale=f"{policy_tag} {rationale_prefix}{detail}",
            primitive_role=spec.primitive_role,
            cryptographic_mode=spec.cryptographic_mode,
            parameter_set=spec.parameter_set,
            oid_or_iana_id=self._resolve_output_identifier(spec=spec, request=request),
            curve_name=spec.curve_name,
            curve_oid=spec.curve_oid,
            tls_named_group_id=spec.tls_named_group_id,
            signature_scheme=sig_scheme.scheme_name if sig_scheme is not None else None,
            signature_oid=sig_scheme.signature_oid if sig_scheme is not None else None,
            provider_name=request.provider_name,
            provider_version=request.provider_version,
        )

    def _classify_valid_spec(
        self,
        *,
        spec: AlgorithmSpec,
        request: AlgorithmAssessmentRequest,
        sig_scheme: EcdsaSignatureSchemeSpec | None = None,
    ) -> AlgorithmAssessmentResult:
        policy_tag = f"[{self._policy.policy_name} v{self._policy.policy_version}]"

        if spec.cryptographic_mode == CryptographicMode.POST_QUANTUM:
            readiness = self._policy.post_quantum_readiness
            severity = self._policy.post_quantum_severity
            replacement = None
            rationale = (
                f"{policy_tag} {spec.parameter_set} ({spec.standard_reference}) is a standardized "
                f"post-quantum {spec.primitive_role.value} (primitive-level classification only; "
                "full-system readiness still requires validating key establishment, KDF/AEAD, "
                f"PKI, and interoperability). {spec.security_purpose}"
            )
        elif spec.cryptographic_mode == CryptographicMode.HYBRID:
            readiness = self._policy.hybrid_readiness
            severity = self._policy.hybrid_severity
            replacement = None
            rationale = (
                f"{policy_tag} {spec.parameter_set} ({spec.standard_reference}) is a hybrid "
                "classical + post-quantum key agreement construction; peer, PKI, and provider "
                "support must be verified."
            )
        elif spec.primitive_role == PrimitiveRole.SYMMETRIC_AEAD:
            readiness = self._policy.symmetric_aead_standalone_readiness
            severity = self._policy.symmetric_aead_standalone_severity
            replacement = None
            rationale = (
                f"{policy_tag} {spec.parameter_set} ({spec.standard_reference}) provides 256-bit "
                "classical symmetric AEAD confidentiality and integrity with unique nonces, but "
                "does not provide quantum-safe key establishment on its own; evaluate the full "
                "key-establishment and wrapping chain."
            )
        else:
            return self._classical_asymmetric_result(
                spec=spec,
                request=request,
                sig_scheme=sig_scheme,
            )

        return AlgorithmAssessmentResult(
            normalized_algorithm=spec.parameter_set,
            readiness=readiness,
            severity=severity,
            recommended_replacement=replacement,
            rationale=rationale,
            primitive_role=spec.primitive_role,
            cryptographic_mode=spec.cryptographic_mode,
            parameter_set=spec.parameter_set,
            oid_or_iana_id=self._resolve_output_identifier(spec=spec, request=request),
            curve_name=spec.curve_name,
            curve_oid=spec.curve_oid,
            tls_named_group_id=spec.tls_named_group_id,
            signature_scheme=sig_scheme.scheme_name if sig_scheme is not None else None,
            signature_oid=sig_scheme.signature_oid if sig_scheme is not None else None,
            provider_name=request.provider_name,
            provider_version=request.provider_version,
        )

    def _unknown_result(
        self,
        *,
        normalized_algorithm: str,
        request: AlgorithmAssessmentRequest,
        severity: RiskSeverity,
        rationale: str,
    ) -> AlgorithmAssessmentResult:
        return AlgorithmAssessmentResult(
            normalized_algorithm=normalized_algorithm,
            readiness=QuantumReadinessStatus.UNKNOWN,
            severity=severity,
            recommended_replacement=None,
            rationale=rationale,
            primitive_role=PrimitiveRole.OTHER,
            cryptographic_mode=CryptographicMode.UNKNOWN,
            parameter_set=request.parameter_set,
            oid_or_iana_id=request.oid_or_iana_id,
            provider_name=request.provider_name,
            provider_version=request.provider_version,
        )

    def _conflict_result(
        self,
        *,
        spec: AlgorithmSpec,
        request: AlgorithmAssessmentRequest,
        rationale: str,
        sig_scheme: EcdsaSignatureSchemeSpec | None = None,
        oid_override: str | None = None,
    ) -> AlgorithmAssessmentResult:
        return AlgorithmAssessmentResult(
            normalized_algorithm=spec.parameter_set,
            readiness=QuantumReadinessStatus.UNKNOWN,
            severity=self._policy.conflict_severity,
            recommended_replacement=None,
            rationale=rationale,
            primitive_role=spec.primitive_role,
            cryptographic_mode=spec.cryptographic_mode,
            parameter_set=spec.parameter_set,
            oid_or_iana_id=(
                oid_override
                if oid_override is not None
                else self._resolve_output_identifier(spec=spec, request=request)
            ),
            curve_name=spec.curve_name,
            curve_oid=spec.curve_oid,
            tls_named_group_id=spec.tls_named_group_id,
            signature_scheme=sig_scheme.scheme_name if sig_scheme is not None else None,
            signature_oid=sig_scheme.signature_oid if sig_scheme is not None else None,
            provider_name=request.provider_name,
            provider_version=request.provider_version,
        )

    def save_policy_version(
        self,
        session: Session,
        *,
        tenant_id: str,
        policy: AssessmentPolicy,
        actor_id: str | None = None,
        activate: bool = True,
        request_id: str | None = None,
    ) -> PersistedAssessmentPolicy:
        """Persist a new version of an AssessmentPolicy within a transaction."""
        repo = AssessmentPolicyRepository(session)
        try:
            row = repo.create_policy_version(
                tenant_id=tenant_id,
                policy=policy,
                actor_id=actor_id,
                activate=activate,
            )
            self._emit_audit_event(
                action="crypto_policy_version_created",
                resource_type="assessment_policy",
                resource_id=str(row.id),
                outcome="succeeded",
                tenant_id=tenant_id,
                actor_id=actor_id,
                request_id=request_id or request_id_var.get("-"),
                metadata={
                    "policy_name": row.policy_name,
                    "policy_version": row.policy_version,
                    "is_active": row.is_active,
                },
            )
            session.commit()
        except Exception:
            session.rollback()
            raise
        return _policy_model_to_contract(row)

    def list_policy_versions(
        self,
        session: Session,
        *,
        tenant_id: str,
        policy_name: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[PersistedAssessmentPolicy]:
        """Return paginated policy version history for a tenant."""
        rows = AssessmentPolicyRepository(session).list_policy_versions(
            tenant_id=tenant_id,
            policy_name=policy_name,
            limit=limit,
            offset=offset,
        )
        return [_policy_model_to_contract(row) for row in rows]

    def count_policy_versions(
        self,
        session: Session,
        *,
        tenant_id: str,
        policy_name: str | None = None,
    ) -> int:
        """Count policy versions scoped to tenant_id."""
        return AssessmentPolicyRepository(session).count_policy_versions(
            tenant_id=tenant_id,
            policy_name=policy_name,
        )

    def assess_and_persist(
        self,
        session: Session,
        request: AlgorithmAssessmentRequest,
        *,
        tenant_id: str,
        context: CorrelationContext,
        policy_id: UUID | None = None,
        evidence_metadata: dict[str, Any] | None = None,
    ) -> PersistedCryptoAssessment:
        """Evaluate an algorithm observation and persist the assessment atomically."""
        try:
            active_service = self
            if policy_id is not None:
                policy_row = AssessmentPolicyRepository(session).get_by_id(
                    policy_id,
                    tenant_id=tenant_id,
                )
                if policy_row is None:
                    raise NotFoundError(f"Policy '{policy_id}' was not found for tenant.")
                loaded_policy = AssessmentPolicy.model_validate(policy_row.policy_config)
                active_service = CryptoEngineService(policy=loaded_policy)

            result = active_service.assess_algorithm(request)
            catalog_row = (
                CryptoAlgorithmRepository(session).get_by_parameter_set(result.parameter_set)
                if result.parameter_set is not None
                else None
            )
            catalog_spec = (
                lookup_algorithm(result.parameter_set) if result.parameter_set is not None else None
            )

            record = CryptoAssessmentRecordModel(
                tenant_id=tenant_id,
                policy_id=policy_id,
                algorithm_catalog_id=catalog_row.id if catalog_row is not None else None,
                request_id=context.request_id,
                actor_id=context.actor_id,
                input_algorithm_name=request.algorithm_name,
                input_usage_context=request.usage_context,
                input_key_size_bits=request.key_size_bits,
                normalized_algorithm=result.normalized_algorithm,
                algorithm_family=catalog_spec.algorithm_id if catalog_spec is not None else None,
                primitive_role=result.primitive_role.value,
                cryptographic_mode=result.cryptographic_mode.value,
                parameter_set=result.parameter_set,
                oid_or_iana_id=result.oid_or_iana_id,
                curve_name=result.curve_name,
                curve_oid=result.curve_oid,
                tls_named_group_id=result.tls_named_group_id,
                signature_scheme=result.signature_scheme,
                signature_oid=result.signature_oid,
                provider_name=result.provider_name,
                provider_version=result.provider_version,
                readiness=result.readiness.value,
                severity=result.severity.value,
                recommended_replacement=result.recommended_replacement,
                rationale=result.rationale,
                evidence_metadata=evidence_metadata or {},
            )

            repo = CryptoAssessmentRepository(session)
            saved = repo.create_assessment(record)
            self._emit_audit_event(
                action="crypto_assessment_created",
                resource_type="crypto_assessment",
                resource_id=str(saved.id),
                outcome="succeeded",
                tenant_id=tenant_id,
                actor_id=context.actor_id,
                request_id=context.request_id,
                metadata={
                    "normalized_algorithm": result.normalized_algorithm,
                    "cryptographic_mode": result.cryptographic_mode.value,
                    "readiness": result.readiness.value,
                    "severity": result.severity.value,
                },
            )
            session.commit()
        except Exception:
            session.rollback()
            raise
        return _assessment_model_to_contract(saved)

    def get_assessment(
        self,
        session: Session,
        assessment_id: UUID,
        *,
        tenant_id: str,
    ) -> PersistedCryptoAssessment:
        """Retrieve a persisted assessment strictly scoped to tenant_id."""
        row = CryptoAssessmentRepository(session).get_by_id(
            assessment_id,
            tenant_id=tenant_id,
        )
        if row is None:
            raise NotFoundError(f"Assessment '{assessment_id}' was not found.")
        return _assessment_model_to_contract(row)

    def list_assessments(
        self,
        session: Session,
        *,
        tenant_id: str,
        readiness: QuantumReadinessStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[PersistedCryptoAssessment]:
        """List persisted assessments for a tenant."""
        rows = CryptoAssessmentRepository(session).list_assessments(
            tenant_id=tenant_id,
            readiness=readiness,
            limit=limit,
            offset=offset,
        )
        return [_assessment_model_to_contract(row) for row in rows]

    def count_assessments(
        self,
        session: Session,
        *,
        tenant_id: str,
        readiness: QuantumReadinessStatus | None = None,
    ) -> int:
        """Count persisted assessments scoped to tenant_id."""
        return CryptoAssessmentRepository(session).count_assessments(
            tenant_id=tenant_id,
            readiness=readiness,
        )

    def list_algorithms(
        self,
        session: Session | None = None,
        *,
        cryptographic_mode: CryptographicMode | None = None,
        primitive_role: PrimitiveRole | None = None,
    ) -> list[AlgorithmSpec]:
        """List supported algorithm catalog entries from persistence or declarative metadata."""
        specs: list[AlgorithmSpec]
        if session is not None:
            rows = CryptoAlgorithmRepository(session).list_all()
            specs = (
                [_algorithm_model_to_spec(row) for row in rows]
                if rows
                else sorted(
                    ALGORITHM_CATALOG,
                    key=lambda item: (item.algorithm_id, item.parameter_set),
                )
            )
        else:
            specs = sorted(
                ALGORITHM_CATALOG,
                key=lambda item: (item.algorithm_id, item.parameter_set),
            )

        if cryptographic_mode is not None:
            specs = [item for item in specs if item.cryptographic_mode == cryptographic_mode]
        if primitive_role is not None:
            specs = [item for item in specs if item.primitive_role == primitive_role]
        return specs


def _algorithm_model_to_spec(row: CryptoAlgorithmModel) -> AlgorithmSpec:
    return AlgorithmSpec(
        algorithm_id=row.algorithm_id,
        parameter_set=row.parameter_set,
        standard_reference=row.standard_reference,
        primitive_role=PrimitiveRole(row.primitive_role),
        cryptographic_mode=CryptographicMode(row.cryptographic_mode),
        security_purpose=row.security_purpose,
        standardization_status=StandardizationStatus(row.standardization_status),
        oid=row.oid,
        signature_oids=tuple(row.signature_oids),
        curve_name=row.curve_name,
        curve_oid=row.curve_oid,
        tls_named_group_id=row.tls_named_group_id,
        key_size_bits=row.key_size_bits,
        aliases=tuple(row.aliases),
    )


def _policy_model_to_contract(row: CryptoAssessmentPolicyModel) -> PersistedAssessmentPolicy:
    now = datetime.now(UTC)
    return PersistedAssessmentPolicy(
        policy_id=row.id,
        tenant_id=row.tenant_id,
        policy_name=row.policy_name,
        policy_version=row.policy_version,
        is_active=row.is_active,
        policy_config=dict(row.policy_config),
        created_by_actor_id=row.created_by_actor_id,
        created_at=row.created_at or now,
        updated_at=row.updated_at or now,
    )


def _assessment_model_to_contract(row: CryptoAssessmentRecordModel) -> PersistedCryptoAssessment:
    now = datetime.now(UTC)
    result = AlgorithmAssessmentResult(
        normalized_algorithm=row.normalized_algorithm,
        readiness=QuantumReadinessStatus(row.readiness),
        severity=RiskSeverity(row.severity),
        recommended_replacement=row.recommended_replacement,
        rationale=row.rationale,
        primitive_role=PrimitiveRole(row.primitive_role),
        cryptographic_mode=CryptographicMode(row.cryptographic_mode),
        parameter_set=row.parameter_set,
        oid_or_iana_id=row.oid_or_iana_id,
        curve_name=row.curve_name,
        curve_oid=row.curve_oid,
        tls_named_group_id=row.tls_named_group_id,
        signature_scheme=row.signature_scheme,
        signature_oid=row.signature_oid,
        provider_name=row.provider_name,
        provider_version=row.provider_version,
    )
    return PersistedCryptoAssessment(
        assessment_id=row.id,
        tenant_id=row.tenant_id,
        policy_id=row.policy_id,
        algorithm_catalog_id=row.algorithm_catalog_id,
        request_id=row.request_id,
        actor_id=row.actor_id,
        input_algorithm_name=row.input_algorithm_name,
        input_usage_context=row.input_usage_context,
        input_key_size_bits=row.input_key_size_bits,
        result=result,
        evidence_metadata=dict(row.evidence_metadata),
        created_at=row.created_at or now,
        updated_at=row.updated_at or now,
    )
