"""Shared Discovery normalization layer backed by the Crypto Engine public interface."""

from __future__ import annotations

from typing import Any
from uuid import UUID

from app.core.errors import ValidationDomainError
from app.core.sanitization import (
    validate_identifier,
    validate_optional_identifier,
)
from app.modules.crypto_engine import CryptoEngineService, lookup_algorithm
from app.modules.crypto_engine.contracts import (
    AlgorithmAssessmentRequest,
    AlgorithmAssessmentResult,
    CryptoEnginePort,
)
from app.modules.discovery.adapters.base import RawObservedAsset
from app.modules.discovery.contracts import (
    DiscoveredAssetCreate,
    sanitize_discovery_asset_evidence_metadata,
)


class DiscoveryNormalizer:
    """Normalizes adapter observations into validated, engine-assessed discovery assets."""

    def __init__(self, crypto_engine: CryptoEnginePort | None = None) -> None:
        self._crypto_engine: CryptoEnginePort = (
            crypto_engine if crypto_engine is not None else CryptoEngineService()
        )

    def normalize(
        self,
        observation: RawObservedAsset,
        *,
        assessment_policy_id: UUID | None = None,
    ) -> DiscoveredAssetCreate:
        """Validate, sanitize, and evaluate one raw adapter observation via Crypto Engine."""
        source_type = validate_identifier(
            observation.source_type, field_name="source_type", max_length=64
        )
        source_location = validate_identifier(
            observation.source_location, field_name="source_location", max_length=512
        )
        raw_algorithm_name = validate_identifier(
            observation.raw_algorithm_name, field_name="raw_algorithm_name", max_length=128
        )
        usage_context = validate_identifier(
            observation.usage_context, field_name="usage_context", max_length=64
        )

        if observation.is_inferred:
            inference_basis = validate_identifier(
                observation.inference_basis or "",
                field_name="inference_basis",
                max_length=256,
            )
        else:
            if observation.inference_basis is not None:
                raise ValidationDomainError(
                    "inference_basis must be None when is_inferred is False."
                )
            inference_basis = None

        oid_or_iana_id = validate_optional_identifier(
            observation.oid_or_iana_id, field_name="oid_or_iana_id", max_length=128
        )
        curve_name = validate_optional_identifier(
            observation.curve_name, field_name="curve_name", max_length=64
        )
        signature_scheme = validate_optional_identifier(
            observation.signature_scheme, field_name="signature_scheme", max_length=64
        )
        signature_oid = validate_optional_identifier(
            observation.signature_oid, field_name="signature_oid", max_length=128
        )
        tls_version = validate_optional_identifier(
            observation.tls_version, field_name="tls_version", max_length=32
        )
        cipher_suite = validate_optional_identifier(
            observation.cipher_suite, field_name="cipher_suite", max_length=128
        )
        provider_name = validate_optional_identifier(
            observation.provider_name, field_name="provider_name", max_length=64
        )
        provider_version = validate_optional_identifier(
            observation.provider_version, field_name="provider_version", max_length=64
        )

        assessment_request = AlgorithmAssessmentRequest(
            algorithm_name=raw_algorithm_name,
            key_size_bits=observation.key_size_bits,
            usage_context=usage_context,
            primitive_role=observation.primitive_role,
            oid_or_iana_id=oid_or_iana_id,
            curve_name=curve_name,
            signature_scheme=signature_scheme,
            provider_name=provider_name,
            provider_version=provider_version,
        )
        assessment = self._crypto_engine.assess_algorithm(assessment_request)

        normalized_algorithm = validate_identifier(
            assessment.normalized_algorithm,
            field_name="normalized_algorithm",
            max_length=128,
        )
        parameter_set = validate_optional_identifier(
            assessment.parameter_set, field_name="parameter_set", max_length=64
        )
        resolved_oid = validate_optional_identifier(
            assessment.oid_or_iana_id or assessment.tls_named_group_id or oid_or_iana_id,
            field_name="oid_or_iana_id",
            max_length=128,
        )
        resolved_curve = validate_optional_identifier(
            assessment.curve_name or curve_name,
            field_name="curve_name",
            max_length=64,
        )
        resolved_sig_scheme = validate_optional_identifier(
            assessment.signature_scheme or signature_scheme,
            field_name="signature_scheme",
            max_length=64,
        )
        resolved_sig_oid = validate_optional_identifier(
            signature_oid or assessment.signature_oid,
            field_name="signature_oid",
            max_length=128,
        )

        algorithm_family = self._resolve_algorithm_family(assessment)
        evidence_metadata = self._build_evidence_metadata(observation, assessment=assessment)

        recommended_replacement = (
            assessment.recommended_replacement.strip()[:256]
            if assessment.recommended_replacement is not None
            and assessment.recommended_replacement.strip()
            else None
        )

        return DiscoveredAssetCreate(
            asset_type=observation.asset_type,
            source_type=source_type,
            source_location=source_location,
            observed_at=observation.observed_at,
            is_inferred=observation.is_inferred,
            inference_basis=inference_basis,
            raw_algorithm_name=raw_algorithm_name,
            oid_or_iana_id=resolved_oid,
            key_size_bits=observation.key_size_bits,
            curve_name=resolved_curve,
            signature_scheme=resolved_sig_scheme,
            signature_oid=resolved_sig_oid,
            tls_version=tls_version,
            cipher_suite=cipher_suite,
            provider_name=provider_name,
            provider_version=provider_version,
            cert_subject=validate_optional_identifier(
                observation.cert_subject, field_name="cert_subject", max_length=512
            ),
            cert_issuer=validate_optional_identifier(
                observation.cert_issuer, field_name="cert_issuer", max_length=512
            ),
            cert_serial_number=validate_optional_identifier(
                observation.cert_serial_number,
                field_name="cert_serial_number",
                max_length=128,
            ),
            cert_not_before=observation.cert_not_before,
            cert_not_after=observation.cert_not_after,
            cert_sha256_fingerprint=observation.cert_sha256_fingerprint,
            package_name=validate_optional_identifier(
                observation.package_name, field_name="package_name", max_length=256
            ),
            package_version=validate_optional_identifier(
                observation.package_version, field_name="package_version", max_length=64
            ),
            package_ecosystem=validate_optional_identifier(
                observation.package_ecosystem, field_name="package_ecosystem", max_length=32
            ),
            normalized_algorithm=normalized_algorithm,
            algorithm_family=algorithm_family,
            primitive_role=assessment.primitive_role,
            cryptographic_mode=assessment.cryptographic_mode,
            parameter_set=parameter_set,
            readiness=assessment.readiness,
            severity=assessment.severity,
            recommended_replacement=recommended_replacement,
            rationale=assessment.rationale,
            assessment_policy_id=assessment_policy_id,
            evidence_metadata=evidence_metadata,
            cbom_document_context=observation.cbom_document_context,
        )

    def normalize_many(
        self,
        observations: list[RawObservedAsset],
        *,
        assessment_policy_id: UUID | None = None,
    ) -> list[DiscoveredAssetCreate]:
        """Normalize a batch of adapter observations in input order."""
        return [
            self.normalize(item, assessment_policy_id=assessment_policy_id) for item in observations
        ]

    @staticmethod
    def _resolve_algorithm_family(assessment: AlgorithmAssessmentResult) -> str | None:
        spec = lookup_algorithm(
            assessment.normalized_algorithm,
            parameter_set=assessment.parameter_set,
            oid_or_iana_id=assessment.oid_or_iana_id,
        )
        if spec is None:
            return None
        return spec.algorithm_id[:64]

    @staticmethod
    def _build_evidence_metadata(
        observation: RawObservedAsset,
        *,
        assessment: AlgorithmAssessmentResult,
    ) -> dict[str, Any]:
        combined: dict[str, Any] = dict(observation.evidence_metadata)
        combined.setdefault("usage_context", observation.usage_context)
        if observation.bom_ref is not None:
            combined.setdefault("asset_ref", observation.bom_ref)
        if observation.related_refs:
            combined.setdefault("related_asset_refs", list(observation.related_refs))
        if assessment.curve_oid is not None:
            combined.setdefault("curve_oid", assessment.curve_oid)
        if assessment.tls_named_group_id is not None:
            combined.setdefault("tls_named_group_id", assessment.tls_named_group_id)
        return sanitize_discovery_asset_evidence_metadata(combined, field_label="evidence_metadata")
