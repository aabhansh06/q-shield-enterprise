"""Cryptographic Engine module.

Allowed module dependencies: audit.
"""

from app.modules.crypto_engine.contracts import (
    AlgorithmAssessmentRequest,
    AlgorithmAssessmentResult,
    CryptoEnginePort,
    PersistedAssessmentPolicy,
    PersistedCryptoAssessment,
)
from app.modules.crypto_engine.policy import DEFAULT_ASSESSMENT_POLICY, AssessmentPolicy
from app.modules.crypto_engine.registry import (
    ALGORITHM_CATALOG,
    EC_CURVE_CATALOG,
    ECDSA_SIGNATURE_SCHEME_CATALOG,
    AlgorithmSpec,
    EcCurveSpec,
    EcdsaSignatureSchemeSpec,
    StandardizationStatus,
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
from app.modules.crypto_engine.service import CryptoEngineService

__all__ = [
    "ALGORITHM_CATALOG",
    "DEFAULT_ASSESSMENT_POLICY",
    "ECDSA_SIGNATURE_SCHEME_CATALOG",
    "EC_CURVE_CATALOG",
    "AlgorithmAssessmentRequest",
    "AlgorithmAssessmentResult",
    "AlgorithmSpec",
    "AssessmentPolicy",
    "AssessmentPolicyRepository",
    "CryptoAlgorithmRepository",
    "CryptoAssessmentRepository",
    "CryptoEnginePort",
    "CryptoEngineService",
    "EcCurveSpec",
    "EcdsaSignatureSchemeSpec",
    "PersistedAssessmentPolicy",
    "PersistedCryptoAssessment",
    "StandardizationStatus",
    "lookup_algorithm",
    "lookup_ec_curve",
    "lookup_ecdsa_signature_scheme",
    "normalize_identifier",
]
