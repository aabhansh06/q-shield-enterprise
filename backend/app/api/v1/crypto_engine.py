"""API v1 REST endpoints for the Cryptographic Engine module."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from app.api.v1.audit import build_audit_service
from app.api.v1.schemas.crypto_engine import (
    AlgorithmCatalogResponse,
    AssessmentListResponse,
    CreateAssessmentPolicyRequest,
    CreateCryptoAssessmentRequest,
    PolicyListResponse,
)
from app.core.auth import AuthenticatedPrincipal, require_permissions
from app.core.errors import ValidationDomainError
from app.core.logging import request_id_var
from app.core.security import normalize_request_id
from app.db.session import get_db
from app.domain.types import (
    CorrelationContext,
    CryptographicMode,
    PrimitiveRole,
    QuantumReadinessStatus,
)
from app.modules.crypto_engine import (
    CryptoEngineService,
    PersistedAssessmentPolicy,
    PersistedCryptoAssessment,
)
from app.schemas.common import ErrorResponse

router = APIRouter(
    prefix="/crypto",
    tags=["crypto-engine"],
    responses={
        status.HTTP_401_UNAUTHORIZED: {"model": ErrorResponse},
        status.HTTP_403_FORBIDDEN: {"model": ErrorResponse},
    },
)


def _get_crypto_service(
    request: Request,
    db: Session = Depends(get_db),
) -> CryptoEngineService:
    return CryptoEngineService(audit_port=build_audit_service(db, request))


def _correlation_context_for(principal: AuthenticatedPrincipal) -> CorrelationContext:
    return CorrelationContext(
        request_id=normalize_request_id(request_id_var.get("-")),
        actor_id=principal.actor_id,
    )


@router.post(
    "/assessments",
    response_model=PersistedCryptoAssessment,
    status_code=status.HTTP_201_CREATED,
    summary="Evaluate and persist a cryptographic algorithm assessment",
    responses={
        status.HTTP_404_NOT_FOUND: {"model": ErrorResponse},
        status.HTTP_422_UNPROCESSABLE_CONTENT: {"model": ErrorResponse},
    },
)
def create_assessment(
    body: CreateCryptoAssessmentRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("crypto:assess:write")),
    db: Session = Depends(get_db),
    service: CryptoEngineService = Depends(_get_crypto_service),
) -> PersistedCryptoAssessment:
    """Assess a primitive against policy and persist the finding for the tenant."""
    return service.assess_and_persist(
        db,
        body.to_assessment_request(),
        tenant_id=principal.tenant_id,
        context=_correlation_context_for(principal),
        policy_id=body.policy_id,
        evidence_metadata=body.evidence_metadata,
    )


@router.get(
    "/assessments/{assessment_id}",
    response_model=PersistedCryptoAssessment,
    summary="Retrieve a cryptographic assessment by ID",
    responses={
        status.HTTP_404_NOT_FOUND: {"model": ErrorResponse},
    },
)
def get_assessment(
    assessment_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permissions("crypto:assess:read")),
    db: Session = Depends(get_db),
    service: CryptoEngineService = Depends(_get_crypto_service),
) -> PersistedCryptoAssessment:
    """Fetch a single persisted assessment strictly within the authenticated tenant."""
    return service.get_assessment(
        db,
        assessment_id,
        tenant_id=principal.tenant_id,
    )


@router.get(
    "/assessments",
    response_model=AssessmentListResponse,
    summary="List cryptographic assessments for the authenticated tenant",
    responses={
        status.HTTP_422_UNPROCESSABLE_CONTENT: {"model": ErrorResponse},
    },
)
def list_assessments(
    readiness: QuantumReadinessStatus | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(require_permissions("crypto:assess:read")),
    db: Session = Depends(get_db),
    service: CryptoEngineService = Depends(_get_crypto_service),
) -> AssessmentListResponse:
    """List paginated assessments strictly scoped to the authenticated tenant."""
    items = service.list_assessments(
        db,
        tenant_id=principal.tenant_id,
        readiness=readiness,
        limit=limit,
        offset=offset,
    )
    total = service.count_assessments(
        db,
        tenant_id=principal.tenant_id,
        readiness=readiness,
    )
    return AssessmentListResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
    )


@router.post(
    "/policies",
    response_model=PersistedAssessmentPolicy,
    status_code=status.HTTP_201_CREATED,
    summary="Create a versioned cryptographic assessment policy",
    responses={
        status.HTTP_409_CONFLICT: {"model": ErrorResponse},
        status.HTTP_422_UNPROCESSABLE_CONTENT: {"model": ErrorResponse},
    },
)
def create_policy_version(
    body: CreateAssessmentPolicyRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("crypto:policy:write")),
    db: Session = Depends(get_db),
    service: CryptoEngineService = Depends(_get_crypto_service),
) -> PersistedAssessmentPolicy:
    """Persist a new policy version for the authenticated tenant."""
    return service.save_policy_version(
        db,
        tenant_id=principal.tenant_id,
        policy=body.policy,
        actor_id=principal.actor_id,
        activate=body.activate,
    )


@router.get(
    "/policies",
    response_model=PolicyListResponse,
    summary="List policy versions for the authenticated tenant",
    responses={
        status.HTTP_422_UNPROCESSABLE_CONTENT: {"model": ErrorResponse},
    },
)
def list_policy_versions(
    policy_name: str | None = Query(default=None, min_length=1, max_length=128),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(require_permissions("crypto:policy:read")),
    db: Session = Depends(get_db),
    service: CryptoEngineService = Depends(_get_crypto_service),
) -> PolicyListResponse:
    """List paginated versioned policies owned by the authenticated tenant (newest first)."""
    cleaned_name: str | None = None
    if policy_name is not None:
        cleaned_name = policy_name.strip()
        if not cleaned_name or any(ch in policy_name for ch in ("\r", "\n", "\x00")):
            raise ValidationDomainError("policy_name must be a valid non-empty identifier.")
    items = service.list_policy_versions(
        db,
        tenant_id=principal.tenant_id,
        policy_name=cleaned_name,
        limit=limit,
        offset=offset,
    )
    total = service.count_policy_versions(
        db,
        tenant_id=principal.tenant_id,
        policy_name=cleaned_name,
    )
    return PolicyListResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/algorithms",
    response_model=AlgorithmCatalogResponse,
    summary="List supported cryptographic algorithm catalog entries",
)
def list_algorithms(
    cryptographic_mode: CryptographicMode | None = Query(default=None),
    primitive_role: PrimitiveRole | None = Query(default=None),
    _principal: AuthenticatedPrincipal = Depends(require_permissions("crypto:algorithm:read")),
    db: Session = Depends(get_db),
    service: CryptoEngineService = Depends(_get_crypto_service),
) -> AlgorithmCatalogResponse:
    """Return supported classical, hybrid, and post-quantum algorithm catalog entries."""
    items = service.list_algorithms(
        db,
        cryptographic_mode=cryptographic_mode,
        primitive_role=primitive_role,
    )
    return AlgorithmCatalogResponse(items=items, total=len(items))
