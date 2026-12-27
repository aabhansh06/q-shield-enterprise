"""Versioned REST API endpoints for the HNDL Risk Assessment Engine."""

from __future__ import annotations

from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from app.api.v1.audit import build_audit_service
from app.api.v1.schemas.risk_engine import (
    CreateHndlPolicyRequest,
    HndlAssessmentListResponse,
    HndlFindingListResponse,
    HndlPolicyListResponse,
)
from app.core.auth import AuthenticatedPrincipal, require_permissions
from app.core.logging import request_id_var
from app.db.session import get_db
from app.domain.types import QuantumReadinessStatus, RiskSeverity
from app.modules.risk_engine import (
    ConfidenceLevel,
    HndlAssessmentComparison,
    HndlAssessmentStatus,
    HndlExposureCategory,
    HndlReassessmentRequest,
    HndlRiskAssessment,
    HndlRiskAssessmentRequest,
    HndlRiskAssessmentSummary,
    HndlRiskService,
    PersistedHndlPolicy,
)
from app.schemas.common import ErrorResponse

router = APIRouter(
    prefix="/risk/hndl",
    tags=["hndl-risk"],
    responses={
        401: {"model": ErrorResponse, "description": "Authentication required or invalid."},
        403: {"model": ErrorResponse, "description": "Insufficient permissions."},
    },
)


def _get_hndl_risk_service(
    request: Request,
    db: Session = Depends(get_db),
) -> HndlRiskService:
    """Provide the stateless HNDL Risk service facade for request handlers."""
    return HndlRiskService(audit_port=build_audit_service(db, request))


def _resolve_request_id(explicit: str | None) -> str | None:
    if explicit is not None:
        return explicit
    ctx_req_id = request_id_var.get("-")
    return ctx_req_id if ctx_req_id != "-" else None


@router.post(
    "/policies",
    response_model=PersistedHndlPolicy,
    status_code=status.HTTP_201_CREATED,
    summary="Create a versioned HNDL risk policy",
    responses={
        409: {"model": ErrorResponse, "description": "Policy version conflict."},
        422: {"model": ErrorResponse, "description": "Invalid policy configuration."},
    },
)
def create_hndl_policy(
    payload: CreateHndlPolicyRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("risk:policy:write")),
    db: Session = Depends(get_db),
    service: HndlRiskService = Depends(_get_hndl_risk_service),
) -> PersistedHndlPolicy:
    """Persist an immutable versioned HNDL risk policy for the authenticated tenant."""
    return service.create_policy_version(
        tenant_id=principal.tenant_id,
        policy=payload.policy,
        is_active=payload.is_active,
        actor_id=principal.actor_id,
        request_id=_resolve_request_id(None),
        session=db,
    )


@router.get(
    "/policies",
    response_model=HndlPolicyListResponse,
    summary="List HNDL risk policy versions for the authenticated tenant",
    responses={
        422: {"model": ErrorResponse, "description": "Invalid pagination or filter inputs."},
    },
)
def list_hndl_policies(
    policy_name: str | None = Query(default=None, min_length=1, max_length=128),
    is_active: bool | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(require_permissions("risk:policy:read")),
    db: Session = Depends(get_db),
    service: HndlRiskService = Depends(_get_hndl_risk_service),
) -> HndlPolicyListResponse:
    """List tenant-scoped HNDL policy versions with bounded pagination."""
    items = service.list_policies(
        tenant_id=principal.tenant_id,
        policy_name=policy_name,
        is_active=is_active,
        limit=limit,
        offset=offset,
        session=db,
    )
    total = service.count_policies(
        tenant_id=principal.tenant_id,
        policy_name=policy_name,
        is_active=is_active,
        session=db,
    )
    return HndlPolicyListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get(
    "/policies/{policy_id}",
    response_model=PersistedHndlPolicy,
    summary="Retrieve a tenant HNDL risk policy version by ID",
    responses={
        404: {"model": ErrorResponse, "description": "Policy not found."},
        422: {"model": ErrorResponse, "description": "Invalid policy identifier."},
    },
)
def get_hndl_policy(
    policy_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permissions("risk:policy:read")),
    db: Session = Depends(get_db),
    service: HndlRiskService = Depends(_get_hndl_risk_service),
) -> PersistedHndlPolicy:
    """Retrieve a single tenant-scoped HNDL policy version."""
    return service.get_policy(
        policy_id=policy_id,
        tenant_id=principal.tenant_id,
        session=db,
    )


@router.post(
    "/assessments",
    response_model=HndlRiskAssessment,
    status_code=status.HTTP_201_CREATED,
    summary="Run an HNDL risk assessment against a Discovery snapshot or asset",
    responses={
        404: {"model": ErrorResponse, "description": "Snapshot, asset, or policy not found."},
        409: {"model": ErrorResponse, "description": "Duplicate assessment request_id."},
        422: {"model": ErrorResponse, "description": "Invalid assessment request."},
    },
)
def create_hndl_assessment(
    payload: HndlRiskAssessmentRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("risk:assess:write")),
    db: Session = Depends(get_db),
    service: HndlRiskService = Depends(_get_hndl_risk_service),
) -> HndlRiskAssessment:
    """Execute and persist an evidence-based HNDL risk assessment for the tenant."""
    effective_request = payload.model_copy(
        update={"request_id": _resolve_request_id(payload.request_id)}
    )
    return service.create_assessment(
        tenant_id=principal.tenant_id,
        request=effective_request,
        actor_id=principal.actor_id,
        include_findings=False,
        session=db,
    )


@router.get(
    "/assessments",
    response_model=HndlAssessmentListResponse,
    summary="List HNDL risk assessments for the authenticated tenant",
    responses={
        422: {"model": ErrorResponse, "description": "Invalid pagination or filter inputs."},
    },
)
def list_hndl_assessments(
    snapshot_id: UUID | None = Query(default=None),
    status_filter: HndlAssessmentStatus | None = Query(default=None, alias="status"),
    policy_id: UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(require_permissions("risk:assess:read")),
    db: Session = Depends(get_db),
    service: HndlRiskService = Depends(_get_hndl_risk_service),
) -> HndlAssessmentListResponse:
    """List paginated HNDL risk assessments scoped to the authenticated tenant."""
    items = service.list_assessments(
        tenant_id=principal.tenant_id,
        snapshot_id=snapshot_id,
        status=status_filter,
        policy_id=policy_id,
        limit=limit,
        offset=offset,
        session=db,
    )
    total = service.count_assessments(
        tenant_id=principal.tenant_id,
        snapshot_id=snapshot_id,
        status=status_filter,
        policy_id=policy_id,
        session=db,
    )
    return HndlAssessmentListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get(
    "/assessments/compare",
    response_model=HndlAssessmentComparison,
    summary="Compare two historical HNDL risk assessments for the tenant",
    responses={
        404: {"model": ErrorResponse, "description": "Baseline or target assessment not found."},
        422: {"model": ErrorResponse, "description": "Invalid assessment identifiers."},
    },
)
def compare_hndl_assessments(
    baseline_assessment_id: UUID = Query(...),
    target_assessment_id: UUID = Query(...),
    principal: AuthenticatedPrincipal = Depends(require_permissions("risk:assess:read")),
    db: Session = Depends(get_db),
    service: HndlRiskService = Depends(_get_hndl_risk_service),
) -> HndlAssessmentComparison:
    """Compare successive HNDL assessments to detect new, resolved, or shifted risks."""
    return service.compare_assessments(
        tenant_id=principal.tenant_id,
        baseline_assessment_id=baseline_assessment_id,
        target_assessment_id=target_assessment_id,
        session=db,
    )


@router.get(
    "/assessments/{assessment_id}",
    response_model=HndlRiskAssessment,
    summary="Retrieve an HNDL risk assessment by ID",
    responses={
        404: {"model": ErrorResponse, "description": "Assessment not found."},
        422: {"model": ErrorResponse, "description": "Invalid assessment identifier."},
    },
)
def get_hndl_assessment(
    assessment_id: UUID,
    include_findings: bool = Query(default=False),
    principal: AuthenticatedPrincipal = Depends(require_permissions("risk:assess:read")),
    db: Session = Depends(get_db),
    service: HndlRiskService = Depends(_get_hndl_risk_service),
) -> HndlRiskAssessment:
    """Retrieve a single tenant-scoped HNDL risk assessment."""
    return service.get_assessment(
        assessment_id=assessment_id,
        tenant_id=principal.tenant_id,
        include_findings=include_findings,
        session=db,
    )


@router.get(
    "/assessments/{assessment_id}/findings",
    response_model=HndlFindingListResponse,
    summary="List paginated asset-level HNDL findings for an assessment",
    responses={
        404: {"model": ErrorResponse, "description": "Assessment not found."},
        422: {"model": ErrorResponse, "description": "Invalid pagination or filter inputs."},
    },
)
def list_hndl_findings(
    assessment_id: UUID,
    severity: RiskSeverity | None = Query(default=None),
    exposure_category: HndlExposureCategory | None = Query(default=None),
    confidence_level: ConfidenceLevel | None = Query(default=None),
    readiness: QuantumReadinessStatus | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(require_permissions("risk:assess:read")),
    db: Session = Depends(get_db),
    service: HndlRiskService = Depends(_get_hndl_risk_service),
) -> HndlFindingListResponse:
    """List paginated asset-level HNDL findings scoped to the authenticated tenant."""
    items = service.list_findings(
        assessment_id=assessment_id,
        tenant_id=principal.tenant_id,
        severity=severity,
        exposure_category=exposure_category,
        confidence_level=confidence_level,
        readiness=readiness,
        limit=limit,
        offset=offset,
        session=db,
    )
    total = service.count_findings(
        assessment_id=assessment_id,
        tenant_id=principal.tenant_id,
        severity=severity,
        exposure_category=exposure_category,
        confidence_level=confidence_level,
        readiness=readiness,
        session=db,
    )
    return HndlFindingListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get(
    "/assessments/{assessment_id}/summary",
    response_model=HndlRiskAssessmentSummary,
    summary="Retrieve non-collapsed HNDL risk dimension and recommendation summary",
    responses={
        404: {"model": ErrorResponse, "description": "Assessment not found."},
        422: {"model": ErrorResponse, "description": "Invalid assessment identifier."},
    },
)
def get_hndl_assessment_summary(
    assessment_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permissions("risk:assess:read")),
    db: Session = Depends(get_db),
    service: HndlRiskService = Depends(_get_hndl_risk_service),
) -> HndlRiskAssessmentSummary:
    """Retrieve independent dimension averages/maxima and prioritized recommendations."""
    return service.get_risk_summary(
        assessment_id=assessment_id,
        tenant_id=principal.tenant_id,
        session=db,
    )


@router.post(
    "/assessments/{assessment_id}/reassess",
    response_model=HndlRiskAssessment,
    status_code=status.HTTP_201_CREATED,
    summary="Reassess a historical HNDL assessment with updated policy or evidence",
    responses={
        404: {"model": ErrorResponse, "description": "Assessment or policy not found."},
        409: {"model": ErrorResponse, "description": "Duplicate reassessment request_id."},
        422: {"model": ErrorResponse, "description": "Invalid reassessment inputs."},
    },
)
def reassess_hndl_assessment(
    assessment_id: UUID,
    payload: HndlReassessmentRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("risk:assess:reassess")),
    db: Session = Depends(get_db),
    service: HndlRiskService = Depends(_get_hndl_risk_service),
) -> HndlRiskAssessment:
    """Trigger an authorized HNDL reassessment preserving historical lineage."""
    effective_req = payload.model_copy(
        update={"request_id": _resolve_request_id(payload.request_id)}
    )
    return service.reassess(
        tenant_id=principal.tenant_id,
        source_assessment_id=assessment_id,
        request=effective_req,
        actor_id=principal.actor_id,
        include_findings=False,
        session=db,
    )
