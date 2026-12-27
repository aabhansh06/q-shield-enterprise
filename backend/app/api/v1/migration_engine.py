"""Versioned REST API endpoints for PQC Migration Planning & Crypto Agility."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from app.api.v1.audit import build_audit_service
from app.api.v1.schemas.migration_engine import (
    CreateCryptoAgilityProfileRequest,
    CreateMigrationPolicyRequest,
    CryptoAgilityProfileListResponse,
    MigrationBlockerListResponse,
    MigrationDecisionListResponse,
    MigrationPlanListResponse,
    MigrationPlanVersionListResponse,
    MigrationPolicyListResponse,
)
from app.core.auth import AuthenticatedPrincipal, require_permissions
from app.core.logging import request_id_var
from app.db.session import get_db
from app.domain.types import RiskSeverity
from app.modules.administration import DatabaseTenantGovernancePort
from app.modules.migration_engine import (
    BlockerCategory,
    CreateMigrationPlanRequest,
    MigrationAssessmentPreview,
    MigrationAssessmentRequest,
    MigrationBlockerRecord,
    MigrationDecisionType,
    MigrationDependencyGraph,
    MigrationPlanComparison,
    MigrationPlanningService,
    MigrationPlanRecord,
    MigrationPlanStatus,
    MigrationStage,
    PersistedCryptoAgilityProfile,
    PersistedMigrationPolicy,
    PlanComparisonSelector,
    RefreshMigrationPlanRequest,
    ResolveMigrationBlockerRequest,
    TransitionMigrationPlanRequest,
)
from app.schemas.common import ErrorResponse

router = APIRouter(
    prefix="/migrations",
    tags=["pqc-migration"],
    responses={
        401: {"model": ErrorResponse, "description": "Authentication required or invalid."},
        403: {"model": ErrorResponse, "description": "Insufficient permissions."},
    },
)


def _get_migration_service(
    request: Request,
    db: Session = Depends(get_db),
) -> MigrationPlanningService:
    """Provide the stateless PQC migration planning facade for HTTP handlers."""
    return MigrationPlanningService(
        governance_port=DatabaseTenantGovernancePort(),
        audit_port=build_audit_service(db, request),
    )


def _resolve_request_id(explicit: str | None) -> str | None:
    if explicit is not None:
        return explicit
    ctx_req = request_id_var.get("-")
    return ctx_req if ctx_req != "-" else None


@router.post(
    "/policies",
    response_model=PersistedMigrationPolicy,
    status_code=status.HTTP_201_CREATED,
    summary="Create an immutable versioned PQC migration policy",
    responses={
        409: {"model": ErrorResponse, "description": "Policy version conflict."},
        422: {"model": ErrorResponse, "description": "Invalid migration policy."},
    },
)
def create_migration_policy(
    payload: CreateMigrationPolicyRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("migration:policy:write")),
    db: Session = Depends(get_db),
    service: MigrationPlanningService = Depends(_get_migration_service),
) -> PersistedMigrationPolicy:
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
    response_model=MigrationPolicyListResponse,
    summary="List PQC migration policy versions for the authenticated tenant",
)
def list_migration_policies(
    policy_name: str | None = Query(default=None, min_length=1, max_length=128),
    is_active: bool | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(require_permissions("migration:policy:read")),
    db: Session = Depends(get_db),
    service: MigrationPlanningService = Depends(_get_migration_service),
) -> MigrationPolicyListResponse:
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
    return MigrationPolicyListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get(
    "/policies/{policy_id}",
    response_model=PersistedMigrationPolicy,
    summary="Retrieve a tenant PQC migration policy version",
    responses={404: {"model": ErrorResponse, "description": "Policy not found."}},
)
def get_migration_policy(
    policy_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permissions("migration:policy:read")),
    db: Session = Depends(get_db),
    service: MigrationPlanningService = Depends(_get_migration_service),
) -> PersistedMigrationPolicy:
    return service.get_policy(policy_id=policy_id, tenant_id=principal.tenant_id, session=db)


@router.post(
    "/agility-profiles",
    response_model=PersistedCryptoAgilityProfile,
    status_code=status.HTTP_201_CREATED,
    summary="Create an immutable crypto-agility lifecycle & provider capability profile",
    responses={
        409: {"model": ErrorResponse, "description": "Agility profile version conflict."},
        422: {"model": ErrorResponse, "description": "Invalid crypto agility profile."},
    },
)
def create_agility_profile(
    payload: CreateCryptoAgilityProfileRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("migration:policy:write")),
    db: Session = Depends(get_db),
    service: MigrationPlanningService = Depends(_get_migration_service),
) -> PersistedCryptoAgilityProfile:
    return service.create_agility_profile(
        tenant_id=principal.tenant_id,
        profile=payload.profile,
        is_active=payload.is_active,
        actor_id=principal.actor_id,
        request_id=_resolve_request_id(None),
        session=db,
    )


@router.get(
    "/agility-profiles",
    response_model=CryptoAgilityProfileListResponse,
    summary="List crypto-agility profiles for the authenticated tenant",
)
def list_agility_profiles(
    profile_name: str | None = Query(default=None, min_length=1, max_length=128),
    is_active: bool | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(require_permissions("migration:policy:read")),
    db: Session = Depends(get_db),
    service: MigrationPlanningService = Depends(_get_migration_service),
) -> CryptoAgilityProfileListResponse:
    items = service.list_agility_profiles(
        tenant_id=principal.tenant_id,
        profile_name=profile_name,
        is_active=is_active,
        limit=limit,
        offset=offset,
        session=db,
    )
    total = service.count_agility_profiles(
        tenant_id=principal.tenant_id,
        profile_name=profile_name,
        is_active=is_active,
        session=db,
    )
    return CryptoAgilityProfileListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get(
    "/agility-profiles/{profile_id}",
    response_model=PersistedCryptoAgilityProfile,
    summary="Retrieve a tenant crypto-agility profile version",
    responses={404: {"model": ErrorResponse, "description": "Agility profile not found."}},
)
def get_agility_profile(
    profile_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permissions("migration:policy:read")),
    db: Session = Depends(get_db),
    service: MigrationPlanningService = Depends(_get_migration_service),
) -> PersistedCryptoAgilityProfile:
    return service.get_agility_profile(
        profile_id=profile_id, tenant_id=principal.tenant_id, session=db
    )


@router.post(
    "/assess",
    response_model=MigrationAssessmentPreview,
    summary="Run a policy-driven PQC migration assessment preview for a CBOM snapshot",
    responses={
        404: {"model": ErrorResponse, "description": "Snapshot, risk run, or policy not found."},
        422: {"model": ErrorResponse, "description": "Invalid migration assessment inputs."},
    },
)
def assess_migration(
    payload: MigrationAssessmentRequest,
    include_details: Annotated[bool, Query()] = True,
    max_inline_items: Annotated[int, Query(ge=0, le=200)] = 50,
    principal: AuthenticatedPrincipal = Depends(require_permissions("migration:plan:write")),
    db: Session = Depends(get_db),
    service: MigrationPlanningService = Depends(_get_migration_service),
) -> MigrationAssessmentPreview:
    return service.assess_snapshot_migration(
        tenant_id=principal.tenant_id,
        request=payload,
        include_details=include_details,
        max_inline_items=max_inline_items,
        session=db,
    )


@router.post(
    "/plans",
    response_model=MigrationPlanRecord,
    status_code=status.HTTP_201_CREATED,
    summary="Create and persist a versioned PQC migration plan",
    responses={
        404: {"model": ErrorResponse, "description": "Referenced snapshot/risk/policy not found."},
        409: {"model": ErrorResponse, "description": "Duplicate plan request_id."},
        422: {"model": ErrorResponse, "description": "Invalid plan request."},
    },
)
def create_migration_plan(
    payload: CreateMigrationPlanRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("migration:plan:write")),
    db: Session = Depends(get_db),
    service: MigrationPlanningService = Depends(_get_migration_service),
) -> MigrationPlanRecord:
    effective_req = payload.model_copy(
        update={"request_id": _resolve_request_id(payload.request_id)}
    )
    return service.create_plan(
        tenant_id=principal.tenant_id,
        request=effective_req,
        actor_id=principal.actor_id,
        session=db,
    )


@router.get(
    "/plans",
    response_model=MigrationPlanListResponse,
    summary="List PQC migration plans for the authenticated tenant",
)
def list_migration_plans(
    snapshot_id: UUID | None = Query(default=None),
    status_filter: MigrationPlanStatus | None = Query(default=None, alias="status"),
    reassessment_required: bool | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(require_permissions("migration:plan:read")),
    db: Session = Depends(get_db),
    service: MigrationPlanningService = Depends(_get_migration_service),
) -> MigrationPlanListResponse:
    items = service.list_plans(
        tenant_id=principal.tenant_id,
        snapshot_id=snapshot_id,
        status=status_filter,
        reassessment_required=reassessment_required,
        limit=limit,
        offset=offset,
        session=db,
    )
    total = service.count_plans(
        tenant_id=principal.tenant_id,
        snapshot_id=snapshot_id,
        status=status_filter,
        reassessment_required=reassessment_required,
        session=db,
    )
    return MigrationPlanListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get(
    "/plans/compare",
    response_model=MigrationPlanComparison,
    summary="Compare two historical tenant-owned migration plan versions",
    responses={
        404: {"model": ErrorResponse, "description": "Baseline or target plan version not found."},
        422: {"model": ErrorResponse, "description": "Invalid plan comparison selector."},
    },
)
def compare_migration_plans(
    baseline_plan_id: UUID = Query(...),
    target_plan_id: UUID = Query(...),
    baseline_version: Annotated[int | None, Query(ge=1)] = None,
    target_version: Annotated[int | None, Query(ge=1)] = None,
    delta_limit: Annotated[int, Query(ge=1, le=200)] = 200,
    delta_offset: Annotated[int, Query(ge=0)] = 0,
    principal: AuthenticatedPrincipal = Depends(require_permissions("migration:plan:read")),
    db: Session = Depends(get_db),
    service: MigrationPlanningService = Depends(_get_migration_service),
) -> MigrationPlanComparison:
    selector = PlanComparisonSelector(
        baseline_plan_id=baseline_plan_id,
        target_plan_id=target_plan_id,
        baseline_version=baseline_version,
        target_version=target_version,
    )
    return service.compare_plan_versions(
        tenant_id=principal.tenant_id,
        baseline_plan_id=selector.baseline_plan_id,
        target_plan_id=selector.target_plan_id,
        baseline_version=selector.baseline_version,
        target_version=selector.target_version,
        delta_limit=delta_limit,
        delta_offset=delta_offset,
        session=db,
    )


@router.get(
    "/plans/{plan_id}",
    response_model=MigrationPlanRecord,
    summary="Retrieve a tenant PQC migration plan",
    responses={404: {"model": ErrorResponse, "description": "Migration plan not found."}},
)
def get_migration_plan(
    plan_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permissions("migration:plan:read")),
    db: Session = Depends(get_db),
    service: MigrationPlanningService = Depends(_get_migration_service),
) -> MigrationPlanRecord:
    return service.get_plan(plan_id=plan_id, tenant_id=principal.tenant_id, session=db)


@router.post(
    "/plans/{plan_id}/transition",
    response_model=MigrationPlanRecord,
    summary="Transition migration plan lifecycle state/stage under policy controls",
    responses={
        404: {"model": ErrorResponse, "description": "Migration plan not found."},
        409: {"model": ErrorResponse, "description": "Illegal plan transition or open blockers."},
    },
)
def transition_migration_plan(
    plan_id: UUID,
    payload: TransitionMigrationPlanRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("migration:plan:update")),
    db: Session = Depends(get_db),
    service: MigrationPlanningService = Depends(_get_migration_service),
) -> MigrationPlanRecord:
    return service.transition_plan_status(
        tenant_id=principal.tenant_id,
        plan_id=plan_id,
        request=payload,
        actor_id=principal.actor_id,
        request_id=_resolve_request_id(None),
        session=db,
    )


@router.post(
    "/plans/{plan_id}/refresh",
    response_model=MigrationPlanRecord,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new immutable plan version from updated snapshot, risk, or policy",
    responses={
        404: {"model": ErrorResponse, "description": "Plan, snapshot, or policy not found."},
        409: {"model": ErrorResponse, "description": "Duplicate refresh or terminal plan state."},
    },
)
def refresh_migration_plan(
    plan_id: UUID,
    payload: RefreshMigrationPlanRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("migration:plan:update")),
    db: Session = Depends(get_db),
    service: MigrationPlanningService = Depends(_get_migration_service),
) -> MigrationPlanRecord:
    effective_req = payload.model_copy(
        update={"request_id": _resolve_request_id(payload.request_id)}
    )
    return service.refresh_plan(
        tenant_id=principal.tenant_id,
        plan_id=plan_id,
        request=effective_req,
        actor_id=principal.actor_id,
        session=db,
    )


@router.post(
    "/plans/{plan_id}/check-staleness",
    response_model=MigrationPlanRecord,
    summary="Check whether newer CBOM or HNDL evidence marks this migration plan stale",
    responses={404: {"model": ErrorResponse, "description": "Migration plan not found."}},
)
def check_migration_plan_staleness(
    plan_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permissions("migration:plan:update")),
    db: Session = Depends(get_db),
    service: MigrationPlanningService = Depends(_get_migration_service),
) -> MigrationPlanRecord:
    return service.check_plan_staleness(
        tenant_id=principal.tenant_id,
        plan_id=plan_id,
        actor_id=principal.actor_id,
        request_id=_resolve_request_id(None),
        session=db,
    )


@router.get(
    "/plans/{plan_id}/versions",
    response_model=MigrationPlanVersionListResponse,
    summary="List immutable historical versions of a migration plan",
    responses={404: {"model": ErrorResponse, "description": "Migration plan not found."}},
)
def list_migration_plan_versions(
    plan_id: UUID,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(require_permissions("migration:plan:read")),
    db: Session = Depends(get_db),
    service: MigrationPlanningService = Depends(_get_migration_service),
) -> MigrationPlanVersionListResponse:
    items = service.list_plan_versions(
        plan_id=plan_id, tenant_id=principal.tenant_id, limit=limit, offset=offset, session=db
    )
    total = service.count_plan_versions(plan_id=plan_id, tenant_id=principal.tenant_id, session=db)
    return MigrationPlanVersionListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get(
    "/plans/{plan_id}/decisions",
    response_model=MigrationDecisionListResponse,
    summary="List paginated asset-level migration decisions for a plan version",
    responses={404: {"model": ErrorResponse, "description": "Migration plan version not found."}},
)
def list_migration_decisions(
    plan_id: UUID,
    version_number: int | None = Query(default=None, ge=1),
    decision: MigrationDecisionType | None = Query(default=None),
    stage: MigrationStage | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(require_permissions("migration:plan:read")),
    db: Session = Depends(get_db),
    service: MigrationPlanningService = Depends(_get_migration_service),
) -> MigrationDecisionListResponse:
    items = service.list_decisions(
        plan_id=plan_id,
        tenant_id=principal.tenant_id,
        version_number=version_number,
        decision=decision,
        stage=stage,
        limit=limit,
        offset=offset,
        session=db,
    )
    total = service.count_decisions(
        plan_id=plan_id,
        tenant_id=principal.tenant_id,
        version_number=version_number,
        decision=decision,
        stage=stage,
        session=db,
    )
    return MigrationDecisionListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get(
    "/plans/{plan_id}/dependencies",
    response_model=MigrationDependencyGraph,
    summary="Retrieve the evidence-backed cryptographic dependency graph for a plan version",
    responses={404: {"model": ErrorResponse, "description": "Migration plan version not found."}},
)
def get_migration_dependency_graph(
    plan_id: UUID,
    version_number: Annotated[int | None, Query(ge=1)] = None,
    edge_limit: Annotated[int, Query(ge=1, le=200)] = 200,
    edge_offset: Annotated[int, Query(ge=0)] = 0,
    principal: AuthenticatedPrincipal = Depends(require_permissions("migration:plan:read")),
    db: Session = Depends(get_db),
    service: MigrationPlanningService = Depends(_get_migration_service),
) -> MigrationDependencyGraph:
    return service.get_dependency_graph(
        plan_id=plan_id,
        tenant_id=principal.tenant_id,
        version_number=version_number,
        edge_limit=edge_limit,
        edge_offset=edge_offset,
        session=db,
    )


@router.get(
    "/plans/{plan_id}/blockers",
    response_model=MigrationBlockerListResponse,
    summary="List paginated migration blockers for a plan version",
    responses={404: {"model": ErrorResponse, "description": "Migration plan version not found."}},
)
def list_migration_blockers(
    plan_id: UUID,
    version_number: int | None = Query(default=None, ge=1),
    severity: RiskSeverity | None = Query(default=None),
    category: BlockerCategory | None = Query(default=None),
    is_resolved: bool | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(require_permissions("migration:plan:read")),
    db: Session = Depends(get_db),
    service: MigrationPlanningService = Depends(_get_migration_service),
) -> MigrationBlockerListResponse:
    items = service.list_blockers(
        plan_id=plan_id,
        tenant_id=principal.tenant_id,
        version_number=version_number,
        severity=severity,
        category=category,
        is_resolved=is_resolved,
        limit=limit,
        offset=offset,
        session=db,
    )
    total = service.count_blockers(
        plan_id=plan_id,
        tenant_id=principal.tenant_id,
        version_number=version_number,
        severity=severity,
        category=category,
        is_resolved=is_resolved,
        session=db,
    )
    return MigrationBlockerListResponse(items=items, total=total, limit=limit, offset=offset)


@router.post(
    "/plans/{plan_id}/blockers/{blocker_id}/resolve",
    response_model=MigrationBlockerRecord,
    summary="Resolve an eligible migration blocker on the active plan version",
    responses={
        404: {"model": ErrorResponse, "description": "Migration plan or blocker not found."},
        409: {
            "model": ErrorResponse,
            "description": (
                "Blocker cannot be waived manually, is already resolved, or is immutable."
            ),
        },
        422: {"model": ErrorResponse, "description": "Invalid blocker resolution payload."},
    },
)
def resolve_migration_blocker(
    plan_id: UUID,
    blocker_id: UUID,
    payload: ResolveMigrationBlockerRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("migration:plan:update")),
    db: Session = Depends(get_db),
    service: MigrationPlanningService = Depends(_get_migration_service),
) -> MigrationBlockerRecord:
    effective_req = payload.model_copy(
        update={"request_id": _resolve_request_id(payload.request_id)}
    )
    return service.resolve_blocker(
        tenant_id=principal.tenant_id,
        plan_id=plan_id,
        blocker_id=blocker_id,
        request=effective_req,
        actor_id=principal.actor_id,
        session=db,
    )
