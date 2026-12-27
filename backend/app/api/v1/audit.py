"""Versioned REST API endpoints and DI builder for centralized Audit & Compliance."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.api.v1.schemas.audit import AuditEventListResponse
from app.core.auth import AuthenticatedPrincipal, require_permissions
from app.core.config import Settings
from app.core.observability import ObservabilityRegistry, get_observability_registry
from app.db.session import get_db
from app.domain.types import ModuleName
from app.modules.audit import AuditChainVerificationResult, SqlAlchemyAuditService
from app.schemas.common import ErrorResponse

router = APIRouter(
    prefix="/audit",
    tags=["audit"],
    responses={
        401: {"model": ErrorResponse, "description": "Authentication required or invalid."},
        403: {"model": ErrorResponse, "description": "Insufficient audit permissions."},
    },
)


def build_audit_service(db: Session, request: Request | None = None) -> SqlAlchemyAuditService:
    """Construct a request-scoped persistent SqlAlchemyAuditService."""
    settings: Settings | None = getattr(request.app.state, "settings", None) if request else None
    obs: ObservabilityRegistry | None = (
        getattr(request.app.state, "observability", None) if request else None
    )
    return SqlAlchemyAuditService(
        db,
        observability=obs if obs is not None else get_observability_registry(),
        enabled=settings.audit_persistence_enabled if settings is not None else True,
    )


@router.get(
    "/events",
    response_model=AuditEventListResponse,
    summary="List tenant-isolated, hash-chained security audit events",
)
def list_audit_events(
    request: Request,
    source_module: ModuleName | None = None,
    action: Annotated[str | None, Query(min_length=1, max_length=128)] = None,
    outcome: Annotated[str | None, Query(min_length=1, max_length=32)] = None,
    actor_id: Annotated[str | None, Query(min_length=1, max_length=128)] = None,
    resource_type: Annotated[str | None, Query(min_length=1, max_length=64)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    principal: AuthenticatedPrincipal = Depends(require_permissions("audit:event:read")),
    db: Session = Depends(get_db),
) -> AuditEventListResponse:
    service = build_audit_service(db, request)
    items, total = service.list_events(
        tenant_id=principal.tenant_id,
        source_module=source_module,
        action=action,
        outcome=outcome,
        actor_id=actor_id,
        resource_type=resource_type,
        limit=limit,
        offset=offset,
    )
    return AuditEventListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get(
    "/verify",
    response_model=AuditChainVerificationResult,
    summary="Verify SHA-256 hash-chain continuity for the authenticated tenant's audit trail",
)
def verify_audit_chain(
    request: Request,
    principal: AuthenticatedPrincipal = Depends(require_permissions("audit:chain:verify")),
    db: Session = Depends(get_db),
) -> AuditChainVerificationResult:
    service = build_audit_service(db, request)
    return service.verify_chain(tenant_id=principal.tenant_id)
