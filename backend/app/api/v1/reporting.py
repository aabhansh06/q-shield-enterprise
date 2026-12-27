"""Versioned REST API endpoints for Enterprise Security Dashboard & Executive Reporting."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.orm import Session

from app.api.v1.audit import build_audit_service
from app.api.v1.schemas.reporting import ExecutiveReportListResponse
from app.core.auth import AuthenticatedPrincipal, require_permissions
from app.core.logging import request_id_var
from app.db.session import get_db
from app.domain.types import CorrelationContext
from app.modules.reporting import (
    MAX_REPORT_TREND_DAYS,
    AssetAnalyticsResponse,
    CreateExecutiveReportRequest,
    DashboardSummaryResponse,
    DashboardTrendsResponse,
    ExecutiveReportSummary,
    MigrationAnalyticsResponse,
    ReportCleanupResult,
    ReportFormat,
    ReportingService,
    ReportStatus,
    ReportType,
    RiskAnalyticsResponse,
)
from app.schemas.common import ErrorResponse

router = APIRouter(
    tags=["dashboard-and-reporting"],
    responses={
        401: {"model": ErrorResponse, "description": "Authentication required or invalid."},
        403: {"model": ErrorResponse, "description": "Insufficient permissions."},
    },
)


def _get_reporting_service(
    request: Request,
    db: Session = Depends(get_db),
) -> ReportingService:
    """Provide the stateless dashboard and executive reporting facade."""
    return ReportingService(audit_port=build_audit_service(db, request))


def _resolve_request_id(explicit: str | None) -> str:
    if explicit is not None:
        return explicit
    ctx_req = request_id_var.get("-")
    return ctx_req if ctx_req != "-" else str(uuid4())


@router.get(
    "/dashboard/summary",
    response_model=DashboardSummaryResponse,
    summary="Retrieve unified enterprise PQC & HNDL dashboard KPIs for the authenticated tenant",
)
def get_dashboard_summary(
    principal: AuthenticatedPrincipal = Depends(require_permissions("reporting:dashboard:read")),
    db: Session = Depends(get_db),
    service: ReportingService = Depends(_get_reporting_service),
) -> DashboardSummaryResponse:
    return service.get_dashboard_summary(
        tenant_id=principal.tenant_id,
        context=CorrelationContext(
            request_id=_resolve_request_id(None),
            actor_id=principal.actor_id,
        ),
        session=db,
    )


@router.get(
    "/dashboard/analytics/assets",
    response_model=AssetAnalyticsResponse,
    summary="Retrieve deduplicated cryptographic asset analytics for the authenticated tenant",
)
def get_asset_analytics(
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    principal: AuthenticatedPrincipal = Depends(require_permissions("reporting:dashboard:read")),
    db: Session = Depends(get_db),
    service: ReportingService = Depends(_get_reporting_service),
) -> AssetAnalyticsResponse:
    return service.get_asset_analytics(
        tenant_id=principal.tenant_id,
        limit=limit,
        offset=offset,
        session=db,
    )


@router.get(
    "/dashboard/analytics/risk",
    response_model=RiskAnalyticsResponse,
    summary="Retrieve latest HNDL risk analytics and critical findings for tenant",
)
def get_risk_analytics(
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    principal: AuthenticatedPrincipal = Depends(require_permissions("reporting:dashboard:read")),
    db: Session = Depends(get_db),
    service: ReportingService = Depends(_get_reporting_service),
) -> RiskAnalyticsResponse:
    return service.get_risk_analytics(
        tenant_id=principal.tenant_id,
        limit=limit,
        offset=offset,
        session=db,
    )


@router.get(
    "/dashboard/analytics/migration",
    response_model=MigrationAnalyticsResponse,
    summary="Retrieve PQC migration progress, blockers, and provider readiness analytics",
)
def get_migration_analytics(
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    principal: AuthenticatedPrincipal = Depends(require_permissions("reporting:dashboard:read")),
    db: Session = Depends(get_db),
    service: ReportingService = Depends(_get_reporting_service),
) -> MigrationAnalyticsResponse:
    return service.get_migration_analytics(
        tenant_id=principal.tenant_id,
        limit=limit,
        offset=offset,
        session=db,
    )


@router.get(
    "/dashboard/trends",
    response_model=DashboardTrendsResponse,
    summary="Retrieve bounded historical HNDL risk and migration progress trends",
    responses={
        422: {"model": ErrorResponse, "description": "Invalid date range or pagination."},
    },
)
def get_dashboard_trends(
    days: Annotated[int, Query(ge=1, le=MAX_REPORT_TREND_DAYS)] = 90,
    start_date: Annotated[datetime | None, Query()] = None,
    end_date: Annotated[datetime | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    principal: AuthenticatedPrincipal = Depends(require_permissions("reporting:dashboard:read")),
    db: Session = Depends(get_db),
    service: ReportingService = Depends(_get_reporting_service),
) -> DashboardTrendsResponse:
    return service.get_dashboard_trends(
        tenant_id=principal.tenant_id,
        days=days,
        start_date=start_date,
        end_date=end_date,
        limit=limit,
        offset=offset,
        session=db,
    )


@router.post(
    "/reports",
    response_model=ExecutiveReportSummary,
    status_code=status.HTTP_201_CREATED,
    summary="Generate, SHA-256 hash, and persist an immutable HTML or PDF executive report",
    responses={
        409: {"model": ErrorResponse, "description": "Duplicate request_id for tenant."},
        422: {"model": ErrorResponse, "description": "Invalid report request or input."},
    },
)
def create_executive_report(
    payload: CreateExecutiveReportRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("reporting:report:write")),
    db: Session = Depends(get_db),
    service: ReportingService = Depends(_get_reporting_service),
) -> ExecutiveReportSummary:
    effective_payload = payload
    if payload.request_id is None:
        ctx_req = _resolve_request_id(None)
        if ctx_req is not None:
            effective_payload = payload.model_copy(update={"request_id": ctx_req})
    return service.generate_report(
        tenant_id=principal.tenant_id,
        request=effective_payload,
        actor_id=principal.actor_id,
        session=db,
    )


@router.get(
    "/reports",
    response_model=ExecutiveReportListResponse,
    summary="List persisted executive reports for the authenticated tenant",
)
def list_executive_reports(
    report_type: Annotated[ReportType | None, Query()] = None,
    report_format: Annotated[ReportFormat | None, Query()] = None,
    report_status: Annotated[ReportStatus | None, Query(alias="status")] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    principal: AuthenticatedPrincipal = Depends(require_permissions("reporting:report:read")),
    db: Session = Depends(get_db),
    service: ReportingService = Depends(_get_reporting_service),
) -> ExecutiveReportListResponse:
    items = service.list_reports(
        tenant_id=principal.tenant_id,
        report_type=report_type,
        report_format=report_format,
        status=report_status,
        limit=limit,
        offset=offset,
        session=db,
    )
    total = service.count_reports(
        tenant_id=principal.tenant_id,
        report_type=report_type,
        report_format=report_format,
        status=report_status,
        session=db,
    )
    return ExecutiveReportListResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/reports/{report_id}",
    response_model=ExecutiveReportSummary,
    summary="Retrieve metadata and integrity details for a tenant executive report",
    responses={404: {"model": ErrorResponse, "description": "Report not found for tenant."}},
)
def get_executive_report(
    report_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permissions("reporting:report:read")),
    db: Session = Depends(get_db),
    service: ReportingService = Depends(_get_reporting_service),
) -> ExecutiveReportSummary:
    return service.get_report(
        report_id=report_id,
        tenant_id=principal.tenant_id,
        session=db,
    )


@router.get(
    "/reports/{report_id}/download",
    summary="Download verified HTML or PDF executive report bytes with SHA-256 header",
    responses={
        404: {"model": ErrorResponse, "description": "Report not found or expired for tenant."},
        409: {
            "model": ErrorResponse,
            "description": "Report failed SHA-256 integrity verification.",
        },
    },
)
def download_executive_report(
    report_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permissions("reporting:report:read")),
    db: Session = Depends(get_db),
    service: ReportingService = Depends(_get_reporting_service),
) -> Response:
    downloaded = service.download_report(
        report_id=report_id,
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        request_id=_resolve_request_id(None),
        session=db,
    )
    return Response(
        content=downloaded.content_bytes,
        media_type=downloaded.media_type,
        headers={
            "Content-Disposition": f'attachment; filename="{downloaded.filename}"',
            "X-Report-SHA256": downloaded.report.content_sha256,
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


@router.post(
    "/reports/cleanup",
    response_model=ReportCleanupResult,
    summary="Delete expired executive reports owned by the authenticated tenant",
)
def cleanup_expired_reports(
    principal: AuthenticatedPrincipal = Depends(require_permissions("reporting:report:write")),
    db: Session = Depends(get_db),
    service: ReportingService = Depends(_get_reporting_service),
) -> ReportCleanupResult:
    return service.cleanup_expired_reports(
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        request_id=_resolve_request_id(None),
        session=db,
    )
