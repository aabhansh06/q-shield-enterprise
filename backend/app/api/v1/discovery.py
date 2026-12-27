"""Versioned REST API endpoints for Discovery target management."""

from __future__ import annotations

import json
import logging
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response, status
from sqlalchemy.orm import Session

from app.api.v1.audit import build_audit_service
from app.api.v1.schemas.discovery import (
    CbomSnapshotListResponse,
    CreateDiscoveryTargetRequest,
    CryptoAssetListResponse,
    DiscoveryJobListResponse,
    DiscoveryTargetListResponse,
    SetTargetAuthorizationRequest,
    SubmitOfflineDiscoveryJobRequest,
    UpdateDiscoveryTargetRequest,
)
from app.core.auth import AuthenticatedPrincipal, require_permissions
from app.core.logging import request_id_var
from app.db.session import get_db
from app.domain.types import CryptographicMode, QuantumReadinessStatus, RiskSeverity
from app.modules.administration import DatabaseTenantGovernancePort
from app.modules.discovery import (
    CbomSnapshotMetadata,
    CryptoAssetType,
    DiscoveredAsset,
    DiscoveryJob,
    DiscoveryJobResults,
    DiscoveryJobStatus,
    DiscoveryService,
    DiscoveryTarget,
    DiscoveryTargetCreate,
    DiscoveryTargetType,
    OfflineDiscoveryResult,
)
from app.schemas.common import ErrorResponse

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/discovery",
    tags=["discovery"],
    responses={
        401: {"model": ErrorResponse, "description": "Authentication required or invalid."},
        403: {"model": ErrorResponse, "description": "Insufficient permissions."},
    },
)


def _get_discovery_service(
    request: Request,
    db: Session = Depends(get_db),
) -> DiscoveryService:
    """Provide the stateless Discovery service façade for request handlers."""
    return DiscoveryService(
        governance_port=DatabaseTenantGovernancePort(),
        audit_port=build_audit_service(db, request),
    )


@router.post(
    "/targets",
    response_model=DiscoveryTarget,
    status_code=status.HTTP_201_CREATED,
    summary="Register a discovery target",
    responses={
        409: {"model": ErrorResponse, "description": "Target already registered."},
        422: {"model": ErrorResponse, "description": "Validation failed."},
    },
)
def register_discovery_target(
    payload: CreateDiscoveryTargetRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("discovery:target:write")),
    db: Session = Depends(get_db),
    service: DiscoveryService = Depends(_get_discovery_service),
) -> DiscoveryTarget:
    """Register a tenant-scoped discovery target in an unauthorized initial state."""
    target_in = DiscoveryTargetCreate(
        name=payload.name,
        target_type=payload.target_type,
        target_identifier=payload.target_identifier,
        is_authorized=False,
        allow_private_network=False,
        target_metadata=payload.target_metadata,
    )
    target = service.register_target(
        tenant_id=principal.tenant_id,
        target_in=target_in,
        actor_id=principal.actor_id,
        session=db,
    )
    logger.info(
        "discovery_target_registered",
        extra={
            "extra_fields": {
                "event": "discovery_target_registered",
                "tenant_id": principal.tenant_id,
                "actor_id": principal.actor_id,
                "target_id": str(target.target_id),
                "target_type": target.target_type.value,
                "is_authorized": target.is_authorized,
            }
        },
    )
    return target


@router.get(
    "/targets",
    response_model=DiscoveryTargetListResponse,
    summary="List discovery targets for the authenticated tenant",
    responses={
        422: {"model": ErrorResponse, "description": "Invalid pagination or filter inputs."},
    },
)
def list_discovery_targets(
    target_type: DiscoveryTargetType | None = Query(default=None),
    is_authorized: bool | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(require_permissions("discovery:target:read")),
    db: Session = Depends(get_db),
    service: DiscoveryService = Depends(_get_discovery_service),
) -> DiscoveryTargetListResponse:
    """List tenant-scoped discovery targets with bounded pagination and optional filters."""
    items = service.list_targets(
        tenant_id=principal.tenant_id,
        target_type=target_type,
        is_authorized=is_authorized,
        limit=limit,
        offset=offset,
        session=db,
    )
    total = service.count_targets(
        tenant_id=principal.tenant_id,
        target_type=target_type,
        is_authorized=is_authorized,
        session=db,
    )
    return DiscoveryTargetListResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/targets/{target_id}",
    response_model=DiscoveryTarget,
    summary="Retrieve a discovery target by ID",
    responses={
        404: {"model": ErrorResponse, "description": "Target not found."},
        422: {"model": ErrorResponse, "description": "Invalid target identifier."},
    },
)
def get_discovery_target(
    target_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permissions("discovery:target:read")),
    db: Session = Depends(get_db),
    service: DiscoveryService = Depends(_get_discovery_service),
) -> DiscoveryTarget:
    """Retrieve a single tenant-scoped discovery target."""
    return service.get_target(
        target_id=target_id,
        tenant_id=principal.tenant_id,
        session=db,
    )


@router.patch(
    "/targets/{target_id}",
    response_model=DiscoveryTarget,
    summary="Update discovery target metadata",
    responses={
        404: {"model": ErrorResponse, "description": "Target not found."},
        422: {"model": ErrorResponse, "description": "Validation failed."},
    },
)
def update_discovery_target(
    target_id: UUID,
    payload: UpdateDiscoveryTargetRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("discovery:target:write")),
    db: Session = Depends(get_db),
    service: DiscoveryService = Depends(_get_discovery_service),
) -> DiscoveryTarget:
    """Update mutable metadata (name or target_metadata) for a tenant discovery target."""
    target = service.update_target(
        target_id=target_id,
        tenant_id=principal.tenant_id,
        name=payload.name,
        target_metadata=payload.target_metadata,
        session=db,
    )
    logger.info(
        "discovery_target_updated",
        extra={
            "extra_fields": {
                "event": "discovery_target_updated",
                "tenant_id": principal.tenant_id,
                "actor_id": principal.actor_id,
                "target_id": str(target.target_id),
                "target_type": target.target_type.value,
                "is_authorized": target.is_authorized,
            }
        },
    )
    return target


@router.post(
    "/targets/{target_id}/authorization",
    response_model=DiscoveryTarget,
    summary="Authorize or revoke discovery operations for a target",
    responses={
        404: {"model": ErrorResponse, "description": "Target not found."},
        422: {"model": ErrorResponse, "description": "Validation failed."},
    },
)
def set_discovery_target_authorization(
    target_id: UUID,
    payload: SetTargetAuthorizationRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("discovery:target:authorize")),
    db: Session = Depends(get_db),
    service: DiscoveryService = Depends(_get_discovery_service),
) -> DiscoveryTarget:
    """Explicitly grant or revoke discovery authorization for a tenant target."""
    target = service.set_target_authorization(
        target_id=target_id,
        tenant_id=principal.tenant_id,
        is_authorized=payload.is_authorized,
        actor_id=principal.actor_id,
        session=db,
    )
    logger.info(
        "discovery_target_authorization_updated",
        extra={
            "extra_fields": {
                "event": "discovery_target_authorization_updated",
                "tenant_id": principal.tenant_id,
                "actor_id": principal.actor_id,
                "target_id": str(target.target_id),
                "target_type": target.target_type.value,
                "is_authorized": target.is_authorized,
            }
        },
    )
    return target


@router.post(
    "/targets/{target_id}/jobs",
    response_model=OfflineDiscoveryResult,
    status_code=status.HTTP_201_CREATED,
    summary="Execute an offline discovery job for an authorized target",
    responses={
        404: {"model": ErrorResponse, "description": "Target not found."},
        409: {
            "model": ErrorResponse,
            "description": "Duplicate job submission or persistence conflict.",
        },
        422: {
            "model": ErrorResponse,
            "description": "Invalid offline discovery payload or target.",
        },
    },
)
def submit_offline_discovery_job(
    target_id: UUID,
    payload: SubmitOfflineDiscoveryJobRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("discovery:job:write")),
    db: Session = Depends(get_db),
    service: DiscoveryService = Depends(_get_discovery_service),
) -> OfflineDiscoveryResult:
    """Synchronously run offline discovery on an authorized target and persist job + CBOM."""
    ctx_request_id = request_id_var.get("-")
    effective_request_id = (
        payload.request_id
        if payload.request_id is not None
        else (ctx_request_id if ctx_request_id != "-" else None)
    )
    decoded_payload = payload.decode_payload()
    result = service.discover_offline(
        tenant_id=principal.tenant_id,
        target_id=target_id,
        source_kind=payload.source_kind,
        payload=decoded_payload,
        source_location=payload.source_location,
        actor_id=principal.actor_id,
        request_id=effective_request_id,
        trigger_type=payload.trigger_type,
        observed_at=payload.observed_at,
        session=db,
    )
    logger.info(
        "discovery_offline_job_completed",
        extra={
            "extra_fields": {
                "event": "discovery_offline_job_completed",
                "tenant_id": principal.tenant_id,
                "actor_id": principal.actor_id,
                "target_id": str(target_id),
                "job_id": str(result.job.job_id),
                "snapshot_id": str(result.snapshot.snapshot_id),
                "status": result.job.status.value,
                "asset_count": result.snapshot.asset_count,
            }
        },
    )
    return result


@router.get(
    "/jobs",
    response_model=DiscoveryJobListResponse,
    summary="List discovery jobs for the authenticated tenant",
    responses={
        422: {"model": ErrorResponse, "description": "Invalid pagination or filter inputs."},
    },
)
def list_discovery_jobs(
    target_id: UUID | None = Query(default=None),
    status_filter: DiscoveryJobStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(require_permissions("discovery:job:read")),
    db: Session = Depends(get_db),
    service: DiscoveryService = Depends(_get_discovery_service),
) -> DiscoveryJobListResponse:
    """List tenant-scoped discovery jobs with bounded pagination and optional filters."""
    items = service.list_jobs(
        tenant_id=principal.tenant_id,
        target_id=target_id,
        status=status_filter,
        limit=limit,
        offset=offset,
        session=db,
    )
    total = service.count_jobs(
        tenant_id=principal.tenant_id,
        target_id=target_id,
        status=status_filter,
        session=db,
    )
    return DiscoveryJobListResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/jobs/{job_id}",
    response_model=DiscoveryJob,
    summary="Retrieve a discovery job status and metadata by ID",
    responses={
        404: {"model": ErrorResponse, "description": "Job not found."},
        422: {"model": ErrorResponse, "description": "Invalid job identifier."},
    },
)
def get_discovery_job(
    job_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permissions("discovery:job:read")),
    db: Session = Depends(get_db),
    service: DiscoveryService = Depends(_get_discovery_service),
) -> DiscoveryJob:
    """Retrieve a single tenant-scoped discovery job."""
    return service.get_job(
        job_id=job_id,
        tenant_id=principal.tenant_id,
        session=db,
    )


@router.get(
    "/jobs/{job_id}/results",
    response_model=DiscoveryJobResults,
    summary="Retrieve CBOM snapshot and paginated discovered assets for a completed job",
    responses={
        404: {"model": ErrorResponse, "description": "Job or snapshot not found."},
        409: {
            "model": ErrorResponse,
            "description": "Discovery job has not completed or failed.",
        },
        422: {"model": ErrorResponse, "description": "Invalid pagination or filter inputs."},
    },
)
def get_discovery_job_results(
    job_id: UUID,
    asset_type: CryptoAssetType | None = Query(default=None),
    readiness: QuantumReadinessStatus | None = Query(default=None),
    severity: RiskSeverity | None = Query(default=None),
    cryptographic_mode: CryptographicMode | None = Query(default=None),
    include_cbom: bool = Query(default=True),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(require_permissions("discovery:result:read")),
    db: Session = Depends(get_db),
    service: DiscoveryService = Depends(_get_discovery_service),
) -> DiscoveryJobResults:
    """Retrieve the CBOM snapshot and paginated asset inventory for a completed job."""
    return service.get_job_results(
        job_id=job_id,
        tenant_id=principal.tenant_id,
        asset_type=asset_type,
        readiness=readiness,
        severity=severity,
        cryptographic_mode=cryptographic_mode,
        include_cbom=include_cbom,
        limit=limit,
        offset=offset,
        session=db,
    )


@router.get(
    "/snapshots",
    response_model=CbomSnapshotListResponse,
    summary="List CBOM snapshot metadata for the authenticated tenant",
    responses={
        422: {"model": ErrorResponse, "description": "Invalid pagination or filter inputs."},
    },
)
def list_cbom_snapshots(
    target_id: UUID | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(require_permissions("discovery:cbom:read")),
    db: Session = Depends(get_db),
    service: DiscoveryService = Depends(_get_discovery_service),
) -> CbomSnapshotListResponse:
    """List tenant-scoped CBOM snapshot metadata without loading assets or CBOM documents."""
    items = service.list_snapshots(
        tenant_id=principal.tenant_id,
        target_id=target_id,
        limit=limit,
        offset=offset,
        session=db,
    )
    total = service.count_snapshots(
        tenant_id=principal.tenant_id,
        target_id=target_id,
        session=db,
    )
    return CbomSnapshotListResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/snapshots/{snapshot_id}",
    response_model=CbomSnapshotMetadata,
    summary="Retrieve CBOM snapshot metadata by ID",
    responses={
        404: {"model": ErrorResponse, "description": "Snapshot not found."},
        422: {"model": ErrorResponse, "description": "Invalid snapshot identifier."},
    },
)
def get_cbom_snapshot_metadata(
    snapshot_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permissions("discovery:cbom:read")),
    db: Session = Depends(get_db),
    service: DiscoveryService = Depends(_get_discovery_service),
) -> CbomSnapshotMetadata:
    """Retrieve metadata and risk summary for a single tenant-scoped CBOM snapshot."""
    return service.get_snapshot_metadata(
        snapshot_id=snapshot_id,
        tenant_id=principal.tenant_id,
        session=db,
    )


@router.get(
    "/snapshots/{snapshot_id}/cbom",
    summary="Export the CycloneDX 1.6 CBOM JSON document for a snapshot",
    responses={
        200: {
            "content": {"application/vnd.cyclonedx+json": {}},
            "description": "Validated CycloneDX 1.6 CBOM JSON document.",
        },
        404: {"model": ErrorResponse, "description": "Snapshot not found."},
        422: {"model": ErrorResponse, "description": "CBOM export validation or size failure."},
    },
)
def export_cbom_snapshot(
    snapshot_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permissions("discovery:cbom:read")),
    db: Session = Depends(get_db),
    service: DiscoveryService = Depends(_get_discovery_service),
) -> Response:
    """Export the exact validated CycloneDX 1.6 CBOM JSON document for a tenant snapshot."""
    cbom_document = service.export_snapshot_cbom(
        snapshot_id=snapshot_id,
        tenant_id=principal.tenant_id,
        session=db,
    )
    logger.info(
        "discovery_cbom_exported",
        extra={
            "extra_fields": {
                "event": "discovery_cbom_exported",
                "tenant_id": principal.tenant_id,
                "actor_id": principal.actor_id,
                "snapshot_id": str(snapshot_id),
                "serial_number": str(cbom_document.get("serialNumber", "")),
            }
        },
    )
    return Response(
        content=json.dumps(cbom_document),
        media_type="application/vnd.cyclonedx+json",
        headers={
            "Content-Disposition": f'attachment; filename="cbom-{snapshot_id}.json"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get(
    "/assets",
    response_model=CryptoAssetListResponse,
    summary="List discovered cryptographic assets for the authenticated tenant",
    responses={
        422: {"model": ErrorResponse, "description": "Invalid pagination or filter inputs."},
    },
)
def list_discovered_assets(
    snapshot_id: UUID | None = Query(default=None),
    asset_type: CryptoAssetType | None = Query(default=None),
    readiness: QuantumReadinessStatus | None = Query(default=None),
    severity: RiskSeverity | None = Query(default=None),
    cryptographic_mode: CryptographicMode | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    principal: AuthenticatedPrincipal = Depends(require_permissions("discovery:asset:read")),
    db: Session = Depends(get_db),
    service: DiscoveryService = Depends(_get_discovery_service),
) -> CryptoAssetListResponse:
    """List tenant-scoped discovered cryptographic assets with filters and bounded pagination."""
    items = service.list_assets(
        tenant_id=principal.tenant_id,
        snapshot_id=snapshot_id,
        asset_type=asset_type,
        readiness=readiness,
        severity=severity,
        cryptographic_mode=cryptographic_mode,
        limit=limit,
        offset=offset,
        session=db,
    )
    total = service.count_assets(
        tenant_id=principal.tenant_id,
        snapshot_id=snapshot_id,
        asset_type=asset_type,
        readiness=readiness,
        severity=severity,
        cryptographic_mode=cryptographic_mode,
        session=db,
    )
    return CryptoAssetListResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/assets/{asset_id}",
    response_model=DiscoveredAsset,
    summary="Retrieve a discovered cryptographic asset by ID",
    responses={
        404: {"model": ErrorResponse, "description": "Cryptographic asset not found."},
        422: {"model": ErrorResponse, "description": "Invalid asset identifier."},
    },
)
def get_discovered_asset(
    asset_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permissions("discovery:asset:read")),
    db: Session = Depends(get_db),
    service: DiscoveryService = Depends(_get_discovery_service),
) -> DiscoveredAsset:
    """Retrieve a single tenant-scoped discovered cryptographic asset."""
    return service.get_asset(
        asset_id=asset_id,
        tenant_id=principal.tenant_id,
        session=db,
    )
