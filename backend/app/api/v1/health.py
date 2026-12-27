"""API v1 health and readiness endpoints."""

from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Request, Response, status
from sqlalchemy import Engine

from app.core.config import Settings
from app.db.session import check_database_health
from app.modules.registry import MODULE_BOUNDARIES
from app.schemas.common import (
    ExtendedHealthResponse,
    HealthResponse,
    ModuleHealthSummary,
    ReadinessResponse,
)

router = APIRouter(prefix="/health", tags=["health"])


@router.get("/live", response_model=HealthResponse, summary="Liveness probe")
def liveness(request: Request) -> HealthResponse:
    """Confirm the API process is running."""
    settings: Settings = request.app.state.settings
    return HealthResponse(status="ok", version=settings.app_version)


@router.get(
    "/ready",
    response_model=ReadinessResponse,
    summary="Readiness probe",
    responses={
        status.HTTP_503_SERVICE_UNAVAILABLE: {"model": ReadinessResponse},
    },
)
def readiness(request: Request, response: Response) -> ReadinessResponse:
    """Verify PostgreSQL connectivity before reporting ready."""
    settings: Settings = request.app.state.settings
    engine: Engine = request.app.state.db_engine
    db_ok = check_database_health(engine)
    if not db_ok:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return ReadinessResponse(
            status="degraded",
            database="unavailable",
            version=settings.app_version,
        )
    return ReadinessResponse(
        status="ready",
        database="ok",
        version=settings.app_version,
    )


@router.get(
    "/modules",
    response_model=ExtendedHealthResponse,
    summary="Detailed readiness across database and modular monolith subsystems",
    responses={
        status.HTTP_503_SERVICE_UNAVAILABLE: {"model": ExtendedHealthResponse},
    },
)
def module_readiness(request: Request, response: Response) -> ExtendedHealthResponse:
    """Verify PostgreSQL connectivity and subsystem readiness without exposing secrets or paths."""
    settings: Settings = request.app.state.settings
    engine: Engine = request.app.state.db_engine
    db_ok = check_database_health(engine)

    vault_ready = bool(
        settings.vault_kek_secret is not None
        and settings.vault_storage_dir
        and Path(settings.vault_storage_dir).exists()
    )
    comm_ready = settings.vault_kek_secret is not None

    module_items: list[ModuleHealthSummary] = []
    for mod in sorted(MODULE_BOUNDARIES.keys(), key=lambda m: m.value):
        mod_status: Literal["ok", "degraded", "unconfigured"] = "ok"
        if not db_ok:
            mod_status = "degraded"
        elif (
            mod.value in {"tls_lab", "validation"}
            or (mod.value == "vault" and not vault_ready)
            or (mod.value == "communications" and not comm_ready)
        ):
            mod_status = "unconfigured"
        module_items.append(ModuleHealthSummary(module=mod.value, status=mod_status))

    if not db_ok:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE

    return ExtendedHealthResponse(
        status="ready" if db_ok else "degraded",
        database="ok" if db_ok else "unavailable",
        version=settings.app_version,
        auth_configured=settings.is_auth_configured,
        audit_persistence_enabled=settings.audit_persistence_enabled,
        rate_limit_enabled=settings.rate_limit_enabled,
        metrics_enabled=settings.metrics_enabled,
        modules=module_items,
    )
