"""Versioned REST API endpoints for secret-free operational observability metrics."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, Query, Request, Response, status
from fastapi.responses import JSONResponse

from app.core.auth import AuthenticatedPrincipal, require_permissions
from app.core.config import Settings
from app.core.observability import ObservabilityRegistry, get_observability_registry
from app.schemas.common import ErrorResponse

router = APIRouter(
    prefix="/observability",
    tags=["observability"],
    responses={
        401: {"model": ErrorResponse, "description": "Authentication required or invalid."},
        403: {"model": ErrorResponse, "description": "Insufficient observability permissions."},
    },
)


@router.get(
    "/metrics",
    summary="Export secret-free operational metrics in Prometheus text or JSON format",
    responses={
        status.HTTP_200_OK: {"description": "Metrics snapshot returned."},
        status.HTTP_404_NOT_FOUND: {"model": ErrorResponse},
    },
)
def get_metrics(
    request: Request,
    output_format: Literal["prometheus", "json"] = Query(default="prometheus", alias="format"),
    _principal: AuthenticatedPrincipal = Depends(require_permissions("observability:metrics:read")),
) -> Response:
    """Return process telemetry without tenant secrets, tokens, keys, or payloads."""
    settings: Settings = request.app.state.settings
    if not settings.metrics_enabled:
        return Response(status_code=status.HTTP_404_NOT_FOUND)

    registry: ObservabilityRegistry = getattr(
        request.app.state, "observability", get_observability_registry()
    )
    if output_format == "json":
        return JSONResponse(content=registry.snapshot())
    return Response(
        content=registry.render_prometheus_text(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )
