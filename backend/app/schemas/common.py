"""Common API response envelopes shared across versioned endpoints."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class ErrorDetail(BaseModel):
    """Structured, client-safe error payload."""

    model_config = ConfigDict(frozen=True)

    code: str = Field(description="Machine-readable error code.")
    message: str = Field(description="Human-readable safe error summary.")
    request_id: str = Field(description="Correlation identifier for server logs.")
    details: list[dict[str, Any]] | None = Field(
        default=None,
        description="Optional sanitized field validation details.",
    )


class ErrorResponse(BaseModel):
    """Top-level API error envelope."""

    model_config = ConfigDict(frozen=True)

    error: ErrorDetail


class HealthResponse(BaseModel):
    """Liveness response schema."""

    model_config = ConfigDict(frozen=True)

    status: Literal["ok"]
    version: str


class ReadinessResponse(BaseModel):
    """Readiness response reporting real dependency verification."""

    model_config = ConfigDict(frozen=True)

    status: Literal["ready", "degraded"]
    database: Literal["ok", "unavailable"]
    version: str


class ModuleHealthSummary(BaseModel):
    """Non-sensitive runtime readiness summary for modular monolith components."""

    model_config = ConfigDict(frozen=True)

    module: str
    status: Literal["ok", "degraded", "unconfigured"]


class ExtendedHealthResponse(BaseModel):
    """Detailed readiness check across database and modular monolith subsystems."""

    model_config = ConfigDict(frozen=True)

    status: Literal["ready", "degraded"]
    database: Literal["ok", "unavailable"]
    version: str
    auth_configured: bool
    audit_persistence_enabled: bool
    rate_limit_enabled: bool
    metrics_enabled: bool
    modules: list[ModuleHealthSummary]
