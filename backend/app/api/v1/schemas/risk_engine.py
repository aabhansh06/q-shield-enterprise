"""Request and response schemas for HNDL Risk Assessment Engine REST API endpoints."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from app.modules.risk_engine import (
    HndlAssetFinding,
    HndlRiskAssessment,
    HndlRiskPolicyConfig,
    PersistedHndlPolicy,
)


class CreateHndlPolicyRequest(BaseModel):
    """API request payload for creating an immutable versioned HNDL risk policy."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    policy: HndlRiskPolicyConfig
    is_active: bool = True


class HndlPolicyListResponse(BaseModel):
    """Paginated tenant-scoped listing of HNDL risk policy versions."""

    model_config = ConfigDict(frozen=True)

    items: list[PersistedHndlPolicy]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class HndlAssessmentListResponse(BaseModel):
    """Paginated tenant-scoped listing of HNDL risk assessments."""

    model_config = ConfigDict(frozen=True)

    items: list[HndlRiskAssessment]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class HndlFindingListResponse(BaseModel):
    """Paginated tenant-scoped listing of asset-level HNDL risk findings."""

    model_config = ConfigDict(frozen=True)

    items: list[HndlAssetFinding]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)
