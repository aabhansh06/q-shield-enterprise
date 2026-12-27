"""Request and response schemas for PQC Migration Planning & Crypto Agility APIs."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from app.modules.migration_engine import (
    CryptoAgilityProfileConfig,
    MigrationAssetDecision,
    MigrationBlockerRecord,
    MigrationPlanRecord,
    MigrationPlanVersionSummary,
    MigrationPolicyConfig,
    PersistedCryptoAgilityProfile,
    PersistedMigrationPolicy,
)


class CreateMigrationPolicyRequest(BaseModel):
    """API request payload for creating an immutable migration policy version."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    policy: MigrationPolicyConfig
    is_active: bool = True


class CreateCryptoAgilityProfileRequest(BaseModel):
    """API request payload for creating an immutable crypto-agility profile version."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    profile: CryptoAgilityProfileConfig
    is_active: bool = True


class MigrationPolicyListResponse(BaseModel):
    """Paginated tenant-scoped listing of migration policy versions."""

    model_config = ConfigDict(frozen=True)

    items: list[PersistedMigrationPolicy]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class CryptoAgilityProfileListResponse(BaseModel):
    """Paginated tenant-scoped listing of crypto-agility profiles."""

    model_config = ConfigDict(frozen=True)

    items: list[PersistedCryptoAgilityProfile]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class MigrationPlanListResponse(BaseModel):
    """Paginated tenant-scoped listing of migration plans."""

    model_config = ConfigDict(frozen=True)

    items: list[MigrationPlanRecord]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class MigrationPlanVersionListResponse(BaseModel):
    """Paginated listing of immutable historical versions of a migration plan."""

    model_config = ConfigDict(frozen=True)

    items: list[MigrationPlanVersionSummary]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class MigrationDecisionListResponse(BaseModel):
    """Paginated listing of asset-level migration decisions for a plan version."""

    model_config = ConfigDict(frozen=True)

    items: list[MigrationAssetDecision]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class MigrationBlockerListResponse(BaseModel):
    """Paginated listing of blockers for a migration plan version."""

    model_config = ConfigDict(frozen=True)

    items: list[MigrationBlockerRecord]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)
