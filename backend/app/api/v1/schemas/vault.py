"""Request and response schemas for Crypto-Agile Secure File Vault REST APIs."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from app.modules.vault import (
    VaultFileSummary,
    VaultFileVersionSummary,
    VaultKeyReferenceSummary,
)


class VaultKeyListResponse(BaseModel):
    """Paginated tenant-scoped listing of Vault KEK references."""

    model_config = ConfigDict(frozen=True)

    items: list[VaultKeyReferenceSummary]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class VaultFileListResponse(BaseModel):
    """Paginated tenant-scoped listing of encrypted Vault files."""

    model_config = ConfigDict(frozen=True)

    items: list[VaultFileSummary]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class VaultVersionListResponse(BaseModel):
    """Paginated immutable version history for a Vault file."""

    model_config = ConfigDict(frozen=True)

    items: list[VaultFileVersionSummary]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class VaultCleanupResponse(BaseModel):
    """Outcome of a tenant-scoped Vault retention expiration cleanup."""

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    deleted_count: int = Field(ge=0)
