"""Domain-level cross-module ports and governance snapshot contracts."""

from __future__ import annotations

from typing import Protocol

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.domain.types import CryptographicMode


class TenantGovernanceSnapshot(BaseModel):
    """Authoritative read-only tenant posture and active enterprise policy bounds."""

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    tenant_status: str
    max_discovery_targets: int = Field(default=250, ge=1)
    max_active_conversations: int = Field(default=500, ge=1)
    max_vault_storage_bytes: int = Field(default=10 * 1024 * 1024 * 1024, ge=1024)
    active_policy_name: str | None = None
    active_policy_version: int | None = None
    minimum_protection_mode: CryptographicMode | None = None
    vault_policy_requirement: str | None = None
    vault_max_retention_days: int | None = None
    vault_max_file_bytes: int | None = None
    communications_policy_requirement: str | None = None
    communications_max_epoch_ttl_seconds: int | None = None
    migration_require_approval_for_execution: bool = True
    require_mfa_for_sensitive_admin_ops: bool = True


class TenantGovernancePort(Protocol):
    """Read-only interface allowing platform modules to enforce Administration posture."""

    def get_tenant_governance(
        self,
        *,
        tenant_id: str,
        session: Session | None = None,
    ) -> TenantGovernanceSnapshot | None: ...
