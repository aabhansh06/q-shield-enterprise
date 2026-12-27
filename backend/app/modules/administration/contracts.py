"""Public contracts, permission catalog, validated DTOs & ports for Enterprise Administration."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.errors import ValidationDomainError
from app.core.sanitization import (
    sanitize_evidence_metadata,
    validate_identifier,
    validate_optional_identifier,
)
from app.domain.types import CryptographicMode
from app.modules.communications.contracts import CommPolicyRequirement
from app.modules.vault.contracts import DEFAULT_VAULT_MAX_FILE_BYTES, VaultPolicyRequirement

CANONICAL_PLATFORM_PERMISSIONS: tuple[str, ...] = (
    # Crypto Engine
    "crypto:algorithm:read",
    "crypto:assess:read",
    "crypto:assess:write",
    "crypto:policy:read",
    "crypto:policy:write",
    # Discovery & CBOM
    "discovery:target:read",
    "discovery:target:write",
    "discovery:target:authorize",
    "discovery:job:read",
    "discovery:job:write",
    "discovery:result:read",
    "discovery:cbom:read",
    "discovery:asset:read",
    # Risk Engine
    "risk:policy:read",
    "risk:policy:write",
    "risk:assess:read",
    "risk:assess:write",
    "risk:assess:reassess",
    # Migration Engine
    "migration:policy:read",
    "migration:policy:write",
    "migration:plan:read",
    "migration:plan:write",
    "migration:plan:update",
    # Reporting
    "reporting:dashboard:read",
    "reporting:report:read",
    "reporting:report:write",
    # Vault
    "vault:key:read",
    "vault:key:write",
    "vault:file:read",
    "vault:file:write",
    # Communications
    "comm:conversation:read",
    "comm:conversation:write",
    "comm:participant:write",
    "comm:session:write",
    "comm:message:read",
    "comm:message:write",
    # Administration & Governance
    "admin:tenant:read",
    "admin:tenant:write",
    "admin:user:read",
    "admin:user:write",
    "admin:role:read",
    "admin:role:write",
    "admin:policy:read",
    "admin:policy:write",
    "admin:approval:read",
    "admin:approval:request",
    "admin:approval:decide",
    "admin:activity:read",
    # Audit & Observability
    "audit:event:read",
    "audit:chain:verify",
    "observability:metrics:read",
)
_CANONICAL_PERMISSION_SET = frozenset(CANONICAL_PLATFORM_PERMISSIONS)


def _clean_ident(value: str, *, field_name: str, max_length: int) -> str:
    try:
        return validate_identifier(value, field_name=field_name, max_length=max_length)
    except ValidationDomainError as exc:
        raise ValueError(exc.message) from exc


def _clean_opt_ident(value: str | None, *, field_name: str, max_length: int) -> str | None:
    try:
        return validate_optional_identifier(value, field_name=field_name, max_length=max_length)
    except ValidationDomainError as exc:
        raise ValueError(exc.message) from exc


class TenantStatus(StrEnum):
    """Lifecycle states of a tenant organization."""

    ACTIVE = "active"
    SUSPENDED = "suspended"
    ARCHIVED = "archived"


class UserStatus(StrEnum):
    """Account onboarding and lifecycle states (backed by external OIDC/RS256 IdP)."""

    INVITED = "invited"
    ACTIVE = "active"
    SUSPENDED = "suspended"
    DEACTIVATED = "deactivated"


class ApprovalRequestType(StrEnum):
    """Sensitive governance workflows requiring dual-control approval."""

    POLICY_UPDATE = "policy_update"
    TENANT_SUSPENSION = "tenant_suspension"
    TENANT_ARCHIVAL = "tenant_archival"
    ADMIN_ROLE_ASSIGNMENT = "admin_role_assignment"


class ApprovalStatus(StrEnum):
    """Immutable lifecycle states for governance approval requests."""

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    CANCELLED = "cancelled"


class TenantQuotas(BaseModel):
    """Bounded per-tenant resource quotas."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    max_users: int = Field(default=500, ge=1, le=100_000)
    max_discovery_targets: int = Field(default=250, ge=1, le=50_000)
    max_active_conversations: int = Field(default=500, ge=1, le=50_000)
    max_vault_storage_bytes: int = Field(default=10 * 1024 * 1024 * 1024, ge=1024)
    max_monthly_assessments: int = Field(default=1_000, ge=1, le=1_000_000)


class TenantSecuritySettings(BaseModel):
    """Declarative tenant-level security posture flags."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    enforce_pqc_transition_gates: bool = True
    require_dual_control_for_policy_changes: bool = True
    require_mfa_for_admin_ops: bool = True
    allowed_idp_domains: list[str] = Field(default_factory=list, max_length=25)

    @field_validator("allowed_idp_domains")
    @classmethod
    def _validate_domains(cls, value: list[str]) -> list[str]:
        return [_clean_ident(d, field_name="allowed_idp_domain", max_length=128) for d in value]


class RegisterTenantRequest(BaseModel):
    """Register the authenticated caller's tenant into centralized governance."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    display_name: str = Field(min_length=1, max_length=180)
    organization_domain: str | None = Field(default=None, min_length=1, max_length=128)
    quotas: TenantQuotas = Field(default_factory=TenantQuotas)
    security_settings: TenantSecuritySettings = Field(default_factory=TenantSecuritySettings)
    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("display_name")
    @classmethod
    def _validate_display(cls, value: str) -> str:
        return _clean_ident(value, field_name="display_name", max_length=180)

    @field_validator("organization_domain")
    @classmethod
    def _validate_domain(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="organization_domain", max_length=128)

    @field_validator("request_id")
    @classmethod
    def _validate_req_id(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="request_id", max_length=64)


class UpdateTenantConfigRequest(BaseModel):
    """Update tenant display metadata, quotas, or security settings."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    display_name: str | None = Field(default=None, min_length=1, max_length=180)
    organization_domain: str | None = Field(default=None, min_length=1, max_length=128)
    quotas: TenantQuotas | None = None
    security_settings: TenantSecuritySettings | None = None
    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("display_name")
    @classmethod
    def _validate_display(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="display_name", max_length=180)

    @field_validator("organization_domain")
    @classmethod
    def _validate_domain(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="organization_domain", max_length=128)

    @field_validator("request_id")
    @classmethod
    def _validate_req_id(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="request_id", max_length=64)


class TenantLifecycleRequest(BaseModel):
    """Transition tenant status (activate, suspend, archive) with mandatory rationale."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    target_status: TenantStatus
    reason: str = Field(min_length=3, max_length=256)
    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("reason")
    @classmethod
    def _validate_reason(cls, value: str) -> str:
        return _clean_ident(value, field_name="reason", max_length=256)

    @field_validator("request_id")
    @classmethod
    def _validate_req_id(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="request_id", max_length=64)


class InviteUserRequest(BaseModel):
    """Invite/onboard an enterprise user mapped to their verified OIDC subject (no passwords)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    subject: str = Field(min_length=1, max_length=128)
    email: str = Field(min_length=3, max_length=180)
    display_name: str = Field(min_length=1, max_length=180)
    identity_provider: str = Field(default="oidc_rs256", min_length=1, max_length=128)
    department: str | None = Field(default=None, min_length=1, max_length=128)
    activate_immediately: bool = False
    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("subject", "email", "display_name", "identity_provider")
    @classmethod
    def _validate_required_fields(cls, value: str) -> str:
        return _clean_ident(value, field_name="user_field", max_length=180)

    @field_validator("email")
    @classmethod
    def _validate_email_shape(cls, value: str) -> str:
        if "@" not in value or "." not in value.split("@")[-1]:
            raise ValueError("email must be a valid enterprise email address.")
        return value.lower()

    @field_validator("department")
    @classmethod
    def _validate_dept(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="department", max_length=128)

    @field_validator("request_id")
    @classmethod
    def _validate_req_id(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="request_id", max_length=64)


class UserLifecycleRequest(BaseModel):
    """Transition a user's account status (active, suspended, deactivated)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    target_status: UserStatus
    reason: str = Field(min_length=3, max_length=256)
    revoke_active_sessions: bool = True
    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("target_status")
    @classmethod
    def _reject_return_to_invited(cls, value: UserStatus) -> UserStatus:
        if value == UserStatus.INVITED:
            raise ValueError("Cannot transition an onboarded user back to 'invited'.")
        return value

    @field_validator("reason")
    @classmethod
    def _validate_reason(cls, value: str) -> str:
        return _clean_ident(value, field_name="reason", max_length=256)

    @field_validator("request_id")
    @classmethod
    def _validate_req_id(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="request_id", max_length=64)


class CreateRoleRequest(BaseModel):
    """Define a tenant-scoped RBAC role using canonical platform permissions."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    role_name: str = Field(min_length=2, max_length=64)
    description: str = Field(min_length=3, max_length=256)
    permissions: list[str] = Field(min_length=1, max_length=128)
    inherits_from_role_id: UUID | None = None
    is_admin_role: bool = False
    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("role_name")
    @classmethod
    def _validate_role_name(cls, value: str) -> str:
        return _clean_ident(value, field_name="role_name", max_length=64)

    @field_validator("description")
    @classmethod
    def _validate_desc(cls, value: str) -> str:
        return _clean_ident(value, field_name="description", max_length=256)

    @field_validator("permissions")
    @classmethod
    def _validate_permissions(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        seen: set[str] = set()
        for perm in value:
            p = _clean_ident(perm, field_name="permission", max_length=64)
            if p not in _CANONICAL_PERMISSION_SET:
                raise ValueError(f"Unrecognized platform permission '{p}'.")
            if p not in seen:
                seen.add(p)
                cleaned.append(p)
        return cleaned

    @field_validator("request_id")
    @classmethod
    def _validate_req_id(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="request_id", max_length=64)


class AssignRoleRequest(BaseModel):
    """Assign an RBAC role to a tenant user."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    role_id: UUID
    justification: str = Field(min_length=3, max_length=256)
    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("justification")
    @classmethod
    def _validate_justification(cls, value: str) -> str:
        return _clean_ident(value, field_name="justification", max_length=256)

    @field_validator("request_id")
    @classmethod
    def _validate_req_id(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="request_id", max_length=64)


class EnterpriseSecurityPolicyConfig(BaseModel):
    """Declarative cross-module governance posture aligned with existing module safeguards."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    minimum_protection_mode: CryptographicMode = CryptographicMode.CLASSICAL
    crypto_engine_policy_name: str = Field(
        default="nist-pqc-baseline", min_length=1, max_length=128
    )
    hndl_critical_threshold: float = Field(default=80.0, ge=50.0, le=100.0)
    hndl_high_threshold: float = Field(default=60.0, ge=25.0, le=95.0)
    migration_require_approval_for_execution: bool = True
    migration_block_silent_downgrade: bool = True
    vault_policy_requirement: VaultPolicyRequirement = VaultPolicyRequirement.CLASSICAL_ALLOWED
    vault_max_retention_days: int = Field(default=365, ge=1, le=3650)
    vault_max_file_bytes: int = Field(
        default=DEFAULT_VAULT_MAX_FILE_BYTES, ge=1024, le=64 * 1024 * 1024
    )
    communications_policy_requirement: CommPolicyRequirement = (
        CommPolicyRequirement.CLASSICAL_ALLOWED
    )
    communications_max_epoch_ttl_seconds: int = Field(default=86_400, ge=60, le=30 * 86_400)
    auth_max_grant_ttl_seconds: int = Field(default=3_600, ge=300, le=86_400)
    require_mfa_for_sensitive_admin_ops: bool = True

    @model_validator(mode="after")
    def _validate_safeguards(self) -> EnterpriseSecurityPolicyConfig:
        if self.minimum_protection_mode == CryptographicMode.UNKNOWN:
            raise ValueError("minimum_protection_mode cannot be 'unknown'.")
        if self.hndl_high_threshold >= self.hndl_critical_threshold:
            raise ValueError(
                "hndl_high_threshold must be strictly less than hndl_critical_threshold."
            )
        if not self.migration_block_silent_downgrade:
            raise ValueError("Enterprise policy cannot disable PQC anti-downgrade safeguards.")
        if self.minimum_protection_mode == CryptographicMode.POST_QUANTUM and (
            self.vault_policy_requirement != VaultPolicyRequirement.PQC_REQUIRED
            or self.communications_policy_requirement != CommPolicyRequirement.PQC_REQUIRED
        ):
            raise ValueError(
                "POST_QUANTUM minimum enterprise policy requires PQC_REQUIRED across "
                "Vault and Communications."
            )
        if self.minimum_protection_mode == CryptographicMode.HYBRID and (
            self.vault_policy_requirement == VaultPolicyRequirement.CLASSICAL_ALLOWED
            or self.communications_policy_requirement == CommPolicyRequirement.CLASSICAL_ALLOWED
        ):
            raise ValueError(
                "HYBRID minimum enterprise policy forbids CLASSICAL_ALLOWED in "
                "Vault or Communications."
            )
        return self


class UpsertEnterprisePolicyRequest(BaseModel):
    """Create or version a tenant enterprise security policy (enforces optimistic versioning)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    policy_name: str = Field(default="enterprise-security-baseline", min_length=1, max_length=128)
    expected_version: int | None = Field(default=None, ge=0)
    config: EnterpriseSecurityPolicyConfig = Field(default_factory=EnterpriseSecurityPolicyConfig)
    change_summary: str = Field(min_length=3, max_length=256)
    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("policy_name", "change_summary")
    @classmethod
    def _validate_text(cls, value: str) -> str:
        return _clean_ident(value, field_name="policy_field", max_length=256)

    @field_validator("request_id")
    @classmethod
    def _validate_req_id(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="request_id", max_length=64)


class CreateApprovalRequest(BaseModel):
    """Submit a dual-control governance approval request."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    request_type: ApprovalRequestType
    target_resource_type: str = Field(min_length=1, max_length=64)
    target_resource_id: str = Field(min_length=1, max_length=128)
    expected_policy_version: int | None = Field(default=None, ge=0)
    proposed_changes: dict[str, Any] = Field(default_factory=dict)
    rationale: str = Field(min_length=5, max_length=512)
    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("target_resource_type", "target_resource_id", "rationale")
    @classmethod
    def _validate_fields(cls, value: str) -> str:
        return _clean_ident(value, field_name="approval_field", max_length=512)

    @field_validator("proposed_changes")
    @classmethod
    def _sanitize_changes(cls, value: dict[str, Any]) -> dict[str, Any]:
        return sanitize_evidence_metadata(value, field_label="admin.proposed_changes")

    @field_validator("request_id")
    @classmethod
    def _validate_req_id(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="request_id", max_length=64)


class DecideApprovalRequest(BaseModel):
    """Approve or reject a pending governance request (enforces requester != approver)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    decision: ApprovalStatus
    decision_rationale: str = Field(min_length=5, max_length=512)
    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("decision")
    @classmethod
    def _validate_decision(cls, value: ApprovalStatus) -> ApprovalStatus:
        if value not in {ApprovalStatus.APPROVED, ApprovalStatus.REJECTED}:
            raise ValueError("Decision must be either 'approved' or 'rejected'.")
        return value

    @field_validator("decision_rationale")
    @classmethod
    def _validate_rationale(cls, value: str) -> str:
        return _clean_ident(value, field_name="decision_rationale", max_length=512)

    @field_validator("request_id")
    @classmethod
    def _validate_req_id(cls, value: str | None) -> str | None:
        return _clean_opt_ident(value, field_name="request_id", max_length=64)


# --- Public Response Summaries ---


class TenantSummary(BaseModel):
    """Tenant governance metadata, quotas, and security posture."""

    model_config = ConfigDict(frozen=True)

    record_id: UUID
    tenant_id: str
    display_name: str
    organization_domain: str | None = None
    status: TenantStatus
    quotas: TenantQuotas
    security_settings: TenantSecuritySettings
    created_by_actor_id: str | None = None
    suspended_at: datetime | None = None
    archived_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class AdminUserSummary(BaseModel):
    """Sanitized tenant user record (zero password/credential material)."""

    model_config = ConfigDict(frozen=True)

    user_id: UUID
    tenant_id: str
    subject: str
    email: str
    display_name: str
    identity_provider: str
    department: str | None = None
    status: UserStatus
    roles: list[str] = Field(default_factory=list)
    effective_permissions: list[str] = Field(default_factory=list)
    tokens_revoked_before: datetime | None = None
    invited_by_actor_id: str | None = None
    activated_at: datetime | None = None
    suspended_at: datetime | None = None
    deactivated_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


class RoleSummary(BaseModel):
    """RBAC role metadata with direct and resolved effective permissions."""

    model_config = ConfigDict(frozen=True)

    role_id: UUID
    tenant_id: str
    role_name: str
    description: str
    is_system: bool
    is_admin_role: bool
    inherits_from_role_id: UUID | None = None
    direct_permissions: list[str]
    effective_permissions: list[str]
    created_by_actor_id: str | None = None
    created_at: datetime


class UserRoleAssignmentSummary(BaseModel):
    """Assignment lineage linking tenant user to an RBAC role."""

    model_config = ConfigDict(frozen=True)

    assignment_id: UUID
    tenant_id: str
    user_id: UUID
    role_id: UUID
    role_name: str
    status: str
    justification: str
    assigned_by_actor_id: str | None = None
    revoked_by_actor_id: str | None = None
    revoked_at: datetime | None = None
    created_at: datetime


class EnterprisePolicySummary(BaseModel):
    """Versioned enterprise security policy record."""

    model_config = ConfigDict(frozen=True)

    policy_id: UUID
    tenant_id: str
    policy_name: str
    version_number: int = Field(ge=1)
    is_active: bool
    config: EnterpriseSecurityPolicyConfig
    change_summary: str
    created_by_actor_id: str | None = None
    approved_by_actor_id: str | None = None
    approval_request_id: UUID | None = None
    request_id: str
    created_at: datetime


class ApprovalRequestSummary(BaseModel):
    """Immutable dual-control governance approval record."""

    model_config = ConfigDict(frozen=True)

    approval_id: UUID
    tenant_id: str
    request_type: ApprovalRequestType
    target_resource_type: str
    target_resource_id: str
    expected_policy_version: int | None = None
    proposed_changes: dict[str, Any] = Field(default_factory=dict)
    rationale: str
    status: ApprovalStatus
    requester_actor_id: str
    approver_actor_id: str | None = None
    decision_rationale: str | None = None
    decision_digest_sha256: str | None = None
    decided_at: datetime | None = None
    executed_at: datetime | None = None
    request_id: str
    created_at: datetime


class AdminActivityEventSummary(BaseModel):
    """Tamper-evident administrative activity audit event."""

    model_config = ConfigDict(frozen=True)

    event_id: UUID
    tenant_id: str
    action: str
    resource_type: str
    resource_id: str
    outcome: str
    actor_id: str | None = None
    request_id: str
    details: dict[str, Any] = Field(default_factory=dict)
    event_hash_sha256: str
    created_at: datetime


class GovernancePostureSummary(BaseModel):
    """Sanitized tenant governance, user, RBAC, policy, and approval telemetry summary."""

    model_config = ConfigDict(frozen=True)

    tenant_registered: bool
    tenant_status: str
    active_users: int = Field(ge=0)
    invited_users: int = Field(ge=0)
    suspended_users: int = Field(ge=0)
    total_roles: int = Field(ge=0)
    active_enterprise_policy_name: str | None = None
    active_enterprise_policy_version: int | None = None
    minimum_protection_mode: CryptographicMode | None = None
    pending_approvals_count: int = Field(ge=0)
    approved_requests_count: int = Field(ge=0)
    activity_events_count: int = Field(ge=0)


class AdministrationPort(Protocol):
    """Public cross-module interface exposed by Enterprise Administration."""

    def get_active_enterprise_policy(
        self, *, tenant_id: str, policy_name: str = "enterprise-security-baseline"
    ) -> EnterprisePolicySummary | None: ...

    def get_governance_posture_summary(self, *, tenant_id: str) -> GovernancePostureSummary: ...
