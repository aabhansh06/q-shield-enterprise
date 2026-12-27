"""Paginated REST API response & helper schemas for Enterprise Administration."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.errors import ValidationDomainError
from app.core.sanitization import validate_identifier, validate_optional_identifier
from app.modules.administration import (
    AdminActivityEventSummary,
    AdminUserSummary,
    ApprovalRequestSummary,
    EnterprisePolicySummary,
    RoleSummary,
)


class AdminPrincipalContextResponse(BaseModel):
    """Verified caller identity and RBAC capability snapshot from RS256 JWT claims."""

    model_config = ConfigDict(frozen=True)

    subject: str
    tenant_id: str
    roles: list[str]
    permissions: list[str]


class PermissionCatalogResponse(BaseModel):
    """Authoritative list of canonical platform permissions."""

    model_config = ConfigDict(frozen=True)

    permissions: list[str]


class RevokeSessionsRequest(BaseModel):
    """Explicit administrative session revocation payload."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    reason: str = Field(min_length=3, max_length=256)
    request_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("reason")
    @classmethod
    def _validate_reason(cls, value: str) -> str:
        try:
            return validate_identifier(value, field_name="reason", max_length=256)
        except ValidationDomainError as exc:
            raise ValueError(exc.message) from exc

    @field_validator("request_id")
    @classmethod
    def _validate_req_id(cls, value: str | None) -> str | None:
        try:
            return validate_optional_identifier(value, field_name="request_id", max_length=64)
        except ValidationDomainError as exc:
            raise ValueError(exc.message) from exc


class AdminUserListResponse(BaseModel):
    """Paginated tenant user directory response."""

    model_config = ConfigDict(frozen=True)

    items: list[AdminUserSummary]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class RoleListResponse(BaseModel):
    """Paginated tenant RBAC roles."""

    model_config = ConfigDict(frozen=True)

    items: list[RoleSummary]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class EnterprisePolicyListResponse(BaseModel):
    """Paginated versioned enterprise security policies."""

    model_config = ConfigDict(frozen=True)

    items: list[EnterprisePolicySummary]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class ApprovalRequestListResponse(BaseModel):
    """Paginated dual-control governance approvals."""

    model_config = ConfigDict(frozen=True)

    items: list[ApprovalRequestSummary]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class AdminActivityEventListResponse(BaseModel):
    """Paginated tamper-evident administrative activity log."""

    model_config = ConfigDict(frozen=True)

    items: list[AdminActivityEventSummary]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)
