"""Versioned REST API endpoints for Enterprise Administration & Governance."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Query, Request, status
from sqlalchemy.orm import Session

from app.api.v1.audit import build_audit_service
from app.api.v1.schemas.administration import (
    AdminActivityEventListResponse,
    AdminPrincipalContextResponse,
    AdminUserListResponse,
    ApprovalRequestListResponse,
    EnterprisePolicyListResponse,
    PermissionCatalogResponse,
    RevokeSessionsRequest,
    RoleListResponse,
)
from app.core.auth import AuthenticatedPrincipal, get_current_principal, require_permissions
from app.core.errors import NotFoundError
from app.core.logging import request_id_var
from app.db.session import get_db
from app.domain.types import CorrelationContext
from app.modules.administration import (
    AdministrationService,
    AdminUserSummary,
    ApprovalRequestSummary,
    ApprovalRequestType,
    ApprovalStatus,
    AssignRoleRequest,
    CreateApprovalRequest,
    CreateRoleRequest,
    DecideApprovalRequest,
    EnterprisePolicySummary,
    InviteUserRequest,
    RegisterTenantRequest,
    RoleSummary,
    TenantLifecycleRequest,
    TenantSummary,
    UpdateTenantConfigRequest,
    UpsertEnterprisePolicyRequest,
    UserLifecycleRequest,
    UserRoleAssignmentSummary,
    UserStatus,
)
from app.schemas.common import ErrorResponse

router = APIRouter(
    prefix="/admin",
    tags=["enterprise-administration"],
    responses={
        401: {"model": ErrorResponse, "description": "Authentication required or invalid."},
        403: {"model": ErrorResponse, "description": "Insufficient administrative permissions."},
    },
)


def _correlation(principal: AuthenticatedPrincipal) -> CorrelationContext:
    ctx_req = request_id_var.get("-")
    req_id = ctx_req if ctx_req != "-" else str(uuid4())
    return CorrelationContext(
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        request_id=req_id,
    )


def _get_admin_service(
    request: Request,
    db: Session = Depends(get_db),
) -> AdministrationService:
    return AdministrationService(db, audit_port=build_audit_service(db, request))


@router.get(
    "/me",
    response_model=AdminPrincipalContextResponse,
    summary="Inspect authenticated principal identity and RBAC capabilities",
)
def get_admin_principal_context(
    principal: AuthenticatedPrincipal = Depends(get_current_principal),
) -> AdminPrincipalContextResponse:
    return AdminPrincipalContextResponse(
        subject=principal.subject,
        tenant_id=principal.tenant_id,
        roles=sorted(principal.roles),
        permissions=sorted(principal.permissions),
    )


@router.get(
    "/permissions",
    response_model=PermissionCatalogResponse,
    summary="List canonical platform RBAC permissions",
)
def list_permissions(
    _principal: AuthenticatedPrincipal = Depends(require_permissions("admin:role:read")),
    service: AdministrationService = Depends(_get_admin_service),
) -> PermissionCatalogResponse:
    return PermissionCatalogResponse(permissions=list(service.list_canonical_permissions()))


# --- Tenant Administration ---


@router.post(
    "/tenants",
    response_model=TenantSummary,
    status_code=status.HTTP_201_CREATED,
    summary="Register the caller's tenant into centralized administration governance",
    responses={409: {"model": ErrorResponse, "description": "Tenant already registered."}},
)
def register_tenant(
    payload: RegisterTenantRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("admin:tenant:write")),
    service: AdministrationService = Depends(_get_admin_service),
) -> TenantSummary:
    return service.register_tenant(
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        request=payload,
        correlation=_correlation(principal),
    )


@router.get(
    "/tenants/me",
    response_model=TenantSummary,
    summary="Retrieve metadata, quotas, and security posture for the caller's tenant",
    responses={404: {"model": ErrorResponse, "description": "Tenant not registered."}},
)
def get_my_tenant(
    principal: AuthenticatedPrincipal = Depends(require_permissions("admin:tenant:read")),
    service: AdministrationService = Depends(_get_admin_service),
) -> TenantSummary:
    return service.get_tenant(tenant_id=principal.tenant_id)


@router.patch(
    "/tenants/me",
    response_model=TenantSummary,
    summary="Update quotas, organization domain, and security settings for caller's tenant",
    responses={
        404: {"model": ErrorResponse, "description": "Tenant not registered."},
        409: {"model": ErrorResponse, "description": "Tenant status prohibits modification."},
    },
)
def update_my_tenant(
    payload: UpdateTenantConfigRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("admin:tenant:write")),
    service: AdministrationService = Depends(_get_admin_service),
) -> TenantSummary:
    return service.update_tenant_config(
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        request=payload,
        correlation=_correlation(principal),
    )


@router.post(
    "/tenants/me/lifecycle",
    response_model=TenantSummary,
    summary="Transition tenant lifecycle status (active, suspended, archived)",
    responses={
        404: {"model": ErrorResponse, "description": "Tenant not registered."},
        409: {"model": ErrorResponse, "description": "Invalid lifecycle transition."},
    },
)
def transition_my_tenant_lifecycle(
    payload: TenantLifecycleRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("admin:tenant:write")),
    service: AdministrationService = Depends(_get_admin_service),
) -> TenantSummary:
    return service.transition_tenant_lifecycle(
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        request=payload,
        correlation=_correlation(principal),
    )


# --- User & Identity Administration ---


@router.post(
    "/users/invite",
    response_model=AdminUserSummary,
    status_code=status.HTTP_201_CREATED,
    summary="Invite or onboard a tenant user linked to an external RS256/OIDC subject",
    responses={
        404: {"model": ErrorResponse, "description": "Tenant not registered."},
        409: {"model": ErrorResponse, "description": "Quota exceeded or duplicate user."},
    },
)
def invite_user(
    payload: InviteUserRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("admin:user:write")),
    service: AdministrationService = Depends(_get_admin_service),
) -> AdminUserSummary:
    return service.invite_user(
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        request=payload,
        correlation=_correlation(principal),
    )


@router.get(
    "/users",
    response_model=AdminUserListResponse,
    summary="List tenant-scoped user accounts with resolved roles and effective permissions",
)
def list_users(
    principal: AuthenticatedPrincipal = Depends(require_permissions("admin:user:read")),
    service: AdministrationService = Depends(_get_admin_service),
    status_filter: Annotated[UserStatus | None, Query(alias="status")] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AdminUserListResponse:
    items, total = service.list_users(
        tenant_id=principal.tenant_id,
        status=status_filter,
        limit=limit,
        offset=offset,
    )
    return AdminUserListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get(
    "/users/{user_id}",
    response_model=AdminUserSummary,
    summary="Retrieve a tenant-scoped user account",
    responses={404: {"model": ErrorResponse, "description": "User not found."}},
)
def get_user(
    user_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permissions("admin:user:read")),
    service: AdministrationService = Depends(_get_admin_service),
) -> AdminUserSummary:
    return service.get_user(tenant_id=principal.tenant_id, user_id=user_id)


@router.post(
    "/users/{user_id}/lifecycle",
    response_model=AdminUserSummary,
    summary="Activate, suspend, or deactivate a tenant user with last-admin protection",
    responses={
        404: {"model": ErrorResponse, "description": "User not found."},
        409: {"model": ErrorResponse, "description": "Last active admin or invalid transition."},
    },
)
def transition_user_lifecycle(
    user_id: UUID,
    payload: UserLifecycleRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("admin:user:write")),
    service: AdministrationService = Depends(_get_admin_service),
) -> AdminUserSummary:
    return service.transition_user_lifecycle(
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        user_id=user_id,
        request=payload,
        correlation=_correlation(principal),
    )


@router.post(
    "/users/{user_id}/revoke-sessions",
    response_model=AdminUserSummary,
    summary="Immediately invalidate active bearer sessions issued before this timestamp",
    responses={404: {"model": ErrorResponse, "description": "User not found."}},
)
def revoke_user_sessions(
    user_id: UUID,
    payload: RevokeSessionsRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("admin:user:write")),
    service: AdministrationService = Depends(_get_admin_service),
) -> AdminUserSummary:
    return service.revoke_user_sessions(
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        user_id=user_id,
        reason=payload.reason,
        request_id=payload.request_id,
        correlation=_correlation(principal),
    )


@router.post(
    "/users/{user_id}/roles",
    response_model=UserRoleAssignmentSummary,
    status_code=status.HTTP_201_CREATED,
    summary="Assign an RBAC role to a tenant user (blocks privilege escalation and self-grant)",
    responses={
        404: {"model": ErrorResponse, "description": "User or role not found."},
        409: {"model": ErrorResponse, "description": "Role already assigned."},
    },
)
def assign_role_to_user(
    user_id: UUID,
    payload: AssignRoleRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("admin:role:write")),
    service: AdministrationService = Depends(_get_admin_service),
) -> UserRoleAssignmentSummary:
    return service.assign_role_to_user(
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        user_id=user_id,
        request=payload,
        caller_permissions=principal.permissions,
        correlation=_correlation(principal),
    )


@router.delete(
    "/users/{user_id}/roles/{role_id}",
    response_model=UserRoleAssignmentSummary,
    summary="Revoke an active RBAC role assignment (preserves last active admin)",
    responses={
        404: {"model": ErrorResponse, "description": "Assignment not found."},
        409: {"model": ErrorResponse, "description": "Cannot revoke last active administrator."},
    },
)
def revoke_user_role(
    user_id: UUID,
    role_id: UUID,
    reason: Annotated[str, Query(min_length=3, max_length=256)],
    principal: AuthenticatedPrincipal = Depends(require_permissions("admin:role:write")),
    service: AdministrationService = Depends(_get_admin_service),
) -> UserRoleAssignmentSummary:
    return service.revoke_user_role(
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        user_id=user_id,
        role_id=role_id,
        reason=reason,
        correlation=_correlation(principal),
    )


# --- Roles ---


@router.post(
    "/roles",
    response_model=RoleSummary,
    status_code=status.HTTP_201_CREATED,
    summary="Create a least-privilege tenant role with optional non-cyclic inheritance",
    responses={409: {"model": ErrorResponse, "description": "Duplicate role name or cycle."}},
)
def create_role(
    payload: CreateRoleRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("admin:role:write")),
    service: AdministrationService = Depends(_get_admin_service),
) -> RoleSummary:
    return service.create_role(
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        request=payload,
        caller_permissions=principal.permissions,
        correlation=_correlation(principal),
    )


@router.get(
    "/roles",
    response_model=RoleListResponse,
    summary="List tenant RBAC roles with resolved inherited permissions",
)
def list_roles(
    principal: AuthenticatedPrincipal = Depends(require_permissions("admin:role:read")),
    service: AdministrationService = Depends(_get_admin_service),
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> RoleListResponse:
    items, total = service.list_roles(tenant_id=principal.tenant_id, limit=limit, offset=offset)
    return RoleListResponse(items=items, total=total, limit=limit, offset=offset)


# --- Enterprise Security Policies ---


@router.post(
    "/policies",
    response_model=EnterprisePolicySummary,
    status_code=status.HTTP_201_CREATED,
    summary="Create or version a tenant enterprise security policy",
    responses={
        409: {
            "model": ErrorResponse,
            "description": "Optimistic version conflict or dual-control approval required.",
        }
    },
)
def upsert_enterprise_policy(
    payload: UpsertEnterprisePolicyRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("admin:policy:write")),
    service: AdministrationService = Depends(_get_admin_service),
) -> EnterprisePolicySummary:
    return service.upsert_enterprise_policy(
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        request=payload,
        correlation=_correlation(principal),
    )


@router.get(
    "/policies",
    response_model=EnterprisePolicyListResponse,
    summary="List immutable versioned enterprise security policies",
)
def list_enterprise_policies(
    principal: AuthenticatedPrincipal = Depends(require_permissions("admin:policy:read")),
    service: AdministrationService = Depends(_get_admin_service),
    policy_name: Annotated[str | None, Query(min_length=1, max_length=128)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> EnterprisePolicyListResponse:
    items, total = service.list_enterprise_policies(
        tenant_id=principal.tenant_id, policy_name=policy_name, limit=limit, offset=offset
    )
    return EnterprisePolicyListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get(
    "/policies/active",
    response_model=EnterprisePolicySummary,
    summary="Retrieve the currently active tenant enterprise security policy",
    responses={404: {"model": ErrorResponse, "description": "Active policy not configured."}},
)
def get_active_enterprise_policy(
    principal: AuthenticatedPrincipal = Depends(require_permissions("admin:policy:read")),
    service: AdministrationService = Depends(_get_admin_service),
    policy_name: Annotated[
        str, Query(min_length=1, max_length=128)
    ] = "enterprise-security-baseline",
) -> EnterprisePolicySummary:
    policy = service.get_active_enterprise_policy(
        tenant_id=principal.tenant_id, policy_name=policy_name
    )
    if policy is None:
        raise NotFoundError("No active enterprise security policy configured for this tenant.")
    return policy


# --- Governance & Dual-Control Approvals ---


@router.post(
    "/approvals",
    response_model=ApprovalRequestSummary,
    status_code=status.HTTP_201_CREATED,
    summary="Submit a dual-control governance approval request",
    responses={409: {"model": ErrorResponse, "description": "Stale policy version or duplicate."}},
)
def create_approval_request(
    payload: CreateApprovalRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("admin:approval:request")),
    service: AdministrationService = Depends(_get_admin_service),
) -> ApprovalRequestSummary:
    return service.create_approval_request(
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        request=payload,
        correlation=_correlation(principal),
    )


@router.get(
    "/approvals",
    response_model=ApprovalRequestListResponse,
    summary="List dual-control governance approval requests for caller's tenant",
)
def list_approvals(
    principal: AuthenticatedPrincipal = Depends(require_permissions("admin:approval:read")),
    service: AdministrationService = Depends(_get_admin_service),
    status_filter: Annotated[ApprovalStatus | None, Query(alias="status")] = None,
    request_type: Annotated[ApprovalRequestType | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ApprovalRequestListResponse:
    items, total = service.list_approvals(
        tenant_id=principal.tenant_id,
        status=status_filter,
        request_type=request_type,
        limit=limit,
        offset=offset,
    )
    return ApprovalRequestListResponse(items=items, total=total, limit=limit, offset=offset)


@router.post(
    "/approvals/{approval_id}/decide",
    response_model=ApprovalRequestSummary,
    summary="Approve or reject a pending governance request (requester != approver enforced)",
    responses={
        404: {"model": ErrorResponse, "description": "Approval request not found."},
        409: {"model": ErrorResponse, "description": "Already decided or stale state."},
    },
)
def decide_approval_request(
    approval_id: UUID,
    payload: DecideApprovalRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("admin:approval:decide")),
    service: AdministrationService = Depends(_get_admin_service),
) -> ApprovalRequestSummary:
    return service.decide_approval_request(
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        approval_id=approval_id,
        request=payload,
        caller_permissions=principal.permissions,
        correlation=_correlation(principal),
    )


# --- Activity History ---


@router.get(
    "/activity",
    response_model=AdminActivityEventListResponse,
    summary="Retrieve tamper-evident tenant administrative activity history",
)
def list_activity_events(
    principal: AuthenticatedPrincipal = Depends(require_permissions("admin:activity:read")),
    service: AdministrationService = Depends(_get_admin_service),
    resource_type: Annotated[str | None, Query(min_length=1, max_length=64)] = None,
    action: Annotated[str | None, Query(min_length=1, max_length=128)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AdminActivityEventListResponse:
    items, total = service.list_activity_events(
        tenant_id=principal.tenant_id,
        resource_type=resource_type,
        action=action,
        limit=limit,
        offset=offset,
    )
    return AdminActivityEventListResponse(items=items, total=total, limit=limit, offset=offset)
