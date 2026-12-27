"""Orchestration service & token revocation hook for Enterprise Administration."""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from pydantic import ValidationError
from sqlalchemy import inspect
from sqlalchemy.orm import Session

from app.core.auth import AuthenticatedPrincipal, TokenRevocationChecker
from app.core.errors import (
    AuthorizationError,
    ConflictError,
    NotFoundError,
    ValidationDomainError,
)
from app.core.logging import request_id_var
from app.core.sanitization import (
    derive_bounded_request_id,
    sanitize_evidence_metadata,
    validate_identifier,
    validate_pagination,
    validate_tenant_id,
)
from app.domain.ports import TenantGovernancePort, TenantGovernanceSnapshot
from app.domain.types import CorrelationContext, CryptographicMode, ModuleName
from app.modules.administration.contracts import (
    CANONICAL_PLATFORM_PERMISSIONS,
    AdminActivityEventSummary,
    AdministrationPort,
    AdminUserSummary,
    ApprovalRequestSummary,
    ApprovalRequestType,
    ApprovalStatus,
    AssignRoleRequest,
    CreateApprovalRequest,
    CreateRoleRequest,
    DecideApprovalRequest,
    EnterprisePolicySummary,
    EnterpriseSecurityPolicyConfig,
    GovernancePostureSummary,
    InviteUserRequest,
    RegisterTenantRequest,
    RoleSummary,
    TenantLifecycleRequest,
    TenantQuotas,
    TenantSecuritySettings,
    TenantStatus,
    TenantSummary,
    UpdateTenantConfigRequest,
    UpsertEnterprisePolicyRequest,
    UserLifecycleRequest,
    UserRoleAssignmentSummary,
    UserStatus,
)
from app.modules.administration.models import (
    AdminActivityEventModel,
    AdminApprovalRequestModel,
    AdminEnterprisePolicyModel,
    AdminRoleModel,
    AdminTenantModel,
    AdminUserModel,
    AdminUserRoleModel,
)
from app.modules.administration.repository import AdministrationRepository
from app.modules.audit.contracts import AuditEventInput, AuditPort

logger = logging.getLogger(__name__)


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _mode_rank(mode: CryptographicMode) -> int:
    if mode == CryptographicMode.POST_QUANTUM:
        return 3
    if mode == CryptographicMode.HYBRID:
        return 2
    if mode == CryptographicMode.CLASSICAL:
        return 1
    return 0


def _sha256_canonical(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


class DatabaseTokenRevocationChecker(TokenRevocationChecker):
    """Fail-closed revocation checker backed by persisted admin user & tenant states."""

    def __init__(self, session_factory: Callable[[], Session]) -> None:
        self._session_factory = session_factory

    def is_principal_revoked(self, principal: AuthenticatedPrincipal) -> bool:
        session = self._session_factory()
        try:
            inspector = inspect(session.connection())
            if not (inspector.has_table("admin_tenants") and inspector.has_table("admin_users")):
                return False
            repo = AdministrationRepository(session)
            tenant = repo.get_tenant(tenant_id=principal.tenant_id)
            if tenant is not None and tenant.status in (
                TenantStatus.SUSPENDED.value,
                TenantStatus.ARCHIVED.value,
            ):
                return True
            user = repo.get_user_by_subject(
                tenant_id=principal.tenant_id, subject=principal.subject
            )
            if user is None:
                return False
            if user.status in (UserStatus.SUSPENDED.value, UserStatus.DEACTIVATED.value):
                return True
            if user.tokens_revoked_before is not None:
                if principal.issued_at is None:
                    return True
                if _ensure_utc(principal.issued_at) <= _ensure_utc(user.tokens_revoked_before):
                    return True
            return False
        finally:
            session.close()


class AdministrationService(AdministrationPort):
    """Tenant-isolated service implementing Administration, RBAC, Policies, & Approvals."""

    def __init__(self, session: Session, *, audit_port: AuditPort | None = None) -> None:
        self._session = session
        self._repo = AdministrationRepository(session)
        self._audit_port = audit_port

    def _begin_tx(self) -> Any:
        if self._session.in_transaction():
            return self._session.begin_nested()
        return self._session.begin()

    def _resolve_request_id(
        self,
        explicit_request_id: str | None,
        correlation: CorrelationContext | None,
    ) -> str:
        candidate = explicit_request_id or (
            correlation.request_id if correlation is not None else None
        )
        if candidate is None:
            ctx_req = request_id_var.get()
            candidate = ctx_req if ctx_req and ctx_req != "-" else uuid.uuid4().hex[:24]
        return derive_bounded_request_id(candidate, suffix="")

    def _require_active_tenant(
        self, tenant_id: str, *, for_update: bool = False
    ) -> AdminTenantModel:
        tenant = self._repo.get_tenant(tenant_id=tenant_id, for_update=for_update)
        if tenant is None:
            raise NotFoundError(
                "Tenant must be registered in Enterprise Administration before "
                "performing this operation."
            )
        if tenant.status != TenantStatus.ACTIVE.value:
            raise ConflictError(f"Operation rejected because tenant status is '{tenant.status}'.")
        return tenant

    def _record_activity(
        self,
        *,
        tenant_id: str,
        action: str,
        resource_type: str,
        resource_id: str,
        outcome: str,
        actor_id: str | None,
        request_id: str,
        details: dict[str, Any] | None = None,
        correlation: CorrelationContext | None = None,
    ) -> AdminActivityEventModel:
        sanitized = sanitize_evidence_metadata(details or {}, field_label="admin.activity.details")
        latest = self._repo.get_latest_activity_event(tenant_id=tenant_id)
        seq = (latest.sequence_number + 1) if latest is not None else 1
        prev_hash = latest.event_hash_sha256 if latest is not None else ("0" * 64)
        event_hash = _sha256_canonical(
            {
                "tenant_id": tenant_id,
                "sequence_number": seq,
                "action": action,
                "resource_type": resource_type,
                "resource_id": resource_id,
                "outcome": outcome,
                "actor_id": actor_id,
                "request_id": request_id,
                "details": sanitized,
                "previous_event_hash_sha256": prev_hash,
            }
        )
        row = self._repo.create_activity_event(
            AdminActivityEventModel(
                tenant_id=tenant_id,
                sequence_number=seq,
                action=action,
                resource_type=resource_type,
                resource_id=resource_id,
                outcome=outcome,
                actor_id=actor_id,
                request_id=request_id,
                details=sanitized,
                previous_event_hash_sha256=prev_hash,
                event_hash_sha256=event_hash,
            )
        )
        if self._audit_port is not None:
            self._audit_port.record_event(
                AuditEventInput(
                    source_module=ModuleName.ADMINISTRATION,
                    action=action,
                    resource_type=resource_type,
                    resource_id=resource_id,
                    outcome=outcome,
                    metadata=sanitized,
                ),
                context=correlation
                or CorrelationContext(
                    tenant_id=tenant_id,
                    actor_id=actor_id,
                    request_id=request_id,
                ),
            )
        return row

    # --- Role & Permission Resolution Helpers ---

    def _resolve_role_effective(
        self, roles_by_id: dict[UUID, AdminRoleModel], role_id: UUID
    ) -> tuple[list[str], bool]:
        visited: set[UUID] = set()
        perms: set[str] = set()
        effective_admin = False
        current_id: UUID | None = role_id
        while current_id is not None:
            if current_id in visited:
                raise ConflictError("Cyclic role inheritance detected.")
            visited.add(current_id)
            role = roles_by_id.get(current_id)
            if role is None:
                raise NotFoundError("Referenced parent role was not found for this tenant.")
            perms.update(role.permissions)
            if role.is_admin_role:
                effective_admin = True
            current_id = role.inherits_from_role_id
        return sorted(perms), effective_admin

    def _to_tenant_summary(self, row: AdminTenantModel) -> TenantSummary:
        return TenantSummary(
            record_id=row.id,
            tenant_id=row.tenant_id,
            display_name=row.display_name,
            organization_domain=row.organization_domain,
            status=TenantStatus(row.status),
            quotas=TenantQuotas.model_validate(row.quotas),
            security_settings=TenantSecuritySettings.model_validate(row.security_settings),
            created_by_actor_id=row.created_by_actor_id,
            suspended_at=row.suspended_at,
            archived_at=row.archived_at,
            created_at=_ensure_utc(row.created_at),
            updated_at=_ensure_utc(row.updated_at),
        )

    def _to_role_summary(
        self, row: AdminRoleModel, roles_by_id: dict[UUID, AdminRoleModel]
    ) -> RoleSummary:
        effective, is_effective_admin = self._resolve_role_effective(roles_by_id, row.id)
        return RoleSummary(
            role_id=row.id,
            tenant_id=row.tenant_id,
            role_name=row.role_name,
            description=row.description,
            is_system=row.is_system,
            is_admin_role=is_effective_admin,
            inherits_from_role_id=row.inherits_from_role_id,
            direct_permissions=sorted(set(row.permissions)),
            effective_permissions=effective,
            created_by_actor_id=row.created_by_actor_id,
            created_at=_ensure_utc(row.created_at),
        )

    def _to_user_summary(
        self,
        user: AdminUserModel,
        assignments: list[AdminUserRoleModel],
        roles_by_id: dict[UUID, AdminRoleModel],
    ) -> AdminUserSummary:
        role_names: list[str] = []
        effective_perms: set[str] = set()
        for assign in assignments:
            role = roles_by_id.get(assign.role_id)
            if role is not None:
                role_names.append(role.role_name)
                perms, _ = self._resolve_role_effective(roles_by_id, role.id)
                effective_perms.update(perms)
        return AdminUserSummary(
            user_id=user.id,
            tenant_id=user.tenant_id,
            subject=user.subject,
            email=user.email,
            display_name=user.display_name,
            identity_provider=user.identity_provider,
            department=user.department,
            status=UserStatus(user.status),
            roles=sorted(set(role_names)),
            effective_permissions=sorted(effective_perms),
            tokens_revoked_before=user.tokens_revoked_before,
            invited_by_actor_id=user.invited_by_actor_id,
            activated_at=user.activated_at,
            suspended_at=user.suspended_at,
            deactivated_at=user.deactivated_at,
            created_at=_ensure_utc(user.created_at),
            updated_at=_ensure_utc(user.updated_at),
        )

    def _to_policy_summary(self, row: AdminEnterprisePolicyModel) -> EnterprisePolicySummary:
        return EnterprisePolicySummary(
            policy_id=row.id,
            tenant_id=row.tenant_id,
            policy_name=row.policy_name,
            version_number=row.version_number,
            is_active=row.is_active,
            config=EnterpriseSecurityPolicyConfig.model_validate(row.config),
            change_summary=row.change_summary,
            created_by_actor_id=row.created_by_actor_id,
            approved_by_actor_id=row.approved_by_actor_id,
            approval_request_id=row.approval_request_id,
            request_id=row.request_id,
            created_at=_ensure_utc(row.created_at),
        )

    def _to_approval_summary(self, row: AdminApprovalRequestModel) -> ApprovalRequestSummary:
        return ApprovalRequestSummary(
            approval_id=row.id,
            tenant_id=row.tenant_id,
            request_type=ApprovalRequestType(row.request_type),
            target_resource_type=row.target_resource_type,
            target_resource_id=row.target_resource_id,
            expected_policy_version=row.expected_policy_version,
            proposed_changes=dict(row.proposed_changes),
            rationale=row.rationale,
            status=ApprovalStatus(row.status),
            requester_actor_id=row.requester_actor_id,
            approver_actor_id=row.approver_actor_id,
            decision_rationale=row.decision_rationale,
            decision_digest_sha256=row.decision_digest_sha256,
            decided_at=row.decided_at,
            executed_at=row.executed_at,
            request_id=row.request_id,
            created_at=_ensure_utc(row.created_at),
        )

    def _to_activity_summary(self, row: AdminActivityEventModel) -> AdminActivityEventSummary:
        return AdminActivityEventSummary(
            event_id=row.id,
            tenant_id=row.tenant_id,
            action=row.action,
            resource_type=row.resource_type,
            resource_id=row.resource_id,
            outcome=row.outcome,
            actor_id=row.actor_id,
            request_id=row.request_id,
            details=dict(row.details),
            event_hash_sha256=row.event_hash_sha256,
            created_at=_ensure_utc(row.created_at),
        )

    # --- Permission Catalog ---

    def list_canonical_permissions(self) -> tuple[str, ...]:
        return CANONICAL_PLATFORM_PERMISSIONS

    # --- Workstream 1: Tenant Administration ---

    def register_tenant(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        request: RegisterTenantRequest,
        correlation: CorrelationContext | None = None,
    ) -> TenantSummary:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_request_id(request.request_id, correlation)

        with self._begin_tx():
            existing_req = self._repo.get_tenant_by_request_id(
                tenant_id=scoped_tenant, request_id=req_id
            )
            if existing_req is not None:
                return self._to_tenant_summary(existing_req)
            if self._repo.get_tenant(tenant_id=scoped_tenant, for_update=True) is not None:
                raise ConflictError("Tenant is already registered.")
            row = self._repo.create_tenant(
                AdminTenantModel(
                    tenant_id=scoped_tenant,
                    display_name=request.display_name,
                    organization_domain=request.organization_domain,
                    status=TenantStatus.ACTIVE.value,
                    quotas=request.quotas.model_dump(mode="json"),
                    security_settings=request.security_settings.model_dump(mode="json"),
                    request_id=req_id,
                    created_by_actor_id=clean_actor,
                )
            )
            self._record_activity(
                tenant_id=scoped_tenant,
                action="tenant.registered",
                resource_type="tenant",
                resource_id=scoped_tenant,
                outcome="succeeded",
                actor_id=clean_actor,
                request_id=req_id,
                details={"display_name": request.display_name},
                correlation=correlation,
            )
            return self._to_tenant_summary(row)

    def get_tenant(self, *, tenant_id: str) -> TenantSummary:
        scoped_tenant = validate_tenant_id(tenant_id)
        row = self._repo.get_tenant(tenant_id=scoped_tenant)
        if row is None:
            raise NotFoundError("Tenant is not registered.")
        return self._to_tenant_summary(row)

    def update_tenant_config(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        request: UpdateTenantConfigRequest,
        correlation: CorrelationContext | None = None,
    ) -> TenantSummary:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_request_id(request.request_id, correlation)

        with self._begin_tx():
            tenant = self._repo.get_tenant(tenant_id=scoped_tenant, for_update=True)
            if tenant is None:
                raise NotFoundError("Tenant is not registered.")
            if tenant.status == TenantStatus.ARCHIVED.value:
                raise ConflictError("Archived tenants cannot be modified.")
            if request.display_name is not None:
                tenant.display_name = request.display_name
            if request.organization_domain is not None:
                tenant.organization_domain = request.organization_domain
            if request.quotas is not None:
                tenant.quotas = request.quotas.model_dump(mode="json")
            if request.security_settings is not None:
                tenant.security_settings = request.security_settings.model_dump(mode="json")
            self._repo.flush()
            self._record_activity(
                tenant_id=scoped_tenant,
                action="tenant.config_updated",
                resource_type="tenant",
                resource_id=scoped_tenant,
                outcome="succeeded",
                actor_id=clean_actor,
                request_id=req_id,
                details={"status": tenant.status},
                correlation=correlation,
            )
            return self._to_tenant_summary(tenant)

    def transition_tenant_lifecycle(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        request: TenantLifecycleRequest,
        correlation: CorrelationContext | None = None,
    ) -> TenantSummary:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_request_id(request.request_id, correlation)

        with self._begin_tx():
            tenant = self._repo.get_tenant(tenant_id=scoped_tenant, for_update=True)
            if tenant is None:
                raise NotFoundError("Tenant is not registered.")
            return self._transition_tenant_in_tx(
                tenant=tenant,
                actor_id=clean_actor,
                target_status=request.target_status,
                reason=request.reason,
                req_id=req_id,
                correlation=correlation,
            )

    def _transition_tenant_in_tx(
        self,
        *,
        tenant: AdminTenantModel,
        actor_id: str,
        target_status: TenantStatus,
        reason: str,
        req_id: str,
        correlation: CorrelationContext | None = None,
    ) -> TenantSummary:
        if tenant.status == TenantStatus.ARCHIVED.value:
            raise ConflictError("Archived tenants cannot transition to another status.")
        if tenant.status == target_status.value:
            raise ConflictError(f"Tenant is already in status '{target_status.value}'.")
        now = datetime.now(UTC)
        tenant.status = target_status.value
        if target_status == TenantStatus.SUSPENDED:
            tenant.suspended_at = now
        elif target_status == TenantStatus.ARCHIVED:
            tenant.archived_at = now
        self._repo.flush()
        self._record_activity(
            tenant_id=tenant.tenant_id,
            action=f"tenant.lifecycle.{target_status.value}",
            resource_type="tenant",
            resource_id=tenant.tenant_id,
            outcome="succeeded",
            actor_id=actor_id,
            request_id=req_id,
            details={"target_status": target_status.value, "reason": reason},
            correlation=correlation,
        )
        return self._to_tenant_summary(tenant)

    # --- Workstream 2: User & Identity Administration ---

    def invite_user(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        request: InviteUserRequest,
        correlation: CorrelationContext | None = None,
    ) -> AdminUserSummary:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_request_id(request.request_id, correlation)

        with self._begin_tx():
            tenant = self._require_active_tenant(scoped_tenant, for_update=True)
            existing_req = self._repo.get_user_by_request_id(
                tenant_id=scoped_tenant, request_id=req_id
            )
            if existing_req is not None:
                roles_by_id = {
                    r.id: r for r in self._repo.list_all_tenant_roles(tenant_id=scoped_tenant)
                }
                assigns = self._repo.list_active_user_roles_for_users(
                    tenant_id=scoped_tenant, user_ids=[existing_req.id]
                )
                return self._to_user_summary(existing_req, assigns, roles_by_id)

            quotas = TenantQuotas.model_validate(tenant.quotas)
            current_users = self._repo.count_users(
                tenant_id=scoped_tenant, exclude_deactivated=True
            )
            if current_users >= quotas.max_users:
                raise ConflictError("Tenant user quota reached; cannot invite additional users.")

            sec = TenantSecuritySettings.model_validate(tenant.security_settings)
            if sec.allowed_idp_domains:
                email_domain = request.email.split("@")[-1].lower()
                allowed_lower = {d.lower() for d in sec.allowed_idp_domains}
                if email_domain not in allowed_lower:
                    raise ValidationDomainError(
                        "User email domain is not permitted by tenant allowed_idp_domains policy."
                    )

            now = datetime.now(UTC)
            status = UserStatus.ACTIVE if request.activate_immediately else UserStatus.INVITED
            user = self._repo.create_user(
                AdminUserModel(
                    tenant_id=scoped_tenant,
                    subject=request.subject,
                    email=request.email,
                    display_name=request.display_name,
                    identity_provider=request.identity_provider,
                    department=request.department,
                    status=status.value,
                    invited_by_actor_id=clean_actor,
                    activated_at=now if status == UserStatus.ACTIVE else None,
                    request_id=req_id,
                )
            )
            self._record_activity(
                tenant_id=scoped_tenant,
                action="user.invited",
                resource_type="user",
                resource_id=str(user.id),
                outcome="succeeded",
                actor_id=clean_actor,
                request_id=req_id,
                details={"subject": user.subject, "status": user.status},
                correlation=correlation,
            )
            return self._to_user_summary(user, [], {})

    def list_users(
        self,
        *,
        tenant_id: str,
        status: UserStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[AdminUserSummary], int]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        rows = self._repo.list_users(
            tenant_id=scoped_tenant, status=status, limit=limit, offset=offset
        )
        total = self._repo.count_users(tenant_id=scoped_tenant, status=status)
        if not rows:
            return [], total
        roles_by_id = {r.id: r for r in self._repo.list_all_tenant_roles(tenant_id=scoped_tenant)}
        assigns = self._repo.list_active_user_roles_for_users(
            tenant_id=scoped_tenant, user_ids=[u.id for u in rows]
        )
        by_user: dict[UUID, list[AdminUserRoleModel]] = {}
        for assign in assigns:
            by_user.setdefault(assign.user_id, []).append(assign)
        return (
            [self._to_user_summary(u, by_user.get(u.id, []), roles_by_id) for u in rows],
            total,
        )

    def get_user(self, *, tenant_id: str, user_id: UUID) -> AdminUserSummary:
        scoped_tenant = validate_tenant_id(tenant_id)
        user = self._repo.get_user_by_id(tenant_id=scoped_tenant, user_id=user_id)
        if user is None:
            raise NotFoundError("User not found for this tenant.")
        roles_by_id = {r.id: r for r in self._repo.list_all_tenant_roles(tenant_id=scoped_tenant)}
        assigns = self._repo.list_active_user_roles_for_users(
            tenant_id=scoped_tenant, user_ids=[user.id]
        )
        return self._to_user_summary(user, assigns, roles_by_id)

    def transition_user_lifecycle(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        user_id: UUID,
        request: UserLifecycleRequest,
        correlation: CorrelationContext | None = None,
    ) -> AdminUserSummary:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_request_id(request.request_id, correlation)

        with self._begin_tx():
            self._require_active_tenant(scoped_tenant, for_update=True)
            user = self._repo.get_user_by_id(
                tenant_id=scoped_tenant, user_id=user_id, for_update=True
            )
            if user is None:
                raise NotFoundError("User not found for this tenant.")
            if user.status == UserStatus.DEACTIVATED.value:
                raise ConflictError("Deactivated users cannot transition back to another status.")
            if user.status == request.target_status.value:
                raise ConflictError(f"User is already in status '{request.target_status.value}'.")

            now = datetime.now(UTC)
            roles_by_id = {
                r.id: r for r in self._repo.list_all_tenant_roles(tenant_id=scoped_tenant)
            }
            assigns = self._repo.list_active_user_roles_for_users(
                tenant_id=scoped_tenant, user_ids=[user.id]
            )

            if request.target_status in (UserStatus.SUSPENDED, UserStatus.DEACTIVATED):
                holds_admin = any(
                    roles_by_id.get(a.role_id) is not None and roles_by_id[a.role_id].is_admin_role
                    for a in assigns
                )
                if (
                    holds_admin
                    and user.status == UserStatus.ACTIVE.value
                    and self._repo.count_active_admin_assignments(
                        tenant_id=scoped_tenant, exclude_user_id=user.id
                    )
                    == 0
                ):
                    raise ConflictError(
                        "Cannot suspend or deactivate the last active tenant administrator."
                    )

            user.status = request.target_status.value
            if request.target_status == UserStatus.ACTIVE:
                user.activated_at = now
            elif request.target_status == UserStatus.SUSPENDED:
                user.suspended_at = now
                if request.revoke_active_sessions:
                    user.tokens_revoked_before = now
            elif request.target_status == UserStatus.DEACTIVATED:
                user.deactivated_at = now
                user.tokens_revoked_before = now

            self._repo.flush()
            self._record_activity(
                tenant_id=scoped_tenant,
                action=f"user.lifecycle.{request.target_status.value}",
                resource_type="user",
                resource_id=str(user.id),
                outcome="succeeded",
                actor_id=clean_actor,
                request_id=req_id,
                details={"target_status": request.target_status.value, "reason": request.reason},
                correlation=correlation,
            )
            return self._to_user_summary(user, assigns, roles_by_id)

    def revoke_user_sessions(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        user_id: UUID,
        reason: str,
        request_id: str | None = None,
        correlation: CorrelationContext | None = None,
    ) -> AdminUserSummary:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        clean_reason = validate_identifier(reason, field_name="reason", max_length=256)
        req_id = self._resolve_request_id(request_id, correlation)

        with self._begin_tx():
            self._require_active_tenant(scoped_tenant, for_update=True)
            user = self._repo.get_user_by_id(
                tenant_id=scoped_tenant, user_id=user_id, for_update=True
            )
            if user is None:
                raise NotFoundError("User not found for this tenant.")
            now = datetime.now(UTC)
            user.tokens_revoked_before = now
            self._repo.flush()
            self._record_activity(
                tenant_id=scoped_tenant,
                action="user.auth_revoked",
                resource_type="user",
                resource_id=str(user.id),
                outcome="succeeded",
                actor_id=clean_actor,
                request_id=req_id,
                details={"reason": clean_reason, "revoked_before": now.isoformat()},
                correlation=correlation,
            )
            roles_by_id = {
                r.id: r for r in self._repo.list_all_tenant_roles(tenant_id=scoped_tenant)
            }
            assigns = self._repo.list_active_user_roles_for_users(
                tenant_id=scoped_tenant, user_ids=[user.id]
            )
            return self._to_user_summary(user, assigns, roles_by_id)

    # --- Workstream 3: RBAC & Permission Governance ---

    def create_role(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        request: CreateRoleRequest,
        caller_permissions: frozenset[str] | set[str] | None = None,
        correlation: CorrelationContext | None = None,
    ) -> RoleSummary:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_request_id(request.request_id, correlation)

        with self._begin_tx():
            self._require_active_tenant(scoped_tenant, for_update=True)
            roles_by_id = {
                r.id: r for r in self._repo.list_all_tenant_roles(tenant_id=scoped_tenant)
            }
            existing_req = self._repo.get_role_by_request_id(
                tenant_id=scoped_tenant, request_id=req_id
            )
            if existing_req is not None:
                return self._to_role_summary(existing_req, roles_by_id)

            parent_perms: list[str] = []
            parent_admin = False
            if request.inherits_from_role_id is not None:
                parent_perms, parent_admin = self._resolve_role_effective(
                    roles_by_id, request.inherits_from_role_id
                )

            effective_perms = sorted(set(request.permissions) | set(parent_perms))
            effective_admin = request.is_admin_role or parent_admin

            if caller_permissions is not None:
                if not set(effective_perms).issubset(set(caller_permissions)):
                    raise AuthorizationError(
                        "Privilege escalation denied: requested role contains permissions "
                        "not held by caller."
                    )
                if effective_admin and not (
                    "admin:role:write" in caller_permissions
                    and "admin:user:write" in caller_permissions
                ):
                    raise AuthorizationError(
                        "Caller lacks administrative authority to create an admin-tier role."
                    )

            row = self._repo.create_role(
                AdminRoleModel(
                    tenant_id=scoped_tenant,
                    role_name=request.role_name,
                    description=request.description,
                    is_system=False,
                    is_admin_role=effective_admin,
                    inherits_from_role_id=request.inherits_from_role_id,
                    permissions=list(request.permissions),
                    request_id=req_id,
                    created_by_actor_id=clean_actor,
                )
            )
            roles_by_id[row.id] = row
            self._record_activity(
                tenant_id=scoped_tenant,
                action="role.created",
                resource_type="role",
                resource_id=str(row.id),
                outcome="succeeded",
                actor_id=clean_actor,
                request_id=req_id,
                details={"role_name": row.role_name, "is_admin_role": effective_admin},
                correlation=correlation,
            )
            return self._to_role_summary(row, roles_by_id)

    def list_roles(
        self, *, tenant_id: str, limit: int = 50, offset: int = 0
    ) -> tuple[list[RoleSummary], int]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        rows = self._repo.list_roles(tenant_id=scoped_tenant, limit=limit, offset=offset)
        total = self._repo.count_roles(tenant_id=scoped_tenant)
        if not rows:
            return [], total
        roles_by_id = {r.id: r for r in self._repo.list_all_tenant_roles(tenant_id=scoped_tenant)}
        return [self._to_role_summary(r, roles_by_id) for r in rows], total

    def assign_role_to_user(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        user_id: UUID,
        request: AssignRoleRequest,
        caller_permissions: frozenset[str] | set[str] | None = None,
        correlation: CorrelationContext | None = None,
    ) -> UserRoleAssignmentSummary:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_request_id(request.request_id, correlation)

        with self._begin_tx():
            self._require_active_tenant(scoped_tenant, for_update=True)
            return self._assign_role_in_tx(
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                user_id=user_id,
                request=request,
                req_id=req_id,
                caller_permissions=caller_permissions,
                correlation=correlation,
            )

    def _assign_role_in_tx(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        user_id: UUID,
        request: AssignRoleRequest,
        req_id: str,
        caller_permissions: frozenset[str] | set[str] | None,
        correlation: CorrelationContext | None,
    ) -> UserRoleAssignmentSummary:
        roles_by_id = {r.id: r for r in self._repo.list_all_tenant_roles(tenant_id=tenant_id)}
        existing_req = self._repo.get_user_role_by_request_id(
            tenant_id=tenant_id, request_id=req_id
        )
        if existing_req is not None:
            role_obj = roles_by_id.get(existing_req.role_id)
            return UserRoleAssignmentSummary(
                assignment_id=existing_req.id,
                tenant_id=existing_req.tenant_id,
                user_id=existing_req.user_id,
                role_id=existing_req.role_id,
                role_name=role_obj.role_name if role_obj is not None else "unknown",
                status=existing_req.status,
                justification=existing_req.justification,
                assigned_by_actor_id=existing_req.assigned_by_actor_id,
                revoked_by_actor_id=existing_req.revoked_by_actor_id,
                revoked_at=existing_req.revoked_at,
                created_at=_ensure_utc(existing_req.created_at),
            )

        user = self._repo.get_user_by_id(tenant_id=tenant_id, user_id=user_id, for_update=True)
        if user is None:
            raise NotFoundError("User not found for this tenant.")
        if user.status == UserStatus.DEACTIVATED.value:
            raise ConflictError("Cannot assign roles to a deactivated user.")
        if user.subject == actor_id:
            raise AuthorizationError(
                "Self-privilege escalation is prohibited: cannot assign roles to yourself."
            )

        role = roles_by_id.get(request.role_id)
        if role is None:
            raise NotFoundError("Role not found for this tenant.")

        effective_perms, _ = self._resolve_role_effective(roles_by_id, role.id)
        if caller_permissions is not None and not set(effective_perms).issubset(
            set(caller_permissions)
        ):
            raise AuthorizationError(
                "Privilege escalation denied: role contains permissions not held by caller."
            )

        row = self._repo.create_user_role(
            AdminUserRoleModel(
                tenant_id=tenant_id,
                user_id=user.id,
                role_id=role.id,
                status="active",
                justification=request.justification,
                assigned_by_actor_id=actor_id,
                request_id=req_id,
            )
        )
        self._record_activity(
            tenant_id=tenant_id,
            action="user.role_assigned",
            resource_type="user_role",
            resource_id=str(row.id),
            outcome="succeeded",
            actor_id=actor_id,
            request_id=req_id,
            details={"user_id": str(user.id), "role_id": str(role.id), "role_name": role.role_name},
            correlation=correlation,
        )
        return UserRoleAssignmentSummary(
            assignment_id=row.id,
            tenant_id=row.tenant_id,
            user_id=row.user_id,
            role_id=row.role_id,
            role_name=role.role_name,
            status=row.status,
            justification=row.justification,
            assigned_by_actor_id=row.assigned_by_actor_id,
            revoked_by_actor_id=row.revoked_by_actor_id,
            revoked_at=row.revoked_at,
            created_at=_ensure_utc(row.created_at),
        )

    def revoke_user_role(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        user_id: UUID,
        role_id: UUID,
        reason: str,
        request_id: str | None = None,
        correlation: CorrelationContext | None = None,
    ) -> UserRoleAssignmentSummary:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        clean_reason = validate_identifier(reason, field_name="reason", max_length=256)
        req_id = self._resolve_request_id(request_id, correlation)

        with self._begin_tx():
            self._require_active_tenant(scoped_tenant, for_update=True)
            user = self._repo.get_user_by_id(
                tenant_id=scoped_tenant, user_id=user_id, for_update=True
            )
            if user is None:
                raise NotFoundError("User not found for this tenant.")
            assignment = self._repo.get_active_user_role(
                tenant_id=scoped_tenant, user_id=user_id, role_id=role_id, for_update=True
            )
            if assignment is None:
                raise NotFoundError("Active role assignment not found for this user.")

            role = self._repo.get_role_by_id(tenant_id=scoped_tenant, role_id=role_id)
            if role is None:
                raise NotFoundError("Role not found for this tenant.")

            if (
                role.is_admin_role
                and user.status == UserStatus.ACTIVE.value
                and self._repo.count_active_admin_assignments(
                    tenant_id=scoped_tenant, exclude_assignment_id=assignment.id
                )
                == 0
            ):
                raise ConflictError(
                    "Cannot revoke the last active administrator role assignment in this tenant."
                )

            now = datetime.now(UTC)
            assignment.status = "revoked"
            assignment.revoked_by_actor_id = clean_actor
            assignment.revoked_at = now
            user.tokens_revoked_before = now
            self._repo.flush()
            self._record_activity(
                tenant_id=scoped_tenant,
                action="user.role_revoked",
                resource_type="user_role",
                resource_id=str(assignment.id),
                outcome="succeeded",
                actor_id=clean_actor,
                request_id=req_id,
                details={
                    "user_id": str(user.id),
                    "role_id": str(role.id),
                    "reason": clean_reason,
                },
                correlation=correlation,
            )
            return UserRoleAssignmentSummary(
                assignment_id=assignment.id,
                tenant_id=assignment.tenant_id,
                user_id=assignment.user_id,
                role_id=assignment.role_id,
                role_name=role.role_name,
                status=assignment.status,
                justification=assignment.justification,
                assigned_by_actor_id=assignment.assigned_by_actor_id,
                revoked_by_actor_id=assignment.revoked_by_actor_id,
                revoked_at=assignment.revoked_at,
                created_at=_ensure_utc(assignment.created_at),
            )

    # --- Workstream 4: Enterprise Security Policies ---

    def upsert_enterprise_policy(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        request: UpsertEnterprisePolicyRequest,
        correlation: CorrelationContext | None = None,
    ) -> EnterprisePolicySummary:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_request_id(request.request_id, correlation)

        with self._begin_tx():
            tenant = self._require_active_tenant(scoped_tenant, for_update=True)
            return self._upsert_policy_in_tx(
                tenant=tenant,
                actor_id=clean_actor,
                request=request,
                req_id=req_id,
                approved_by_actor_id=None,
                approval_request_id=None,
                correlation=correlation,
            )

    def _upsert_policy_in_tx(
        self,
        *,
        tenant: AdminTenantModel,
        actor_id: str,
        request: UpsertEnterprisePolicyRequest,
        req_id: str,
        approved_by_actor_id: str | None,
        approval_request_id: UUID | None,
        correlation: CorrelationContext | None,
    ) -> EnterprisePolicySummary:
        existing_req = self._repo.get_policy_by_request_id(
            tenant_id=tenant.tenant_id, request_id=req_id
        )
        if existing_req is not None:
            return self._to_policy_summary(existing_req)

        current_active = self._repo.get_active_policy(
            tenant_id=tenant.tenant_id, policy_name=request.policy_name, for_update=True
        )
        current_ver = current_active.version_number if current_active is not None else 0
        if request.expected_version is not None and request.expected_version != current_ver:
            raise ConflictError(
                f"Policy version conflict: expected version {request.expected_version}, "
                f"current active version is {current_ver}."
            )

        sec = TenantSecuritySettings.model_validate(tenant.security_settings)
        if (
            current_active is not None
            and sec.require_dual_control_for_policy_changes
            and approval_request_id is None
        ):
            raise ConflictError(
                "Tenant security posture requires dual-control approval before modifying "
                "an active enterprise policy."
            )

        if current_active is not None:
            old_cfg = EnterpriseSecurityPolicyConfig.model_validate(current_active.config)
            if (
                _mode_rank(request.config.minimum_protection_mode)
                < _mode_rank(old_cfg.minimum_protection_mode)
                and approval_request_id is None
            ):
                raise ConflictError(
                    "Downgrading minimum_protection_mode requires explicit dual-control approval."
                )
            current_active.is_active = False
            self._repo.flush()

        next_ver = (
            self._repo.get_max_policy_version(
                tenant_id=tenant.tenant_id, policy_name=request.policy_name
            )
            + 1
        )
        row = self._repo.create_policy(
            AdminEnterprisePolicyModel(
                tenant_id=tenant.tenant_id,
                policy_name=request.policy_name,
                version_number=next_ver,
                is_active=True,
                config=request.config.model_dump(mode="json"),
                change_summary=request.change_summary,
                created_by_actor_id=actor_id,
                approved_by_actor_id=approved_by_actor_id,
                approval_request_id=approval_request_id,
                request_id=req_id,
            )
        )
        self._record_activity(
            tenant_id=tenant.tenant_id,
            action="policy.version_activated",
            resource_type="enterprise_policy",
            resource_id=str(row.id),
            outcome="succeeded",
            actor_id=actor_id,
            request_id=req_id,
            details={
                "policy_name": row.policy_name,
                "version_number": row.version_number,
                "minimum_protection_mode": request.config.minimum_protection_mode.value,
            },
            correlation=correlation,
        )
        return self._to_policy_summary(row)

    def get_active_enterprise_policy(
        self, *, tenant_id: str, policy_name: str = "enterprise-security-baseline"
    ) -> EnterprisePolicySummary | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        row = self._repo.get_active_policy(tenant_id=scoped_tenant, policy_name=policy_name)
        if row is None:
            return None
        return self._to_policy_summary(row)

    def list_enterprise_policies(
        self,
        *,
        tenant_id: str,
        policy_name: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[EnterprisePolicySummary], int]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        rows = self._repo.list_policies(
            tenant_id=scoped_tenant, policy_name=policy_name, limit=limit, offset=offset
        )
        total = self._repo.count_policies(tenant_id=scoped_tenant, policy_name=policy_name)
        return [self._to_policy_summary(r) for r in rows], total

    # --- Workstream 5: Governance & Dual-Control Approval Workflows ---

    def create_approval_request(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        request: CreateApprovalRequest,
        correlation: CorrelationContext | None = None,
    ) -> ApprovalRequestSummary:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_request_id(request.request_id, correlation)

        with self._begin_tx():
            self._require_active_tenant(scoped_tenant, for_update=True)
            existing_req = self._repo.get_approval_by_request_id(
                tenant_id=scoped_tenant, request_id=req_id
            )
            if existing_req is not None:
                return self._to_approval_summary(existing_req)

            if request.request_type == ApprovalRequestType.POLICY_UPDATE:
                active = self._repo.get_active_policy(
                    tenant_id=scoped_tenant, policy_name=request.target_resource_id
                )
                current_ver = active.version_number if active is not None else 0
                if (
                    request.expected_policy_version is not None
                    and request.expected_policy_version != current_ver
                ):
                    raise ConflictError(
                        f"Stale expected_policy_version {request.expected_policy_version}; "
                        f"active version is {current_ver}."
                    )
                cfg_payload = request.proposed_changes.get("config", request.proposed_changes)
                try:
                    EnterpriseSecurityPolicyConfig.model_validate(cfg_payload)
                except ValidationError as exc:
                    raise ValidationDomainError(
                        f"Invalid proposed enterprise policy config: {exc.errors()[0]['msg']}"
                    ) from exc
            elif request.request_type == ApprovalRequestType.ADMIN_ROLE_ASSIGNMENT:
                try:
                    uid = UUID(request.target_resource_id)
                    rid = UUID(str(request.proposed_changes.get("role_id", "")))
                except (ValueError, TypeError) as exc:
                    raise ValidationDomainError(
                        "ADMIN_ROLE_ASSIGNMENT requires valid target user UUID and "
                        "proposed_changes.role_id UUID."
                    ) from exc
                if self._repo.get_user_by_id(tenant_id=scoped_tenant, user_id=uid) is None:
                    raise NotFoundError("Target user for approval was not found.")
                if self._repo.get_role_by_id(tenant_id=scoped_tenant, role_id=rid) is None:
                    raise NotFoundError("Target role for approval was not found.")

            row = self._repo.create_approval(
                AdminApprovalRequestModel(
                    tenant_id=scoped_tenant,
                    request_type=request.request_type.value,
                    target_resource_type=request.target_resource_type,
                    target_resource_id=request.target_resource_id,
                    expected_policy_version=request.expected_policy_version,
                    proposed_changes=dict(request.proposed_changes),
                    rationale=request.rationale,
                    status=ApprovalStatus.PENDING.value,
                    requester_actor_id=clean_actor,
                    request_id=req_id,
                )
            )
            self._record_activity(
                tenant_id=scoped_tenant,
                action="approval.requested",
                resource_type="approval_request",
                resource_id=str(row.id),
                outcome="succeeded",
                actor_id=clean_actor,
                request_id=req_id,
                details={
                    "request_type": row.request_type,
                    "target_resource_id": row.target_resource_id,
                },
                correlation=correlation,
            )
            return self._to_approval_summary(row)

    def decide_approval_request(
        self,
        *,
        tenant_id: str,
        actor_id: str,
        approval_id: UUID,
        request: DecideApprovalRequest,
        caller_permissions: frozenset[str] | set[str] | None = None,
        correlation: CorrelationContext | None = None,
    ) -> ApprovalRequestSummary:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_request_id(request.request_id, correlation)

        with self._begin_tx():
            tenant = self._require_active_tenant(scoped_tenant, for_update=True)
            approval = self._repo.get_approval_by_id(
                tenant_id=scoped_tenant, approval_id=approval_id, for_update=True
            )
            if approval is None:
                raise NotFoundError("Approval request not found for this tenant.")
            if approval.status != ApprovalStatus.PENDING.value:
                raise ConflictError(
                    f"Approval request has already been decided with status '{approval.status}'."
                )
            if approval.requester_actor_id == clean_actor:
                raise AuthorizationError(
                    "Separation of duties violation: requester cannot approve or reject "
                    "their own request."
                )

            now = datetime.now(UTC)
            digest = _sha256_canonical(
                {
                    "tenant_id": scoped_tenant,
                    "approval_id": str(approval.id),
                    "request_type": approval.request_type,
                    "target_resource_type": approval.target_resource_type,
                    "target_resource_id": approval.target_resource_id,
                    "expected_policy_version": approval.expected_policy_version,
                    "proposed_changes": approval.proposed_changes,
                    "requester_actor_id": approval.requester_actor_id,
                    "approver_actor_id": clean_actor,
                    "decision": request.decision.value,
                    "decision_rationale": request.decision_rationale,
                    "decided_at": now.isoformat(),
                }
            )
            approval.status = request.decision.value
            approval.approver_actor_id = clean_actor
            approval.decision_rationale = request.decision_rationale
            approval.decision_digest_sha256 = digest
            approval.decided_at = now

            if request.decision == ApprovalStatus.APPROVED:
                req_type = ApprovalRequestType(approval.request_type)
                if req_type == ApprovalRequestType.POLICY_UPDATE:
                    cfg_payload = approval.proposed_changes.get("config", approval.proposed_changes)
                    change_summary = str(
                        approval.proposed_changes.get("change_summary") or approval.rationale
                    )[:256]
                    policy_req = UpsertEnterprisePolicyRequest(
                        policy_name=approval.target_resource_id,
                        expected_version=approval.expected_policy_version,
                        config=EnterpriseSecurityPolicyConfig.model_validate(cfg_payload),
                        change_summary=change_summary,
                        request_id=req_id,
                    )
                    self._upsert_policy_in_tx(
                        tenant=tenant,
                        actor_id=approval.requester_actor_id,
                        request=policy_req,
                        req_id=req_id,
                        approved_by_actor_id=clean_actor,
                        approval_request_id=approval.id,
                        correlation=correlation,
                    )
                elif req_type in (
                    ApprovalRequestType.TENANT_SUSPENSION,
                    ApprovalRequestType.TENANT_ARCHIVAL,
                ):
                    target_status = (
                        TenantStatus.SUSPENDED
                        if req_type == ApprovalRequestType.TENANT_SUSPENSION
                        else TenantStatus.ARCHIVED
                    )
                    self._transition_tenant_in_tx(
                        tenant=tenant,
                        actor_id=clean_actor,
                        target_status=target_status,
                        reason=approval.rationale,
                        req_id=req_id,
                        correlation=correlation,
                    )
                elif req_type == ApprovalRequestType.ADMIN_ROLE_ASSIGNMENT:
                    uid = UUID(approval.target_resource_id)
                    rid = UUID(str(approval.proposed_changes["role_id"]))
                    assign_req = AssignRoleRequest(
                        role_id=rid,
                        justification=approval.rationale[:256],
                        request_id=req_id,
                    )
                    self._assign_role_in_tx(
                        tenant_id=scoped_tenant,
                        actor_id=clean_actor,
                        user_id=uid,
                        request=assign_req,
                        req_id=req_id,
                        caller_permissions=caller_permissions,
                        correlation=correlation,
                    )
                approval.executed_at = now

            self._repo.flush()
            self._record_activity(
                tenant_id=scoped_tenant,
                action=f"approval.{request.decision.value}",
                resource_type="approval_request",
                resource_id=str(approval.id),
                outcome="succeeded",
                actor_id=clean_actor,
                request_id=req_id,
                details={
                    "request_type": approval.request_type,
                    "decision_digest_sha256": digest,
                },
                correlation=correlation,
            )
            return self._to_approval_summary(approval)

    def list_approvals(
        self,
        *,
        tenant_id: str,
        status: ApprovalStatus | None = None,
        request_type: ApprovalRequestType | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[ApprovalRequestSummary], int]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        rows = self._repo.list_approvals(
            tenant_id=scoped_tenant,
            status=status,
            request_type=request_type,
            limit=limit,
            offset=offset,
        )
        total = self._repo.count_approvals(
            tenant_id=scoped_tenant, status=status, request_type=request_type
        )
        return [self._to_approval_summary(r) for r in rows], total

    def list_activity_events(
        self,
        *,
        tenant_id: str,
        resource_type: str | None = None,
        action: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[AdminActivityEventSummary], int]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        rows = self._repo.list_activity_events(
            tenant_id=scoped_tenant,
            resource_type=resource_type,
            action=action,
            limit=limit,
            offset=offset,
        )
        total = self._repo.count_activity_events(
            tenant_id=scoped_tenant, resource_type=resource_type, action=action
        )
        return [self._to_activity_summary(r) for r in rows], total

    # --- Cross-Module Tenant Governance & Posture Telemetry ---

    def get_tenant_governance(
        self,
        *,
        tenant_id: str,
        session: Session | None = None,
    ) -> TenantGovernanceSnapshot | None:
        db = session if session is not None else self._session
        scoped_tenant = validate_tenant_id(tenant_id)
        inspector = inspect(db.connection())
        if not inspector.has_table("admin_tenants"):
            return None
        repo = AdministrationRepository(db)
        tenant = repo.get_tenant(tenant_id=scoped_tenant)
        if tenant is None:
            return None
        quotas = TenantQuotas.model_validate(tenant.quotas)
        policy_row = (
            repo.get_active_policy(
                tenant_id=scoped_tenant, policy_name="enterprise-security-baseline"
            )
            if inspector.has_table("admin_enterprise_policies")
            else None
        )
        cfg = (
            EnterpriseSecurityPolicyConfig.model_validate(policy_row.config)
            if policy_row is not None
            else None
        )
        return TenantGovernanceSnapshot(
            tenant_id=scoped_tenant,
            tenant_status=tenant.status,
            max_discovery_targets=quotas.max_discovery_targets,
            max_active_conversations=quotas.max_active_conversations,
            max_vault_storage_bytes=quotas.max_vault_storage_bytes,
            active_policy_name=policy_row.policy_name if policy_row is not None else None,
            active_policy_version=policy_row.version_number if policy_row is not None else None,
            minimum_protection_mode=cfg.minimum_protection_mode if cfg is not None else None,
            vault_policy_requirement=cfg.vault_policy_requirement.value
            if cfg is not None
            else None,
            vault_max_retention_days=cfg.vault_max_retention_days if cfg is not None else None,
            vault_max_file_bytes=cfg.vault_max_file_bytes if cfg is not None else None,
            communications_policy_requirement=(
                cfg.communications_policy_requirement.value if cfg is not None else None
            ),
            communications_max_epoch_ttl_seconds=(
                cfg.communications_max_epoch_ttl_seconds if cfg is not None else None
            ),
            migration_require_approval_for_execution=(
                cfg.migration_require_approval_for_execution if cfg is not None else True
            ),
            require_mfa_for_sensitive_admin_ops=(
                cfg.require_mfa_for_sensitive_admin_ops if cfg is not None else True
            ),
        )

    def get_governance_posture_summary(self, *, tenant_id: str) -> GovernancePostureSummary:
        scoped_tenant = validate_tenant_id(tenant_id)
        tenant = self._repo.get_tenant(tenant_id=scoped_tenant)
        if tenant is None:
            return GovernancePostureSummary(
                tenant_registered=False,
                tenant_status="unregistered",
                active_users=0,
                invited_users=0,
                suspended_users=0,
                total_roles=0,
                pending_approvals_count=0,
                approved_requests_count=0,
                activity_events_count=0,
            )
        active_pol = self._repo.get_active_policy(
            tenant_id=scoped_tenant, policy_name="enterprise-security-baseline"
        )
        min_mode = (
            EnterpriseSecurityPolicyConfig.model_validate(active_pol.config).minimum_protection_mode
            if active_pol is not None
            else None
        )
        return GovernancePostureSummary(
            tenant_registered=True,
            tenant_status=tenant.status,
            active_users=self._repo.count_users(tenant_id=scoped_tenant, status=UserStatus.ACTIVE),
            invited_users=self._repo.count_users(
                tenant_id=scoped_tenant, status=UserStatus.INVITED
            ),
            suspended_users=self._repo.count_users(
                tenant_id=scoped_tenant, status=UserStatus.SUSPENDED
            ),
            total_roles=self._repo.count_roles(tenant_id=scoped_tenant),
            active_enterprise_policy_name=active_pol.policy_name if active_pol else None,
            active_enterprise_policy_version=active_pol.version_number if active_pol else None,
            minimum_protection_mode=min_mode,
            pending_approvals_count=self._repo.count_approvals(
                tenant_id=scoped_tenant, status=ApprovalStatus.PENDING
            ),
            approved_requests_count=self._repo.count_approvals(
                tenant_id=scoped_tenant, status=ApprovalStatus.APPROVED
            ),
            activity_events_count=self._repo.count_activity_events(tenant_id=scoped_tenant),
        )


class DatabaseTenantGovernancePort(TenantGovernancePort):
    """Stateless TenantGovernancePort reading active tenant/policy rows on a SQLAlchemy Session."""

    def get_tenant_governance(
        self,
        *,
        tenant_id: str,
        session: Session | None = None,
    ) -> TenantGovernanceSnapshot | None:
        if session is None:
            return None
        return AdministrationService(session).get_tenant_governance(
            tenant_id=tenant_id, session=session
        )
