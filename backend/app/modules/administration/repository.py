"""Tenant-isolated SQLAlchemy repository for Enterprise Administration & Governance."""

from __future__ import annotations

from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import ConflictError
from app.core.sanitization import (
    validate_identifier,
    validate_pagination,
    validate_tenant_id,
)
from app.modules.administration.contracts import ApprovalRequestType, ApprovalStatus, UserStatus
from app.modules.administration.models import (
    AdminActivityEventModel,
    AdminApprovalRequestModel,
    AdminEnterprisePolicyModel,
    AdminRoleModel,
    AdminTenantModel,
    AdminUserModel,
    AdminUserRoleModel,
)


class AdministrationRepository:
    """Tenant-scoped persistence gateway for Administration & Governance records."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def _supports_for_update(self) -> bool:
        return self._session.get_bind().dialect.name == "postgresql"

    def flush(self) -> None:
        """Flush staged ORM changes inside the active transaction."""
        try:
            self._session.flush()
        except IntegrityError as exc:
            self._session.rollback()
            raise ConflictError("Database integrity constraint violated.") from exc

    # --- Tenants ---

    def create_tenant(self, row: AdminTenantModel) -> AdminTenantModel:
        validate_tenant_id(row.tenant_id)
        try:
            self._session.add(row)
            self._session.flush()
            return row
        except IntegrityError as exc:
            self._session.rollback()
            raise ConflictError(
                "Tenant already registered or conflicted with an existing request_id."
            ) from exc

    def get_tenant(self, *, tenant_id: str, for_update: bool = False) -> AdminTenantModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(AdminTenantModel).where(AdminTenantModel.tenant_id == scoped_tenant)
        if for_update:
            stmt = stmt.execution_options(populate_existing=True)
            if self._supports_for_update():
                stmt = stmt.with_for_update()
        return self._session.scalar(stmt)

    def get_tenant_by_request_id(
        self, *, tenant_id: str, request_id: str
    ) -> AdminTenantModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_req = validate_identifier(request_id, field_name="request_id", max_length=64)
        return self._session.scalar(
            select(AdminTenantModel).where(
                AdminTenantModel.tenant_id == scoped_tenant,
                AdminTenantModel.request_id == clean_req,
            )
        )

    # --- Users ---

    def create_user(self, row: AdminUserModel) -> AdminUserModel:
        validate_tenant_id(row.tenant_id)
        try:
            self._session.add(row)
            self._session.flush()
            return row
        except IntegrityError as exc:
            self._session.rollback()
            raise ConflictError(
                "User subject, email, or request_id already exists for this tenant."
            ) from exc

    def get_user_by_id(
        self, *, tenant_id: str, user_id: UUID, for_update: bool = False
    ) -> AdminUserModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(AdminUserModel).where(
            AdminUserModel.tenant_id == scoped_tenant,
            AdminUserModel.id == user_id,
        )
        if for_update:
            stmt = stmt.execution_options(populate_existing=True)
            if self._supports_for_update():
                stmt = stmt.with_for_update()
        return self._session.scalar(stmt)

    def get_user_by_subject(
        self, *, tenant_id: str, subject: str, for_update: bool = False
    ) -> AdminUserModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_sub = validate_identifier(subject, field_name="subject", max_length=128)
        stmt = select(AdminUserModel).where(
            AdminUserModel.tenant_id == scoped_tenant,
            AdminUserModel.subject == clean_sub,
        )
        if for_update:
            stmt = stmt.execution_options(populate_existing=True)
            if self._supports_for_update():
                stmt = stmt.with_for_update()
        return self._session.scalar(stmt)

    def get_user_by_request_id(self, *, tenant_id: str, request_id: str) -> AdminUserModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_req = validate_identifier(request_id, field_name="request_id", max_length=64)
        return self._session.scalar(
            select(AdminUserModel).where(
                AdminUserModel.tenant_id == scoped_tenant,
                AdminUserModel.request_id == clean_req,
            )
        )

    def count_users(
        self,
        *,
        tenant_id: str,
        status: UserStatus | None = None,
        exclude_deactivated: bool = False,
    ) -> int:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(func.count())
            .select_from(AdminUserModel)
            .where(AdminUserModel.tenant_id == scoped_tenant)
        )
        if status is not None:
            stmt = stmt.where(AdminUserModel.status == status.value)
        elif exclude_deactivated:
            stmt = stmt.where(AdminUserModel.status != UserStatus.DEACTIVATED.value)
        return int(self._session.scalar(stmt) or 0)

    def list_users(
        self,
        *,
        tenant_id: str,
        status: UserStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[AdminUserModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = select(AdminUserModel).where(AdminUserModel.tenant_id == scoped_tenant)
        if status is not None:
            stmt = stmt.where(AdminUserModel.status == status.value)
        stmt = (
            stmt.order_by(AdminUserModel.created_at.desc(), AdminUserModel.id.desc())
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    # --- Roles ---

    def create_role(self, row: AdminRoleModel) -> AdminRoleModel:
        validate_tenant_id(row.tenant_id)
        try:
            self._session.add(row)
            self._session.flush()
            return row
        except IntegrityError as exc:
            self._session.rollback()
            raise ConflictError("Role name or request_id already exists for this tenant.") from exc

    def get_role_by_id(self, *, tenant_id: str, role_id: UUID) -> AdminRoleModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        return self._session.scalar(
            select(AdminRoleModel).where(
                AdminRoleModel.tenant_id == scoped_tenant,
                AdminRoleModel.id == role_id,
            )
        )

    def get_role_by_name(self, *, tenant_id: str, role_name: str) -> AdminRoleModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_name = validate_identifier(role_name, field_name="role_name", max_length=64)
        return self._session.scalar(
            select(AdminRoleModel).where(
                AdminRoleModel.tenant_id == scoped_tenant,
                AdminRoleModel.role_name == clean_name,
            )
        )

    def get_role_by_request_id(self, *, tenant_id: str, request_id: str) -> AdminRoleModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_req = validate_identifier(request_id, field_name="request_id", max_length=64)
        return self._session.scalar(
            select(AdminRoleModel).where(
                AdminRoleModel.tenant_id == scoped_tenant,
                AdminRoleModel.request_id == clean_req,
            )
        )

    def list_roles(
        self, *, tenant_id: str, limit: int = 50, offset: int = 0
    ) -> list[AdminRoleModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = (
            select(AdminRoleModel)
            .where(AdminRoleModel.tenant_id == scoped_tenant)
            .order_by(AdminRoleModel.role_name.asc(), AdminRoleModel.id.asc())
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_roles(self, *, tenant_id: str) -> int:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(func.count())
            .select_from(AdminRoleModel)
            .where(AdminRoleModel.tenant_id == scoped_tenant)
        )
        return int(self._session.scalar(stmt) or 0)

    def list_all_tenant_roles(self, *, tenant_id: str) -> list[AdminRoleModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(AdminRoleModel)
            .where(AdminRoleModel.tenant_id == scoped_tenant)
            .order_by(AdminRoleModel.role_name.asc(), AdminRoleModel.id.asc())
            .limit(200)
        )
        return list(self._session.scalars(stmt).all())

    # --- User Role Assignments ---

    def create_user_role(self, row: AdminUserRoleModel) -> AdminUserRoleModel:
        validate_tenant_id(row.tenant_id)
        try:
            self._session.add(row)
            self._session.flush()
            return row
        except IntegrityError as exc:
            self._session.rollback()
            raise ConflictError(
                "Active role assignment or request_id already exists for this user."
            ) from exc

    def get_active_user_role(
        self,
        *,
        tenant_id: str,
        user_id: UUID,
        role_id: UUID,
        for_update: bool = False,
    ) -> AdminUserRoleModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(AdminUserRoleModel).where(
            AdminUserRoleModel.tenant_id == scoped_tenant,
            AdminUserRoleModel.user_id == user_id,
            AdminUserRoleModel.role_id == role_id,
            AdminUserRoleModel.status == "active",
        )
        if for_update:
            stmt = stmt.execution_options(populate_existing=True)
            if self._supports_for_update():
                stmt = stmt.with_for_update()
        return self._session.scalar(stmt)

    def get_user_role_by_request_id(
        self, *, tenant_id: str, request_id: str
    ) -> AdminUserRoleModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_req = validate_identifier(request_id, field_name="request_id", max_length=64)
        return self._session.scalar(
            select(AdminUserRoleModel).where(
                AdminUserRoleModel.tenant_id == scoped_tenant,
                AdminUserRoleModel.request_id == clean_req,
            )
        )

    def list_active_user_roles_for_users(
        self, *, tenant_id: str, user_ids: list[UUID]
    ) -> list[AdminUserRoleModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        if not user_ids:
            return []
        stmt = (
            select(AdminUserRoleModel)
            .where(
                AdminUserRoleModel.tenant_id == scoped_tenant,
                AdminUserRoleModel.user_id.in_(user_ids),
                AdminUserRoleModel.status == "active",
            )
            .order_by(AdminUserRoleModel.created_at.asc(), AdminUserRoleModel.id.asc())
        )
        return list(self._session.scalars(stmt).all())

    def count_active_admin_assignments(
        self,
        *,
        tenant_id: str,
        exclude_user_id: UUID | None = None,
        exclude_assignment_id: UUID | None = None,
    ) -> int:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(func.count(func.distinct(AdminUserModel.id)))
            .select_from(AdminUserRoleModel)
            .join(
                AdminUserModel,
                (AdminUserModel.tenant_id == AdminUserRoleModel.tenant_id)
                & (AdminUserModel.id == AdminUserRoleModel.user_id),
            )
            .join(
                AdminRoleModel,
                (AdminRoleModel.tenant_id == AdminUserRoleModel.tenant_id)
                & (AdminRoleModel.id == AdminUserRoleModel.role_id),
            )
            .where(
                AdminUserRoleModel.tenant_id == scoped_tenant,
                AdminUserRoleModel.status == "active",
                AdminUserModel.status == UserStatus.ACTIVE.value,
                AdminRoleModel.is_admin_role.is_(True),
            )
        )
        if exclude_user_id is not None:
            stmt = stmt.where(AdminUserModel.id != exclude_user_id)
        if exclude_assignment_id is not None:
            stmt = stmt.where(AdminUserRoleModel.id != exclude_assignment_id)
        return int(self._session.scalar(stmt) or 0)

    # --- Enterprise Policies ---

    def create_policy(self, row: AdminEnterprisePolicyModel) -> AdminEnterprisePolicyModel:
        validate_tenant_id(row.tenant_id)
        try:
            self._session.add(row)
            self._session.flush()
            return row
        except IntegrityError as exc:
            self._session.rollback()
            raise ConflictError(
                "Enterprise policy version or active state conflicted concurrently."
            ) from exc

    def get_active_policy(
        self,
        *,
        tenant_id: str,
        policy_name: str,
        for_update: bool = False,
    ) -> AdminEnterprisePolicyModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_name = validate_identifier(policy_name, field_name="policy_name", max_length=128)
        stmt = select(AdminEnterprisePolicyModel).where(
            AdminEnterprisePolicyModel.tenant_id == scoped_tenant,
            AdminEnterprisePolicyModel.policy_name == clean_name,
            AdminEnterprisePolicyModel.is_active.is_(True),
        )
        if for_update:
            stmt = stmt.execution_options(populate_existing=True)
            if self._supports_for_update():
                stmt = stmt.with_for_update()
        return self._session.scalar(stmt)

    def get_policy_by_request_id(
        self, *, tenant_id: str, request_id: str
    ) -> AdminEnterprisePolicyModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_req = validate_identifier(request_id, field_name="request_id", max_length=64)
        return self._session.scalar(
            select(AdminEnterprisePolicyModel).where(
                AdminEnterprisePolicyModel.tenant_id == scoped_tenant,
                AdminEnterprisePolicyModel.request_id == clean_req,
            )
        )

    def get_max_policy_version(self, *, tenant_id: str, policy_name: str) -> int:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_name = validate_identifier(policy_name, field_name="policy_name", max_length=128)
        val = self._session.scalar(
            select(func.max(AdminEnterprisePolicyModel.version_number)).where(
                AdminEnterprisePolicyModel.tenant_id == scoped_tenant,
                AdminEnterprisePolicyModel.policy_name == clean_name,
            )
        )
        return int(val or 0)

    def list_policies(
        self,
        *,
        tenant_id: str,
        policy_name: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[AdminEnterprisePolicyModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = select(AdminEnterprisePolicyModel).where(
            AdminEnterprisePolicyModel.tenant_id == scoped_tenant
        )
        if policy_name is not None:
            clean_name = validate_identifier(policy_name, field_name="policy_name", max_length=128)
            stmt = stmt.where(AdminEnterprisePolicyModel.policy_name == clean_name)
        stmt = (
            stmt.order_by(
                AdminEnterprisePolicyModel.policy_name.asc(),
                AdminEnterprisePolicyModel.version_number.desc(),
                AdminEnterprisePolicyModel.id.desc(),
            )
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_policies(self, *, tenant_id: str, policy_name: str | None = None) -> int:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(func.count())
            .select_from(AdminEnterprisePolicyModel)
            .where(AdminEnterprisePolicyModel.tenant_id == scoped_tenant)
        )
        if policy_name is not None:
            clean_name = validate_identifier(policy_name, field_name="policy_name", max_length=128)
            stmt = stmt.where(AdminEnterprisePolicyModel.policy_name == clean_name)
        return int(self._session.scalar(stmt) or 0)

    # --- Approval Requests ---

    def create_approval(self, row: AdminApprovalRequestModel) -> AdminApprovalRequestModel:
        validate_tenant_id(row.tenant_id)
        try:
            self._session.add(row)
            self._session.flush()
            return row
        except IntegrityError as exc:
            self._session.rollback()
            raise ConflictError("Approval request conflicted with existing request_id.") from exc

    def get_approval_by_id(
        self, *, tenant_id: str, approval_id: UUID, for_update: bool = False
    ) -> AdminApprovalRequestModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(AdminApprovalRequestModel).where(
            AdminApprovalRequestModel.tenant_id == scoped_tenant,
            AdminApprovalRequestModel.id == approval_id,
        )
        if for_update:
            stmt = stmt.execution_options(populate_existing=True)
            if self._supports_for_update():
                stmt = stmt.with_for_update()
        return self._session.scalar(stmt)

    def get_approval_by_request_id(
        self, *, tenant_id: str, request_id: str
    ) -> AdminApprovalRequestModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_req = validate_identifier(request_id, field_name="request_id", max_length=64)
        return self._session.scalar(
            select(AdminApprovalRequestModel).where(
                AdminApprovalRequestModel.tenant_id == scoped_tenant,
                AdminApprovalRequestModel.request_id == clean_req,
            )
        )

    def list_approvals(
        self,
        *,
        tenant_id: str,
        status: ApprovalStatus | None = None,
        request_type: ApprovalRequestType | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[AdminApprovalRequestModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = select(AdminApprovalRequestModel).where(
            AdminApprovalRequestModel.tenant_id == scoped_tenant
        )
        if status is not None:
            stmt = stmt.where(AdminApprovalRequestModel.status == status.value)
        if request_type is not None:
            stmt = stmt.where(AdminApprovalRequestModel.request_type == request_type.value)
        stmt = (
            stmt.order_by(
                AdminApprovalRequestModel.created_at.desc(),
                AdminApprovalRequestModel.id.desc(),
            )
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_approvals(
        self,
        *,
        tenant_id: str,
        status: ApprovalStatus | None = None,
        request_type: ApprovalRequestType | None = None,
    ) -> int:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(func.count())
            .select_from(AdminApprovalRequestModel)
            .where(AdminApprovalRequestModel.tenant_id == scoped_tenant)
        )
        if status is not None:
            stmt = stmt.where(AdminApprovalRequestModel.status == status.value)
        if request_type is not None:
            stmt = stmt.where(AdminApprovalRequestModel.request_type == request_type.value)
        return int(self._session.scalar(stmt) or 0)

    # --- Activity Events ---

    def get_latest_activity_event(self, *, tenant_id: str) -> AdminActivityEventModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(AdminActivityEventModel)
            .where(AdminActivityEventModel.tenant_id == scoped_tenant)
            .order_by(AdminActivityEventModel.sequence_number.desc())
            .limit(1)
        )
        return self._session.scalar(stmt)

    def create_activity_event(self, row: AdminActivityEventModel) -> AdminActivityEventModel:
        validate_tenant_id(row.tenant_id)
        try:
            self._session.add(row)
            self._session.flush()
            return row
        except IntegrityError as exc:
            self._session.rollback()
            raise ConflictError("Activity log sequence conflicted concurrently.") from exc

    def list_activity_events(
        self,
        *,
        tenant_id: str,
        resource_type: str | None = None,
        action: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[AdminActivityEventModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = select(AdminActivityEventModel).where(
            AdminActivityEventModel.tenant_id == scoped_tenant
        )
        if resource_type is not None:
            clean_res = validate_identifier(
                resource_type, field_name="resource_type", max_length=64
            )
            stmt = stmt.where(AdminActivityEventModel.resource_type == clean_res)
        if action is not None:
            clean_act = validate_identifier(action, field_name="action", max_length=128)
            stmt = stmt.where(AdminActivityEventModel.action == clean_act)
        stmt = (
            stmt.order_by(AdminActivityEventModel.sequence_number.desc())
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_activity_events(
        self,
        *,
        tenant_id: str,
        resource_type: str | None = None,
        action: str | None = None,
    ) -> int:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(func.count())
            .select_from(AdminActivityEventModel)
            .where(AdminActivityEventModel.tenant_id == scoped_tenant)
        )
        if resource_type is not None:
            clean_res = validate_identifier(
                resource_type, field_name="resource_type", max_length=64
            )
            stmt = stmt.where(AdminActivityEventModel.resource_type == clean_res)
        if action is not None:
            clean_act = validate_identifier(action, field_name="action", max_length=128)
            stmt = stmt.where(AdminActivityEventModel.action == clean_act)
        return int(self._session.scalar(stmt) or 0)
