"""SQLAlchemy 2.x persistence models for Enterprise Administration & Governance."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import JSONB_VARIANT, Base, TimestampMixin


class AdminTenantModel(Base, TimestampMixin):
    """Tenant organization lifecycle, resource quotas, and security posture."""

    __tablename__ = "admin_tenants"
    __table_args__ = (
        UniqueConstraint("tenant_id", name="uq_admin_tenants_tenant_id"),
        UniqueConstraint("tenant_id", "request_id", name="uq_admin_tenants_tenant_req"),
        CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        CheckConstraint("char_length(btrim(display_name)) > 0", name="display_name_non_empty"),
        CheckConstraint("status IN ('active', 'suspended', 'archived')", name="status_allowed"),
        Index("ix_admin_tenants_status", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(180), nullable=False)
    organization_domain: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")
    quotas: Mapped[dict[str, Any]] = mapped_column(JSONB_VARIANT, nullable=False, default=dict)
    security_settings: Mapped[dict[str, Any]] = mapped_column(
        JSONB_VARIANT, nullable=False, default=dict
    )
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    suspended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    archived_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class AdminUserModel(Base, TimestampMixin):
    """Tenant-isolated enterprise user directory record mapped to external OIDC subject.

    Never stores passwords, secret hashes, MFA seeds, or bearer tokens.
    """

    __tablename__ = "admin_users"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_admin_users_tenant_id"),
        UniqueConstraint("tenant_id", "subject", name="uq_admin_users_tenant_subject"),
        UniqueConstraint("tenant_id", "email", name="uq_admin_users_tenant_email"),
        UniqueConstraint("tenant_id", "request_id", name="uq_admin_users_tenant_req"),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["admin_tenants.tenant_id"],
            ondelete="RESTRICT",
            name="fk_admin_users_tenant",
        ),
        CheckConstraint("char_length(btrim(subject)) > 0", name="subject_non_empty"),
        CheckConstraint("char_length(btrim(email)) > 0", name="email_non_empty"),
        CheckConstraint("char_length(btrim(display_name)) > 0", name="display_name_non_empty"),
        CheckConstraint("char_length(btrim(identity_provider)) > 0", name="idp_non_empty"),
        CheckConstraint(
            "status IN ('invited', 'active', 'suspended', 'deactivated')",
            name="status_allowed",
        ),
        Index("ix_admin_users_tenant_status", "tenant_id", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    subject: Mapped[str] = mapped_column(String(128), nullable=False)
    email: Mapped[str] = mapped_column(String(180), nullable=False)
    display_name: Mapped[str] = mapped_column(String(180), nullable=False)
    identity_provider: Mapped[str] = mapped_column(String(128), nullable=False)
    department: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="invited")
    tokens_revoked_before: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    invited_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    activated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    suspended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deactivated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)


class AdminRoleModel(Base, TimestampMixin):
    """Tenant-isolated RBAC role with explicit non-cyclic parent role inheritance."""

    __tablename__ = "admin_roles"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_admin_roles_tenant_id"),
        UniqueConstraint("tenant_id", "role_name", name="uq_admin_roles_tenant_name"),
        UniqueConstraint("tenant_id", "request_id", name="uq_admin_roles_tenant_req"),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["admin_tenants.tenant_id"],
            ondelete="RESTRICT",
            name="fk_admin_roles_tenant",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "inherits_from_role_id"],
            ["admin_roles.tenant_id", "admin_roles.id"],
            ondelete="RESTRICT",
            name="fk_admin_roles_parent",
        ),
        CheckConstraint("char_length(btrim(role_name)) > 0", name="role_name_non_empty"),
        CheckConstraint(
            "inherits_from_role_id IS NULL OR inherits_from_role_id <> id",
            name="no_self_inherit",
        ),
        Index("ix_admin_roles_tenant_admin", "tenant_id", "is_admin_role"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    role_name: Mapped[str] = mapped_column(String(64), nullable=False)
    description: Mapped[str] = mapped_column(String(256), nullable=False)
    is_system: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_admin_role: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    inherits_from_role_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    permissions: Mapped[list[str]] = mapped_column(JSONB_VARIANT, nullable=False, default=list)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)


class AdminUserRoleModel(Base, TimestampMixin):
    """Tenant-isolated user-to-role assignment lineage with single active assignment index."""

    __tablename__ = "admin_user_roles"
    __table_args__ = (
        UniqueConstraint("tenant_id", "request_id", name="uq_admin_user_roles_tenant_req"),
        ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["admin_users.tenant_id", "admin_users.id"],
            ondelete="RESTRICT",
            name="fk_admin_user_roles_user",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "role_id"],
            ["admin_roles.tenant_id", "admin_roles.id"],
            ondelete="RESTRICT",
            name="fk_admin_user_roles_role",
        ),
        CheckConstraint("status IN ('active', 'revoked')", name="status_allowed"),
        CheckConstraint("char_length(btrim(justification)) > 0", name="justification_non_empty"),
        Index(
            "uq_admin_user_roles_active",
            "tenant_id",
            "user_id",
            "role_id",
            unique=True,
            postgresql_where=text("status = 'active'"),
            sqlite_where=text("status = 'active'"),
        ),
        Index("ix_admin_user_roles_tenant_role_status", "tenant_id", "role_id", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    role_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")
    justification: Mapped[str] = mapped_column(String(256), nullable=False)
    assigned_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    revoked_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)


class AdminApprovalRequestModel(Base, TimestampMixin):
    """Dual-control governance approval queue enforcing requester != approver at DB level."""

    __tablename__ = "admin_approval_requests"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_admin_approvals_tenant_id"),
        UniqueConstraint("tenant_id", "request_id", name="uq_admin_approvals_tenant_req"),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["admin_tenants.tenant_id"],
            ondelete="RESTRICT",
            name="fk_admin_approvals_tenant",
        ),
        CheckConstraint(
            "request_type IN ('policy_update', 'tenant_suspension', "
            "'tenant_archival', 'admin_role_assignment')",
            name="request_type_allowed",
        ),
        CheckConstraint(
            "status IN ('pending', 'approved', 'rejected', 'cancelled')",
            name="status_allowed",
        ),
        CheckConstraint(
            "expected_policy_version IS NULL OR expected_policy_version >= 0",
            name="expected_policy_ver_non_negative",
        ),
        CheckConstraint(
            "approver_actor_id IS NULL OR approver_actor_id <> requester_actor_id",
            name="sep_of_duties",
        ),
        CheckConstraint("char_length(btrim(requester_actor_id)) > 0", name="requester_non_empty"),
        CheckConstraint("char_length(btrim(rationale)) > 0", name="rationale_non_empty"),
        Index("ix_admin_approvals_tenant_status", "tenant_id", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    request_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_resource_id: Mapped[str] = mapped_column(String(128), nullable=False)
    expected_policy_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    proposed_changes: Mapped[dict[str, Any]] = mapped_column(
        JSONB_VARIANT, nullable=False, default=dict
    )
    rationale: Mapped[str] = mapped_column(String(512), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    requester_actor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    approver_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    decision_rationale: Mapped[str | None] = mapped_column(String(512), nullable=True)
    decision_digest_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)


class AdminEnterprisePolicyModel(Base, TimestampMixin):
    """Immutable versioned cross-module security policy with single active version per name."""

    __tablename__ = "admin_enterprise_policies"
    __table_args__ = (
        UniqueConstraint("tenant_id", "id", name="uq_admin_policies_tenant_id"),
        UniqueConstraint(
            "tenant_id", "policy_name", "version_number", name="uq_admin_policies_ver"
        ),
        UniqueConstraint("tenant_id", "request_id", name="uq_admin_policies_tenant_req"),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["admin_tenants.tenant_id"],
            ondelete="RESTRICT",
            name="fk_admin_policies_tenant",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "approval_request_id"],
            ["admin_approval_requests.tenant_id", "admin_approval_requests.id"],
            ondelete="RESTRICT",
            name="fk_admin_policies_approval",
        ),
        CheckConstraint("char_length(btrim(policy_name)) > 0", name="policy_name_non_empty"),
        CheckConstraint("version_number >= 1", name="version_positive"),
        Index(
            "uq_admin_policies_active",
            "tenant_id",
            "policy_name",
            unique=True,
            postgresql_where=text("is_active IS TRUE"),
            sqlite_where=text("is_active = 1"),
        ),
        Index("ix_admin_policies_tenant_name_ver", "tenant_id", "policy_name", "version_number"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    policy_name: Mapped[str] = mapped_column(String(128), nullable=False)
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    config: Mapped[dict[str, Any]] = mapped_column(JSONB_VARIANT, nullable=False, default=dict)
    change_summary: Mapped[str] = mapped_column(String(256), nullable=False)
    created_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    approved_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    approval_request_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)


class AdminActivityEventModel(Base, TimestampMixin):
    """Append-only hash-chained tenant administrative activity log."""

    __tablename__ = "admin_activity_events"
    __table_args__ = (
        UniqueConstraint("tenant_id", "sequence_number", name="uq_admin_activity_seq"),
        ForeignKeyConstraint(
            ["tenant_id"],
            ["admin_tenants.tenant_id"],
            ondelete="RESTRICT",
            name="fk_admin_activity_tenant",
        ),
        CheckConstraint("sequence_number >= 1", name="seq_positive"),
        CheckConstraint("char_length(btrim(action)) > 0", name="action_non_empty"),
        CheckConstraint(
            "outcome IN ('succeeded', 'denied', 'failed')",
            name="outcome_allowed",
        ),
        Index("ix_admin_activity_tenant_created", "tenant_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    sequence_number: Mapped[int] = mapped_column(Integer, nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(128), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False, default="succeeded")
    actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB_VARIANT, nullable=False, default=dict)
    previous_event_hash_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    event_hash_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
