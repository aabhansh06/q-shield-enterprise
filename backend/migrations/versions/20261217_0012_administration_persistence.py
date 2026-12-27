"""Create Enterprise Administration & Governance persistence tables.

Revision ID: 20261217_0012
Revises: 20261217_0011
Create Date: 2026-12-17 16:15:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "20261217_0012"
down_revision: str | Sequence[str] | None = "20261217_0011"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSONB = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    op.create_table(
        "admin_tenants",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("display_name", sa.String(length=180), nullable=False),
        sa.Column("organization_domain", sa.String(length=128), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("quotas", _JSONB, nullable=False),
        sa.Column("security_settings", _JSONB, nullable=False),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column("created_by_actor_id", sa.String(length=128), nullable=True),
        sa.Column("suspended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("archived_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_admin_tenants"),
        sa.UniqueConstraint("tenant_id", name="uq_admin_tenants_tenant_id"),
        sa.UniqueConstraint("tenant_id", "request_id", name="uq_admin_tenants_tenant_req"),
        sa.CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        sa.CheckConstraint("char_length(btrim(display_name)) > 0", name="display_name_non_empty"),
        sa.CheckConstraint("status IN ('active', 'suspended', 'archived')", name="status_allowed"),
    )
    op.create_index("ix_admin_tenants_tenant_id", "admin_tenants", ["tenant_id"])
    op.create_index("ix_admin_tenants_status", "admin_tenants", ["status"])

    op.create_table(
        "admin_users",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("subject", sa.String(length=128), nullable=False),
        sa.Column("email", sa.String(length=180), nullable=False),
        sa.Column("display_name", sa.String(length=180), nullable=False),
        sa.Column("identity_provider", sa.String(length=128), nullable=False),
        sa.Column("department", sa.String(length=128), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("tokens_revoked_before", sa.DateTime(timezone=True), nullable=True),
        sa.Column("invited_by_actor_id", sa.String(length=128), nullable=True),
        sa.Column("activated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("suspended_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("deactivated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_admin_users"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_admin_users_tenant_id"),
        sa.UniqueConstraint("tenant_id", "subject", name="uq_admin_users_tenant_subject"),
        sa.UniqueConstraint("tenant_id", "email", name="uq_admin_users_tenant_email"),
        sa.UniqueConstraint("tenant_id", "request_id", name="uq_admin_users_tenant_req"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["admin_tenants.tenant_id"],
            ondelete="RESTRICT",
            name="fk_admin_users_tenant",
        ),
        sa.CheckConstraint("char_length(btrim(subject)) > 0", name="subject_non_empty"),
        sa.CheckConstraint("char_length(btrim(email)) > 0", name="email_non_empty"),
        sa.CheckConstraint("char_length(btrim(display_name)) > 0", name="display_name_non_empty"),
        sa.CheckConstraint("char_length(btrim(identity_provider)) > 0", name="idp_non_empty"),
        sa.CheckConstraint(
            "status IN ('invited', 'active', 'suspended', 'deactivated')",
            name="status_allowed",
        ),
    )
    op.create_index("ix_admin_users_tenant_id", "admin_users", ["tenant_id"])
    op.create_index("ix_admin_users_tenant_status", "admin_users", ["tenant_id", "status"])

    op.create_table(
        "admin_roles",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("role_name", sa.String(length=64), nullable=False),
        sa.Column("description", sa.String(length=256), nullable=False),
        sa.Column("is_system", sa.Boolean(), nullable=False),
        sa.Column("is_admin_role", sa.Boolean(), nullable=False),
        sa.Column("inherits_from_role_id", sa.Uuid(), nullable=True),
        sa.Column("permissions", _JSONB, nullable=False),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column("created_by_actor_id", sa.String(length=128), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_admin_roles"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_admin_roles_tenant_id"),
        sa.UniqueConstraint("tenant_id", "role_name", name="uq_admin_roles_tenant_name"),
        sa.UniqueConstraint("tenant_id", "request_id", name="uq_admin_roles_tenant_req"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["admin_tenants.tenant_id"],
            ondelete="RESTRICT",
            name="fk_admin_roles_tenant",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "inherits_from_role_id"],
            ["admin_roles.tenant_id", "admin_roles.id"],
            ondelete="RESTRICT",
            name="fk_admin_roles_parent",
        ),
        sa.CheckConstraint("char_length(btrim(role_name)) > 0", name="role_name_non_empty"),
        sa.CheckConstraint(
            "inherits_from_role_id IS NULL OR inherits_from_role_id <> id",
            name="no_self_inherit",
        ),
    )
    op.create_index("ix_admin_roles_tenant_id", "admin_roles", ["tenant_id"])
    op.create_index("ix_admin_roles_tenant_admin", "admin_roles", ["tenant_id", "is_admin_role"])

    op.create_table(
        "admin_user_roles",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("role_id", sa.Uuid(), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("justification", sa.String(length=256), nullable=False),
        sa.Column("assigned_by_actor_id", sa.String(length=128), nullable=True),
        sa.Column("revoked_by_actor_id", sa.String(length=128), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_admin_user_roles"),
        sa.UniqueConstraint("tenant_id", "request_id", name="uq_admin_user_roles_tenant_req"),
        sa.ForeignKeyConstraint(
            ["tenant_id", "user_id"],
            ["admin_users.tenant_id", "admin_users.id"],
            ondelete="RESTRICT",
            name="fk_admin_user_roles_user",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "role_id"],
            ["admin_roles.tenant_id", "admin_roles.id"],
            ondelete="RESTRICT",
            name="fk_admin_user_roles_role",
        ),
        sa.CheckConstraint("status IN ('active', 'revoked')", name="status_allowed"),
        sa.CheckConstraint("char_length(btrim(justification)) > 0", name="justification_non_empty"),
    )
    op.create_index("ix_admin_user_roles_tenant_id", "admin_user_roles", ["tenant_id"])
    op.create_index(
        "uq_admin_user_roles_active",
        "admin_user_roles",
        ["tenant_id", "user_id", "role_id"],
        unique=True,
        postgresql_where=sa.text("status = 'active'"),
        sqlite_where=sa.text("status = 'active'"),
    )
    op.create_index(
        "ix_admin_user_roles_tenant_role_status",
        "admin_user_roles",
        ["tenant_id", "role_id", "status"],
    )

    op.create_table(
        "admin_approval_requests",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("request_type", sa.String(length=64), nullable=False),
        sa.Column("target_resource_type", sa.String(length=64), nullable=False),
        sa.Column("target_resource_id", sa.String(length=128), nullable=False),
        sa.Column("expected_policy_version", sa.Integer(), nullable=True),
        sa.Column("proposed_changes", _JSONB, nullable=False),
        sa.Column("rationale", sa.String(length=512), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("requester_actor_id", sa.String(length=128), nullable=False),
        sa.Column("approver_actor_id", sa.String(length=128), nullable=True),
        sa.Column("decision_rationale", sa.String(length=512), nullable=True),
        sa.Column("decision_digest_sha256", sa.String(length=64), nullable=True),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("executed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_admin_approval_requests"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_admin_approvals_tenant_id"),
        sa.UniqueConstraint("tenant_id", "request_id", name="uq_admin_approvals_tenant_req"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["admin_tenants.tenant_id"],
            ondelete="RESTRICT",
            name="fk_admin_approvals_tenant",
        ),
        sa.CheckConstraint(
            "request_type IN ('policy_update', 'tenant_suspension', "
            "'tenant_archival', 'admin_role_assignment')",
            name="request_type_allowed",
        ),
        sa.CheckConstraint(
            "status IN ('pending', 'approved', 'rejected', 'cancelled')",
            name="status_allowed",
        ),
        sa.CheckConstraint(
            "expected_policy_version IS NULL OR expected_policy_version >= 0",
            name="expected_policy_ver_non_negative",
        ),
        sa.CheckConstraint(
            "approver_actor_id IS NULL OR approver_actor_id <> requester_actor_id",
            name="sep_of_duties",
        ),
        sa.CheckConstraint(
            "char_length(btrim(requester_actor_id)) > 0", name="requester_non_empty"
        ),
        sa.CheckConstraint("char_length(btrim(rationale)) > 0", name="rationale_non_empty"),
    )
    op.create_index(
        "ix_admin_approval_requests_tenant_id", "admin_approval_requests", ["tenant_id"]
    )
    op.create_index(
        "ix_admin_approvals_tenant_status", "admin_approval_requests", ["tenant_id", "status"]
    )

    op.create_table(
        "admin_enterprise_policies",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("policy_name", sa.String(length=128), nullable=False),
        sa.Column("version_number", sa.Integer(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("config", _JSONB, nullable=False),
        sa.Column("change_summary", sa.String(length=256), nullable=False),
        sa.Column("created_by_actor_id", sa.String(length=128), nullable=True),
        sa.Column("approved_by_actor_id", sa.String(length=128), nullable=True),
        sa.Column("approval_request_id", sa.Uuid(), nullable=True),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_admin_enterprise_policies"),
        sa.UniqueConstraint("tenant_id", "id", name="uq_admin_policies_tenant_id"),
        sa.UniqueConstraint(
            "tenant_id", "policy_name", "version_number", name="uq_admin_policies_ver"
        ),
        sa.UniqueConstraint("tenant_id", "request_id", name="uq_admin_policies_tenant_req"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["admin_tenants.tenant_id"],
            ondelete="RESTRICT",
            name="fk_admin_policies_tenant",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "approval_request_id"],
            ["admin_approval_requests.tenant_id", "admin_approval_requests.id"],
            ondelete="RESTRICT",
            name="fk_admin_policies_approval",
        ),
        sa.CheckConstraint("char_length(btrim(policy_name)) > 0", name="policy_name_non_empty"),
        sa.CheckConstraint("version_number >= 1", name="version_positive"),
    )
    op.create_index(
        "ix_admin_enterprise_policies_tenant_id", "admin_enterprise_policies", ["tenant_id"]
    )
    op.create_index(
        "uq_admin_policies_active",
        "admin_enterprise_policies",
        ["tenant_id", "policy_name"],
        unique=True,
        postgresql_where=sa.text("is_active IS TRUE"),
        sqlite_where=sa.text("is_active = 1"),
    )
    op.create_index(
        "ix_admin_policies_tenant_name_ver",
        "admin_enterprise_policies",
        ["tenant_id", "policy_name", "version_number"],
    )

    op.create_table(
        "admin_activity_events",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(length=128), nullable=False),
        sa.Column("sequence_number", sa.Integer(), nullable=False),
        sa.Column("action", sa.String(length=128), nullable=False),
        sa.Column("resource_type", sa.String(length=64), nullable=False),
        sa.Column("resource_id", sa.String(length=128), nullable=False),
        sa.Column("outcome", sa.String(length=32), nullable=False),
        sa.Column("actor_id", sa.String(length=128), nullable=True),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column("details", _JSONB, nullable=False),
        sa.Column("previous_event_hash_sha256", sa.String(length=64), nullable=False),
        sa.Column("event_hash_sha256", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name="pk_admin_activity_events"),
        sa.UniqueConstraint("tenant_id", "sequence_number", name="uq_admin_activity_seq"),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["admin_tenants.tenant_id"],
            ondelete="RESTRICT",
            name="fk_admin_activity_tenant",
        ),
        sa.CheckConstraint("sequence_number >= 1", name="seq_positive"),
        sa.CheckConstraint("char_length(btrim(action)) > 0", name="action_non_empty"),
        sa.CheckConstraint("outcome IN ('succeeded', 'denied', 'failed')", name="outcome_allowed"),
    )
    op.create_index("ix_admin_activity_events_tenant_id", "admin_activity_events", ["tenant_id"])
    op.create_index(
        "ix_admin_activity_tenant_created", "admin_activity_events", ["tenant_id", "created_at"]
    )


def downgrade() -> None:
    op.drop_index("ix_admin_activity_tenant_created", table_name="admin_activity_events")
    op.drop_index("ix_admin_activity_events_tenant_id", table_name="admin_activity_events")
    op.drop_table("admin_activity_events")

    op.drop_index("ix_admin_policies_tenant_name_ver", table_name="admin_enterprise_policies")
    op.drop_index("uq_admin_policies_active", table_name="admin_enterprise_policies")
    op.drop_index("ix_admin_enterprise_policies_tenant_id", table_name="admin_enterprise_policies")
    op.drop_table("admin_enterprise_policies")

    op.drop_index("ix_admin_approvals_tenant_status", table_name="admin_approval_requests")
    op.drop_index("ix_admin_approval_requests_tenant_id", table_name="admin_approval_requests")
    op.drop_table("admin_approval_requests")

    op.drop_index("ix_admin_user_roles_tenant_role_status", table_name="admin_user_roles")
    op.drop_index("uq_admin_user_roles_active", table_name="admin_user_roles")
    op.drop_index("ix_admin_user_roles_tenant_id", table_name="admin_user_roles")
    op.drop_table("admin_user_roles")

    op.drop_index("ix_admin_roles_tenant_admin", table_name="admin_roles")
    op.drop_index("ix_admin_roles_tenant_id", table_name="admin_roles")
    op.drop_table("admin_roles")

    op.drop_index("ix_admin_users_tenant_status", table_name="admin_users")
    op.drop_index("ix_admin_users_tenant_id", table_name="admin_users")
    op.drop_table("admin_users")

    op.drop_index("ix_admin_tenants_status", table_name="admin_tenants")
    op.drop_index("ix_admin_tenants_tenant_id", table_name="admin_tenants")
    op.drop_table("admin_tenants")
