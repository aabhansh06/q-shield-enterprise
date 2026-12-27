"""Unit tests verifying Administration REST route registration, RBAC, and validation."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.factory import create_app
from app.modules.administration import (
    CANONICAL_PLATFORM_PERMISSIONS,
    ApprovalStatus,
    CreateRoleRequest,
    DecideApprovalRequest,
    InviteUserRequest,
)
from tests.conftest import make_test_settings


def test_administration_routes_registered_under_v1() -> None:
    app = create_app(make_test_settings(environment="development"))
    paths = set(app.openapi()["paths"].keys())
    expected = {
        "/api/v1/admin/me",
        "/api/v1/admin/permissions",
        "/api/v1/admin/tenants",
        "/api/v1/admin/tenants/me",
        "/api/v1/admin/tenants/me/lifecycle",
        "/api/v1/admin/users/invite",
        "/api/v1/admin/users",
        "/api/v1/admin/users/{user_id}",
        "/api/v1/admin/users/{user_id}/lifecycle",
        "/api/v1/admin/users/{user_id}/revoke-sessions",
        "/api/v1/admin/users/{user_id}/roles",
        "/api/v1/admin/users/{user_id}/roles/{role_id}",
        "/api/v1/admin/roles",
        "/api/v1/admin/policies",
        "/api/v1/admin/policies/active",
        "/api/v1/admin/approvals",
        "/api/v1/admin/approvals/{approval_id}/decide",
        "/api/v1/admin/activity",
    }
    assert expected.issubset(paths)


def test_administration_contract_strictness() -> None:
    with pytest.raises(ValidationError):
        CreateRoleRequest(
            role_name="bad-perm-role",
            description="Must reject unknown permissions",
            permissions=["root:super:all"],
        )
    with pytest.raises(ValidationError):
        InviteUserRequest(
            subject="u1",
            email="not-an-email",
            display_name="Invalid Email",
        )
    with pytest.raises(ValidationError):
        DecideApprovalRequest(
            decision=ApprovalStatus.PENDING,
            decision_rationale="Cannot decide as pending",
        )
    assert "admin:approval:decide" in CANONICAL_PLATFORM_PERMISSIONS
