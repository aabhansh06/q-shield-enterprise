"""HTTP/ASGI tests verifying Administration RS256/JWKS auth, RBAC, revocation, SoD, and IDOR."""

from __future__ import annotations

from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from jwt.algorithms import RSAAlgorithm
from pydantic import SecretStr
from sqlalchemy import create_engine, event

from app.core.config import get_settings
from app.db.base import Base
from app.factory import create_app
from app.modules.administration import CANONICAL_PLATFORM_PERMISSIONS
from tests.conftest import make_test_settings

pytestmark = pytest.mark.integration

_JWKS_URL = "https://idp.qshield.internal/.well-known/jwks.json"
_ISSUER = "https://idp.qshield.internal/"
_AUDIENCE = "q-shield-api"
_KID = "admin-http-key-1"

_ADMIN_TABLES = (
    "admin_tenants",
    "admin_users",
    "admin_roles",
    "admin_user_roles",
    "admin_approval_requests",
    "admin_enterprise_policies",
    "admin_activity_events",
    "audit_events",
)


def _mint_jwt(
    private_key: rsa.RSAPrivateKey,
    *,
    tenant_id: str,
    subject: str,
    permissions: list[str],
    issued_at: datetime | None = None,
) -> str:
    now = datetime.now(UTC)
    iat = issued_at if issued_at is not None else now
    return jwt.encode(
        {
            "sub": subject,
            "tenant_id": tenant_id,
            "permissions": permissions,
            "iss": _ISSUER,
            "aud": _AUDIENCE,
            "iat": int(iat.timestamp()),
            "nbf": int((iat - timedelta(seconds=10)).timestamp()),
            "exp": int((now + timedelta(minutes=20)).timestamp()),
        },
        private_key,
        algorithm="RS256",
        headers={"kid": _KID},
    )


@pytest.fixture
def admin_http_client(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> Generator[tuple[TestClient, rsa.RSAPrivateKey], None, None]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = RSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    jwk["kid"] = _KID
    jwk["use"] = "sig"
    jwk["alg"] = "RS256"

    class _FakeJwksClient:
        def get_signing_key_from_jwt(self, token: str) -> Any:
            header = jwt.get_unverified_header(token)
            if header.get("kid") != _KID:
                raise jwt.PyJWKClientError("Unknown key ID")

            class _KeyObj:
                key = RSAAlgorithm.from_jwk(jwk)

            return _KeyObj()

    monkeypatch.setattr("app.core.auth.jwt.PyJWKClient", lambda *a, **kw: _FakeJwksClient())

    db_file = tmp_path / "admin_http.sqlite"
    engine = create_engine(
        f"sqlite:///{db_file}", connect_args={"check_same_thread": False}, future=True
    )

    @event.listens_for(engine, "connect")
    def _sqlite_pragma(conn: Any, _rec: Any) -> None:
        conn.create_function("now", 0, lambda: datetime.now(UTC).isoformat())
        conn.create_function("btrim", 1, lambda s: s.strip() if isinstance(s, str) else s)
        conn.create_function("char_length", 1, lambda s: len(s) if s is not None else None)
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")

    @event.listens_for(engine, "begin")
    def _sqlite_begin(conn: Any) -> None:
        conn.exec_driver_sql("BEGIN IMMEDIATE")

    Base.metadata.create_all(engine, tables=[Base.metadata.tables[t] for t in _ADMIN_TABLES])
    settings = make_test_settings(
        auth_jwks_url=_JWKS_URL,
        auth_issuer=_ISSUER,
        auth_audience=_AUDIENCE,
        vault_kek_secret=SecretStr("A" * 48),
    )
    app = create_app(settings, db_engine=engine)
    app.dependency_overrides[get_settings] = lambda: settings

    with TestClient(app) as client:
        yield client, private_key

    engine.dispose()


def test_admin_http_auth_rbac_dual_control_revocation_and_idor(
    admin_http_client: tuple[TestClient, rsa.RSAPrivateKey],
) -> None:
    client, key = admin_http_client
    all_perms = list(CANONICAL_PLATFORM_PERMISSIONS)
    admin1_jwt = _mint_jwt(key, tenant_id="tenant-alpha", subject="admin-1", permissions=all_perms)
    admin2_jwt = _mint_jwt(key, tenant_id="tenant-alpha", subject="admin-2", permissions=all_perms)
    viewer_jwt = _mint_jwt(
        key,
        tenant_id="tenant-alpha",
        subject="viewer-1",
        permissions=["admin:tenant:read", "admin:user:read"],
    )
    tenant_b_jwt = _mint_jwt(key, tenant_id="tenant-beta", subject="admin-b", permissions=all_perms)

    # 1. Fail closed on missing token
    assert client.get("/api/v1/admin/tenants/me").status_code == 401

    # 2. Viewer denied write permissions
    assert (
        client.post(
            "/api/v1/admin/tenants",
            headers={"Authorization": f"Bearer {viewer_jwt}"},
            json={"display_name": "Unauthorized"},
        ).status_code
        == 403
    )

    # 3. Register tenant, invite user, create role, assign role, inspect /me
    me = client.get("/api/v1/admin/me", headers={"Authorization": f"Bearer {admin1_jwt}"})
    assert me.status_code == 200
    assert me.json()["tenant_id"] == "tenant-alpha"

    reg = client.post(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {admin1_jwt}"},
        json={"display_name": "Alpha Bank", "organization_domain": "alpha.bank"},
    )
    assert reg.status_code == 201
    assert reg.json()["status"] == "active"

    bob_old_iat = datetime.now(UTC) - timedelta(minutes=2)
    bob_jwt = _mint_jwt(
        key,
        tenant_id="tenant-alpha",
        subject="bob-user",
        permissions=["admin:tenant:read"],
        issued_at=bob_old_iat,
    )
    bob = client.post(
        "/api/v1/admin/users/invite",
        headers={"Authorization": f"Bearer {admin1_jwt}"},
        json={
            "subject": "bob-user",
            "email": "bob@alpha.bank",
            "display_name": "Bob Analyst",
            "activate_immediately": True,
        },
    )
    assert bob.status_code == 201
    bob_id = bob.json()["user_id"]

    role = client.post(
        "/api/v1/admin/roles",
        headers={"Authorization": f"Bearer {admin1_jwt}"},
        json={
            "role_name": "vault-operator",
            "description": "Vault read/write",
            "permissions": ["vault:file:read", "vault:file:write"],
        },
    )
    assert role.status_code == 201
    role_id = role.json()["role_id"]

    assign = client.post(
        f"/api/v1/admin/users/{bob_id}/roles",
        headers={"Authorization": f"Bearer {admin1_jwt}"},
        json={"role_id": role_id, "justification": "Vault team onboarding"},
    )
    assert assign.status_code == 201

    # 4. Initial baseline v1 -> dual-control v2 approval -> self-approval 403 -> second admin 200
    v1 = client.post(
        "/api/v1/admin/policies",
        headers={"Authorization": f"Bearer {admin1_jwt}"},
        json={"policy_name": "enterprise-security-baseline", "change_summary": "Initial v1"},
    )
    assert v1.status_code == 201
    assert v1.json()["version_number"] == 1

    apr = client.post(
        "/api/v1/admin/approvals",
        headers={"Authorization": f"Bearer {admin1_jwt}"},
        json={
            "request_type": "policy_update",
            "target_resource_type": "enterprise_policy",
            "target_resource_id": "enterprise-security-baseline",
            "expected_policy_version": 1,
            "proposed_changes": {
                "change_summary": "Promote to hybrid",
                "config": {
                    "minimum_protection_mode": "hybrid",
                    "vault_policy_requirement": "hybrid_required",
                    "communications_policy_requirement": "hybrid_required",
                },
            },
            "rationale": "Enforce hybrid key establishment across storage & messaging",
        },
    )
    assert apr.status_code == 201
    apr_id = apr.json()["approval_id"]

    # Self-approval rejected via HTTP 403
    self_dec = client.post(
        f"/api/v1/admin/approvals/{apr_id}/decide",
        headers={"Authorization": f"Bearer {admin1_jwt}"},
        json={"decision": "approved", "decision_rationale": "Self approval test"},
    )
    assert self_dec.status_code == 403

    # Cross-tenant IDOR on approval rejected with 404
    client.post(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {tenant_b_jwt}"},
        json={"display_name": "Beta Corp"},
    )
    idor = client.post(
        f"/api/v1/admin/approvals/{apr_id}/decide",
        headers={"Authorization": f"Bearer {tenant_b_jwt}"},
        json={"decision": "approved", "decision_rationale": "Cross tenant attempt"},
    )
    assert idor.status_code == 404

    # Second admin approves -> policy v2 active
    dec = client.post(
        f"/api/v1/admin/approvals/{apr_id}/decide",
        headers={"Authorization": f"Bearer {admin2_jwt}"},
        json={"decision": "approved", "decision_rationale": "Dual-control verified"},
    )
    assert dec.status_code == 200
    assert dec.json()["status"] == "approved"
    assert dec.json()["decision_digest_sha256"]

    active_pol = client.get(
        "/api/v1/admin/policies/active", headers={"Authorization": f"Bearer {admin1_jwt}"}
    )
    assert active_pol.status_code == 200
    assert active_pol.json()["version_number"] == 2
    assert active_pol.json()["config"]["minimum_protection_mode"] == "hybrid"

    # 5. Live JWT session revocation: bob's pre-revocation JWT works before, 401 after
    assert (
        client.get(
            "/api/v1/admin/tenants/me", headers={"Authorization": f"Bearer {bob_jwt}"}
        ).status_code
        == 200
    )
    rev = client.post(
        f"/api/v1/admin/users/{bob_id}/revoke-sessions",
        headers={"Authorization": f"Bearer {admin1_jwt}"},
        json={"reason": "Compromised device suspected"},
    )
    assert rev.status_code == 200
    assert (
        client.get(
            "/api/v1/admin/tenants/me", headers={"Authorization": f"Bearer {bob_jwt}"}
        ).status_code
        == 401
    )

    # Freshly issued JWT after revocation succeeds again
    bob_fresh = _mint_jwt(
        key,
        tenant_id="tenant-alpha",
        subject="bob-user",
        permissions=["admin:tenant:read"],
        issued_at=datetime.now(UTC) + timedelta(seconds=5),
    )
    assert (
        client.get(
            "/api/v1/admin/tenants/me", headers={"Authorization": f"Bearer {bob_fresh}"}
        ).status_code
        == 200
    )
