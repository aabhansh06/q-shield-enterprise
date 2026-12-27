"""HTTP/ASGI integration tests for centralized Audit API, Observability metrics, & health."""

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
_KID = "audit-obs-key-1"

_TABLES = (
    "admin_tenants",
    "admin_users",
    "admin_roles",
    "admin_user_roles",
    "admin_approval_requests",
    "admin_enterprise_policies",
    "admin_activity_events",
    "audit_events",
    "crypto_assessment_policies",
    "crypto_algorithm_catalog",
    "crypto_assessment_records",
)


def _mint_jwt(
    private_key: rsa.RSAPrivateKey,
    *,
    tenant_id: str,
    subject: str,
    permissions: list[str],
) -> str:
    now = datetime.now(UTC)
    return jwt.encode(
        {
            "sub": subject,
            "tenant_id": tenant_id,
            "permissions": permissions,
            "iss": _ISSUER,
            "aud": _AUDIENCE,
            "iat": int(now.timestamp()),
            "nbf": int((now - timedelta(seconds=10)).timestamp()),
            "exp": int((now + timedelta(minutes=20)).timestamp()),
        },
        private_key,
        algorithm="RS256",
        headers={"kid": _KID},
    )


@pytest.fixture
def audit_http_client(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> Generator[tuple[TestClient, rsa.RSAPrivateKey], None, None]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = RSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    jwk["kid"] = _KID
    jwk["use"] = "sig"
    jwk["alg"] = "RS256"

    class _FakeJwksClient:
        def get_signing_key_from_jwt(self, token: str) -> Any:
            if jwt.get_unverified_header(token).get("kid") != _KID:
                raise jwt.PyJWKClientError("Unknown key ID")

            class _KeyObj:
                key = RSAAlgorithm.from_jwk(jwk)

            return _KeyObj()

    monkeypatch.setattr("app.core.auth.jwt.PyJWKClient", lambda *a, **kw: _FakeJwksClient())

    db_file = tmp_path / "audit_obs_http.sqlite"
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

    @event.listens_for(engine, "begin")
    def _sqlite_begin(conn: Any) -> None:
        conn.exec_driver_sql("BEGIN IMMEDIATE")

    Base.metadata.create_all(engine, tables=[Base.metadata.tables[t] for t in _TABLES])
    vault_dir = tmp_path / "vault_blobs"
    vault_dir.mkdir(parents=True, exist_ok=True)
    settings = make_test_settings(
        environment="staging",
        strict_startup_validation=False,
        auth_jwks_url=_JWKS_URL,
        auth_issuer=_ISSUER,
        auth_audience=_AUDIENCE,
        vault_kek_secret=SecretStr("M" * 48),
        vault_storage_dir=str(vault_dir),
        metrics_enabled=True,
    )
    app = create_app(settings, db_engine=engine)
    app.dependency_overrides[get_settings] = lambda: settings

    with TestClient(app) as client:
        yield client, private_key
    engine.dispose()


def test_cross_module_audit_trail_tenant_isolation_metrics_and_module_health(
    audit_http_client: tuple[TestClient, rsa.RSAPrivateKey],
) -> None:
    client, key = audit_http_client
    all_perms = list(CANONICAL_PLATFORM_PERMISSIONS)
    tok_a = _mint_jwt(key, tenant_id="tenant-alpha", subject="ops-a", permissions=all_perms)
    tok_b = _mint_jwt(key, tenant_id="tenant-beta", subject="ops-b", permissions=all_perms)
    tok_viewer = _mint_jwt(
        key,
        tenant_id="tenant-alpha",
        subject="viewer-a",
        permissions=["crypto:algorithm:read"],
    )

    # Module health endpoint exposes capabilities safely without secret paths
    health_resp = client.get("/api/v1/health/modules")
    assert health_resp.status_code == 200
    h_json = health_resp.json()
    assert h_json["status"] == "ready"
    assert h_json["auth_configured"] is True
    assert h_json["audit_persistence_enabled"] is True
    assert len(h_json["modules"]) >= 9
    mod_status = {m["module"]: m["status"] for m in h_json["modules"]}
    assert mod_status["tls_lab"] == "unconfigured"
    assert mod_status["validation"] == "unconfigured"
    assert mod_status["audit"] == "ok"
    assert "vault_blobs" not in health_resp.text

    # Unauthenticated & unauthorized checks on audit and metrics endpoints
    assert client.get("/api/v1/audit/events").status_code == 401
    assert client.get("/api/v1/observability/metrics").status_code == 401
    assert (
        client.get(
            "/api/v1/audit/events", headers={"Authorization": f"Bearer {tok_viewer}"}
        ).status_code
        == 403
    )
    assert (
        client.get(
            "/api/v1/observability/metrics", headers={"Authorization": f"Bearer {tok_viewer}"}
        ).status_code
        == 403
    )

    # Trigger real persisted operations in Crypto Engine & Administration for tenant-alpha
    create_assess = client.post(
        "/api/v1/crypto/assessments",
        headers={"Authorization": f"Bearer {tok_a}", "X-Request-ID": "req-audit-crypto-1"},
        json={"algorithm_name": "RSA-2048", "usage_context": "signature"},
    )
    assert create_assess.status_code == 201

    reg_tenant = client.post(
        "/api/v1/admin/tenants",
        headers={"Authorization": f"Bearer {tok_a}", "X-Request-ID": "req-audit-admin-1"},
        json={"display_name": "Alpha Corp"},
    )
    assert reg_tenant.status_code == 201

    # Query tenant-alpha audit events and verify SHA-256 chain
    events_a = client.get(
        "/api/v1/audit/events",
        headers={"Authorization": f"Bearer {tok_a}"},
    )
    assert events_a.status_code == 200
    ev_body = events_a.json()
    assert ev_body["total"] == 2
    assert {item["source_module"] for item in ev_body["items"]} == {
        "crypto_engine",
        "administration",
    }

    verify_a = client.get(
        "/api/v1/audit/verify",
        headers={"Authorization": f"Bearer {tok_a}"},
    )
    assert verify_a.status_code == 200
    assert verify_a.json()["verified"] is True
    assert verify_a.json()["checked_events"] == 2

    # Tenant-beta sees zero tenant-alpha audit events
    events_b = client.get(
        "/api/v1/audit/events",
        headers={"Authorization": f"Bearer {tok_b}"},
    )
    assert events_b.status_code == 200
    assert events_b.json()["total"] == 0

    # Authenticated metrics export (Prometheus & JSON)
    prom_resp = client.get(
        "/api/v1/observability/metrics",
        headers={"Authorization": f"Bearer {tok_a}"},
    )
    assert prom_resp.status_code == 200
    assert "qshield_http_requests_total" in prom_resp.text
    assert 'qshield_audit_events_total{source_module="crypto_engine"} 1' in prom_resp.text

    json_metrics = client.get(
        "/api/v1/observability/metrics?format=json",
        headers={"Authorization": f"Bearer {tok_a}"},
    )
    assert json_metrics.status_code == 200
    assert json_metrics.json()["audit_failures_total"] == 0
