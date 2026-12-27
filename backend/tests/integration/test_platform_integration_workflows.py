"""End-to-end HTTP/ASGI integration test verifying all 8 Q-Shield Enterprise modules."""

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
_KID = "platform-e2e-key-1"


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
def platform_http_client(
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

    db_file = tmp_path / "platform_e2e.sqlite"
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

    Base.metadata.create_all(engine)
    settings = make_test_settings(
        auth_jwks_url=_JWKS_URL,
        auth_issuer=_ISSUER,
        auth_audience=_AUDIENCE,
        vault_kek_secret=SecretStr("P" * 48),
        vault_storage_dir=str(tmp_path / "vault_blobs"),
    )
    app = create_app(settings, db_engine=engine)
    app.dependency_overrides[get_settings] = lambda: settings

    with TestClient(app) as client:
        yield client, private_key

    engine.dispose()


def test_complete_8_module_enterprise_http_workflow_and_isolation(
    platform_http_client: tuple[TestClient, rsa.RSAPrivateKey],
) -> None:
    client, key = platform_http_client
    perms = list(CANONICAL_PLATFORM_PERMISSIONS)
    tok_main = _mint_jwt(key, tenant_id="tenant-e2e", subject="lead-sec", permissions=perms)
    tok_other = _mint_jwt(key, tenant_id="tenant-other", subject="other-sec", permissions=perms)
    headers = {"Authorization": f"Bearer {tok_main}"}
    other_headers = {"Authorization": f"Bearer {tok_other}"}

    # 1. Administration: register tenant & classical baseline policy with strict TTL/retention caps
    assert (
        client.post(
            "/api/v1/admin/tenants",
            headers=headers,
            json={"display_name": "E2E Quantum Enterprise"},
        ).status_code
        == 201
    )
    assert (
        client.post(
            "/api/v1/admin/policies",
            headers=headers,
            json={
                "policy_name": "enterprise-security-baseline",
                "expected_version": 0,
                "config": {
                    "minimum_protection_mode": "classical",
                    "vault_policy_requirement": "classical_allowed",
                    "vault_max_retention_days": 90,
                    "vault_max_file_bytes": 65536,
                    "communications_policy_requirement": "classical_allowed",
                    "communications_max_epoch_ttl_seconds": 1800,
                },
                "change_summary": "E2E baseline",
            },
        ).status_code
        == 201
    )

    # 2. Discovery -> Authorization -> CBOM snapshot
    tgt = client.post(
        "/api/v1/discovery/targets",
        headers=headers,
        json={
            "name": "edge-gateway",
            "target_type": "tls_config",
            "target_identifier": "tls://edge.e2e.internal:443",
        },
    )
    assert tgt.status_code == 201
    target_id = tgt.json()["target_id"]
    assert (
        client.post(
            f"/api/v1/discovery/targets/{target_id}/authorization",
            headers=headers,
            json={"is_authorized": True},
        ).status_code
        == 200
    )

    job = client.post(
        f"/api/v1/discovery/targets/{target_id}/jobs",
        headers=headers,
        json={
            "source_kind": "tls_config",
            "source_location": "edge-tls.json",
            "payload": {
                "server_name": "edge.e2e.internal",
                "tls_version": "TLSv1.3",
                "cipher_suites": ["TLS_AES_256_GCM_SHA384"],
                "named_groups": ["X25519"],
            },
        },
    )
    assert job.status_code == 201
    snapshot_id = job.json()["snapshot"]["snapshot_id"]

    # 3. HNDL Risk Assessment -> Migration Plan -> Review Transition
    assess = client.post(
        "/api/v1/risk/hndl/assessments",
        headers=headers,
        json={"snapshot_id": snapshot_id},
    )
    assert assess.status_code == 201
    assessment_id = assess.json()["assessment_id"]

    plan = client.post(
        "/api/v1/migrations/plans",
        headers=headers,
        json={
            "plan_name": "Edge Gateway PQC Migration",
            "snapshot_id": snapshot_id,
            "risk_assessment_id": assessment_id,
        },
    )
    assert plan.status_code == 201
    plan_id = plan.json()["plan_id"]
    assert (
        client.post(
            f"/api/v1/migrations/plans/{plan_id}/transition",
            headers=headers,
            json={"target_status": "in_review", "reason": "Submit for executive review"},
        ).status_code
        == 200
    )

    # 4. Vault: create classical KEK, verify retention limit rejection, upload encrypted file
    assert (
        client.post(
            "/api/v1/vault/keys",
            headers=headers,
            json={
                "key_alias": "e2e-kek",
                "backend_type": "env_master_key",
                "protection_mode": "classical",
            },
        ).status_code
        == 201
    )
    bad_ret = client.post(
        "/api/v1/vault/files",
        headers=headers,
        params={
            "filename": "secret.txt",
            "content_type": "text/plain",
            "key_alias": "e2e-kek",
            "retention_days": 180,
        },
        content=b"confidential",
    )
    assert bad_ret.status_code == 422
    ok_file = client.post(
        "/api/v1/vault/files",
        headers=headers,
        params={
            "filename": "secret.txt",
            "content_type": "text/plain",
            "key_alias": "e2e-kek",
            "retention_days": 30,
        },
        content=b"confidential-e2e-bytes",
    )
    assert ok_file.status_code == 201

    # 5. Communications: conversation + session TTL bound check + message send
    conv = client.post(
        "/api/v1/communications/conversations",
        headers=headers,
        json={"title": "E2E Governance Channel"},
    )
    assert conv.status_code == 201
    conv_id = conv.json()["conversation_id"]
    assert (
        client.post(
            f"/api/v1/communications/conversations/{conv_id}/sessions",
            headers=headers,
            json={"protection_mode": "classical", "ttl_seconds": 3600},
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"/api/v1/communications/conversations/{conv_id}/sessions",
            headers=headers,
            json={"protection_mode": "classical", "ttl_seconds": 900},
        ).status_code
        == 201
    )
    assert (
        client.post(
            f"/api/v1/communications/conversations/{conv_id}/messages",
            headers=headers,
            json={"body": "PQC migration telemetry confirmed."},
        ).status_code
        == 201
    )

    # 6. Unified Reporting Dashboard & PDF/HTML download + cross-tenant 404 isolation
    dash = client.get("/api/v1/dashboard/summary", headers=headers)
    assert dash.status_code == 200
    body = dash.json()
    assert body["data_status"] == "ok"
    assert body["total_discovered_assets"] >= 1
    assert body["vault_summary"]["active_files"] == 1
    assert body["communications_summary"]["active_sessions"] == 1
    assert body["communications_summary"]["total_messages"] == 1
    assert body["governance_summary"]["tenant_registered"] is True
    assert body["governance_summary"]["active_enterprise_policy_version"] == 1

    rep = client.post(
        "/api/v1/reports",
        headers=headers,
        json={"title": "Platform Integration Report", "report_format": "pdf"},
    )
    assert rep.status_code == 201
    report_id = rep.json()["report_id"]
    assert client.get(f"/api/v1/reports/{report_id}/download", headers=headers).status_code == 200
    assert client.get(f"/api/v1/reports/{report_id}", headers=other_headers).status_code == 404
