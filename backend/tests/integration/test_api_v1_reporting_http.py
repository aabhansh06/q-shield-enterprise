"""HTTP/ASGI integration tests verifying RS256/JWKS auth, RBAC, headers & tenant isolation."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from jwt.algorithms import RSAAlgorithm
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.db.base import Base
from app.db.session import get_db
from app.factory import create_app
from app.modules.discovery import DiscoveryService, DiscoveryTargetCreate, DiscoveryTargetType
from app.modules.risk_engine import (
    AssetBusinessContextInput,
    AssetCriticalityTier,
    DataSensitivityTier,
    ExternalExposureLevel,
    HndlRiskAssessmentRequest,
    HndlRiskService,
)
from tests.conftest import make_test_settings

pytestmark = pytest.mark.integration

_JWKS_URL = "https://idp.qshield.internal/.well-known/jwks.json"
_ISSUER = "https://idp.qshield.internal/"
_AUDIENCE = "q-shield-api"
_KID = "phase6-http-test-key"

_ALL_TABLES = (
    "discovery_targets",
    "discovery_jobs",
    "cbom_snapshots",
    "crypto_assets",
    "hndl_risk_policies",
    "hndl_risk_assessments",
    "hndl_asset_risk_findings",
    "migration_policies",
    "crypto_agility_profiles",
    "migration_plans",
    "migration_plan_versions",
    "migration_decisions",
    "migration_dependencies",
    "migration_blockers",
    "executive_reports",
    "audit_events",
)


def _mint_jwt(
    private_key: rsa.RSAPrivateKey,
    *,
    tenant_id: str,
    permissions: list[str],
    exp_delta: timedelta = timedelta(minutes=15),
    issuer: str = _ISSUER,
) -> str:
    now = datetime.now(UTC)
    payload = {
        "sub": f"user-{tenant_id}",
        "tenant_id": tenant_id,
        "roles": ["security_executive"],
        "permissions": permissions,
        "iss": issuer,
        "aud": _AUDIENCE,
        "iat": int(now.timestamp()),
        "nbf": int((now - timedelta(seconds=5)).timestamp()),
        "exp": int((now + exp_delta).timestamp()),
        "jti": str(uuid4()),
    }
    return jwt.encode(payload, private_key, algorithm="RS256", headers={"kid": _KID})


@pytest.fixture
def http_reporting_env(
    monkeypatch: pytest.MonkeyPatch,
) -> Generator[tuple[TestClient, Session, rsa.RSAPrivateKey], None, None]:
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        future=True,
    )

    # Hold one shared in-memory SQLite connection for TestClient worker thread + test thread
    connection = engine.connect()
    raw_dbapi = connection.connection
    cursor = raw_dbapi.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()
    raw_dbapi.create_function("btrim", 1, lambda s: s.strip() if isinstance(s, str) else s)
    raw_dbapi.create_function("char_length", 1, lambda s: len(s) if s is not None else 0)

    Base.metadata.create_all(
        connection, tables=[Base.metadata.tables[name] for name in _ALL_TABLES]
    )
    session_factory = sessionmaker(bind=connection, autoflush=False, autocommit=False, future=True)
    seed_session = session_factory()

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = RSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    public_jwk["kid"] = _KID
    public_jwk["use"] = "sig"
    public_jwk["alg"] = "RS256"
    jwks_payload = {"keys": [public_jwk]}

    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", lambda _self: jwks_payload)

    settings = make_test_settings(
        cors_allowed_origins=["https://dashboard.qshield.internal"],
        auth_jwks_url=_JWKS_URL,
        auth_issuer=_ISSUER,
        auth_audience=_AUDIENCE,
    )
    app = create_app(settings, db_engine=engine)

    def _override_get_db() -> Generator[Session, None, None]:
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db

    try:
        with TestClient(app) as client:
            yield client, seed_session, private_key
    finally:
        app.dependency_overrides.clear()
        seed_session.close()
        connection.close()
        engine.dispose()


def _seed_alpha_posture(db: Session) -> None:
    discovery = DiscoveryService(db)
    target = discovery.register_target(
        tenant_id="tenant-alpha",
        target_in=DiscoveryTargetCreate(
            name="http-edge",
            target_type=DiscoveryTargetType.TLS_CONFIG,
            target_identifier="edge.http.internal",
            is_authorized=True,
        ),
        actor_id="seed",
        session=db,
    )
    snap = discovery.discover_offline(
        tenant_id="tenant-alpha",
        target_id=target.target_id,
        source_kind=DiscoveryTargetType.TLS_CONFIG,
        payload=json.dumps(
            {
                "format": "nginx",
                "server_name": "edge.http.internal",
                "protocols": ["TLSv1.3"],
                "curves": ["X25519"],
                "ciphers": ["TLS_AES_256_GCM_SHA384"],
            }
        ),
        source_location="http-edge/nginx.conf",
        actor_id="seed",
        session=db,
    ).snapshot
    HndlRiskService(db).create_assessment(
        tenant_id="tenant-alpha",
        request=HndlRiskAssessmentRequest(
            snapshot_id=snap.snapshot_id,
            default_context=AssetBusinessContextInput(
                data_sensitivity=DataSensitivityTier.CRITICAL_REGULATED,
                confidentiality_lifetime_years=15.0,
                asset_criticality=AssetCriticalityTier.CRITICAL,
                external_exposure=ExternalExposureLevel.PUBLIC_INTERNET,
            ),
            request_id="seed-http-risk",
        ),
        actor_id="seed",
    )


def test_http_unconfigured_auth_fails_closed() -> None:
    app = create_app(make_test_settings())
    with TestClient(app) as client:
        resp = client.get("/api/v1/dashboard/summary")
        assert resp.status_code == 401
        assert resp.json()["error"]["code"] == "AUTHENTICATION_REQUIRED"


def test_http_reporting_rs256_jwks_rbac_tenant_isolation_and_download(
    http_reporting_env: tuple[TestClient, Session, rsa.RSAPrivateKey],
) -> None:
    client, db, private_key = http_reporting_env
    _seed_alpha_posture(db)

    alpha_full = _mint_jwt(
        private_key,
        tenant_id="tenant-alpha",
        permissions=["reporting:dashboard:read", "reporting:report:read", "reporting:report:write"],
    )
    alpha_read_only = _mint_jwt(
        private_key,
        tenant_id="tenant-alpha",
        permissions=["reporting:dashboard:read", "reporting:report:read"],
    )
    beta_full = _mint_jwt(
        private_key,
        tenant_id="tenant-beta",
        permissions=["reporting:dashboard:read", "reporting:report:read", "reporting:report:write"],
    )
    expired_jwt = _mint_jwt(
        private_key,
        tenant_id="tenant-alpha",
        permissions=["reporting:dashboard:read"],
        exp_delta=timedelta(minutes=-5),
    )
    wrong_iss_jwt = _mint_jwt(
        private_key,
        tenant_id="tenant-alpha",
        permissions=["reporting:dashboard:read"],
        issuer="https://evil.example.com/",
    )

    # 1. Authentication failure checks (401)
    assert client.get("/api/v1/dashboard/summary").status_code == 401
    assert (
        client.get(
            "/api/v1/dashboard/summary",
            headers={"Authorization": f"Bearer {expired_jwt}"},
        ).status_code
        == 401
    )
    assert (
        client.get(
            "/api/v1/dashboard/summary",
            headers={"Authorization": f"Bearer {wrong_iss_jwt}"},
        ).status_code
        == 401
    )

    # 2. RBAC failure checks (403)
    assert (
        client.post(
            "/api/v1/reports",
            headers={"Authorization": f"Bearer {alpha_read_only}"},
            json={"title": "Denied", "report_type": "executive_posture", "report_format": "pdf"},
        ).status_code
        == 403
    )

    # 3. Dashboard + analytics + trends over HTTP with security & CORS headers
    r_sum = client.get(
        "/api/v1/dashboard/summary",
        headers={
            "Authorization": f"Bearer {alpha_full}",
            "Origin": "https://dashboard.qshield.internal",
            "X-Request-ID": "req-dash-http-1",
        },
    )
    assert r_sum.status_code == 200
    assert r_sum.headers["X-Request-ID"] == "req-dash-http-1"
    assert r_sum.headers["X-Content-Type-Options"] == "nosniff"
    assert r_sum.headers["X-Frame-Options"] == "DENY"
    assert r_sum.json()["tenant_id"] == "tenant-alpha"
    assert r_sum.json()["total_discovered_assets"] > 0

    for ep in (
        "/api/v1/dashboard/analytics/assets",
        "/api/v1/dashboard/analytics/risk",
        "/api/v1/dashboard/analytics/migration",
        "/api/v1/dashboard/trends?days=30",
    ):
        resp = client.get(ep, headers={"Authorization": f"Bearer {alpha_full}"})
        assert resp.status_code == 200, f"{ep} failed: {resp.text}"

    # 4. Mass-assignment rejection (tenant_id forbidden -> 422)
    r_inject = client.post(
        "/api/v1/reports",
        headers={"Authorization": f"Bearer {alpha_full}"},
        json={
            "title": "Injected Tenant",
            "report_type": "executive_posture",
            "report_format": "pdf",
            "tenant_id": "tenant-beta",
        },
    )
    assert r_inject.status_code == 422

    # 5. Generate PDF & HTML reports + verified HTTP download + CORS exposed headers
    r_pdf = client.post(
        "/api/v1/reports",
        headers={"Authorization": f"Bearer {alpha_full}"},
        json={
            "title": "HTTP Integration PDF Report",
            "report_type": "executive_posture",
            "report_format": "pdf",
            "request_id": "http-rep-pdf-1",
        },
    )
    assert r_pdf.status_code == 201
    pdf_meta = r_pdf.json()

    r_dl = client.get(
        f"/api/v1/reports/{pdf_meta['report_id']}/download",
        headers={
            "Authorization": f"Bearer {alpha_full}",
            "Origin": "https://dashboard.qshield.internal",
        },
    )
    assert r_dl.status_code == 200
    assert r_dl.headers["Content-Type"] == "application/pdf"
    assert r_dl.headers["X-Report-SHA256"] == pdf_meta["content_sha256"]
    assert hashlib.sha256(r_dl.content).hexdigest() == pdf_meta["content_sha256"]
    assert r_dl.content.startswith(b"%PDF-")
    assert "X-Report-SHA256" in r_dl.headers.get("Access-Control-Expose-Headers", "")

    # 6. Cross-tenant IDOR blocked (tenant-beta gets 404 on metadata/download and 0 in list)
    assert (
        client.get(
            f"/api/v1/reports/{pdf_meta['report_id']}",
            headers={"Authorization": f"Bearer {beta_full}"},
        ).status_code
        == 404
    )
    assert (
        client.get(
            f"/api/v1/reports/{pdf_meta['report_id']}/download",
            headers={"Authorization": f"Bearer {beta_full}"},
        ).status_code
        == 404
    )
    r_beta_list = client.get(
        "/api/v1/reports",
        headers={"Authorization": f"Bearer {beta_full}"},
    )
    assert r_beta_list.status_code == 200
    assert r_beta_list.json()["total"] == 0

    r_cleanup = client.post(
        "/api/v1/reports/cleanup",
        headers={"Authorization": f"Bearer {alpha_full}"},
    )
    assert r_cleanup.status_code == 200
    assert r_cleanup.json()["deleted_count"] == 0
