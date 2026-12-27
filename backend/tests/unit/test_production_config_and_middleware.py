"""Unit tests for Phase 11 production config, rate limiting, HSTS, metrics, and backups."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError
from sqlalchemy import Engine

from app.core.config import validate_production_startup
from app.core.observability import ObservabilityRegistry
from app.factory import create_app
from tests.conftest import make_test_settings

pytestmark = pytest.mark.unit

_REPO_ROOT = Path(__file__).resolve().parents[3]


def _load_backup_manifest_module() -> object:
    script_path = _REPO_ROOT / "infra" / "scripts" / "backup_manifest.py"
    spec = importlib.util.spec_from_file_location("backup_manifest", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_production_settings_reject_insecure_cors_hosts_logging_and_ssrf() -> None:
    with pytest.raises(ValidationError, match="trusted_hosts"):
        make_test_settings(environment="production", trusted_hosts=["*"])

    with pytest.raises(ValidationError, match="https://"):
        make_test_settings(
            environment="staging",
            cors_allowed_origins=["http://app.example.com"],
        )

    with pytest.raises(ValidationError, match="log_format"):
        make_test_settings(environment="production", log_format="console")

    with pytest.raises(ValidationError, match="tls_lab_allow_private_networks"):
        make_test_settings(environment="production", tls_lab_allow_private_networks=True)


def test_validate_production_startup_fails_closed_when_secrets_missing(tmp_path: Path) -> None:
    base_prod = make_test_settings(
        environment="production",
        strict_startup_validation=True,
        trusted_hosts=["api.qshield.internal"],
    )
    with pytest.raises(ValueError, match="QSHIELD_AUTH_JWKS_URL"):
        validate_production_startup(base_prod)

    with_auth = make_test_settings(
        environment="production",
        strict_startup_validation=True,
        trusted_hosts=["api.qshield.internal"],
        auth_jwks_url="https://idp.qshield.internal/jwks.json",
        auth_issuer="https://idp.qshield.internal/",
        auth_audience="q-shield-api",
    )
    with pytest.raises(ValueError, match="QSHIELD_VAULT_KEK_SECRET"):
        validate_production_startup(with_auth)

    vault_dir = tmp_path / "vault_prod"
    full_prod = make_test_settings(
        environment="production",
        strict_startup_validation=True,
        trusted_hosts=["api.qshield.internal"],
        auth_jwks_url="https://idp.qshield.internal/jwks.json",
        auth_issuer="https://idp.qshield.internal/",
        auth_audience="q-shield-api",
        vault_kek_secret=SecretStr("K" * 48),
        vault_storage_dir=str(vault_dir),
    )
    validate_production_startup(full_prod)
    assert vault_dir.is_dir()

    bad_host = make_test_settings(
        environment="production",
        strict_startup_validation=True,
        trusted_hosts=["testserver"],
        auth_jwks_url="https://idp.qshield.internal/jwks.json",
        auth_issuer="https://idp.qshield.internal/",
        auth_audience="q-shield-api",
        vault_kek_secret=SecretStr("K" * 48),
        vault_storage_dir=str(vault_dir),
    )
    with pytest.raises(ValueError, match="testserver"):
        validate_production_startup(bad_host)


def test_rate_limit_middleware_and_hsts_behavior() -> None:
    prod_like = make_test_settings(
        environment="staging",
        strict_startup_validation=False,
        rate_limit_enabled=True,
        rate_limit_requests_per_minute=10,
        proxy_headers_enabled=False,
        hsts_max_age_seconds=31_536_000,
    )
    healthy_engine = MagicMock(spec=Engine)
    app = create_app(prod_like, db_engine=healthy_engine)
    with TestClient(app) as client:
        # Liveness probe stays exempt from rate limiting
        for _ in range(12):
            assert client.get("/api/v1/health/live").status_code == 200

        r1 = client.get("/api/v1/health/ready", headers={"X-Forwarded-For": "1.1.1.1"})
        assert "Strict-Transport-Security" in r1.headers
        assert "max-age=31536000" in r1.headers["Strict-Transport-Security"]

        # Spoofed X-Forwarded-For must be ignored when proxy_headers_enabled=False
        for idx in range(9):
            client.get("/api/v1/health/ready", headers={"X-Forwarded-For": f"2.2.2.{idx}"})
        r_limit = client.get("/api/v1/health/ready", headers={"X-Forwarded-For": "3.3.3.3"})
        assert r_limit.status_code == 429
        assert r_limit.json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"
        assert "max-age=31536000" in r_limit.headers["Strict-Transport-Security"]


def test_rate_limit_rightmost_untrusted_xff_and_413_hsts_behind_trusted_proxy() -> None:
    proxy_settings = make_test_settings(
        environment="staging",
        strict_startup_validation=False,
        rate_limit_enabled=True,
        rate_limit_requests_per_minute=10,
        proxy_headers_enabled=True,
        trusted_proxy_ips=["testclient", "127.0.0.1"],
        max_request_body_bytes=1024,
        hsts_max_age_seconds=31_536_000,
    )
    app = create_app(proxy_settings, db_engine=MagicMock(spec=Engine))
    with TestClient(app) as client:
        # Spoofed leftmost XFF values alongside the same proxy-appended client IP share 1 bucket
        for idx in range(10):
            resp = client.get(
                "/api/v1/health/ready",
                headers={"X-Forwarded-For": f"10.0.0.{idx}, 198.51.100.77, 127.0.0.1"},
            )
            assert resp.status_code == 200
        blocked = client.get(
            "/api/v1/health/ready",
            headers={"X-Forwarded-For": "10.0.0.99, 198.51.100.77, 127.0.0.1"},
        )
        assert blocked.status_code == 429
        assert "max-age=31536000" in blocked.headers["Strict-Transport-Security"]

        # 413 direct ASGI error response also carries HSTS in staging/production
        oversized = client.post(
            "/api/v1/health/live",
            content=b"X" * 2048,
            headers={"X-Forwarded-For": "203.0.113.5"},
        )
        assert oversized.status_code == 413
        assert "max-age=31536000" in oversized.headers["Strict-Transport-Security"]


def test_observability_registry_prometheus_and_json_snapshot() -> None:
    reg = ObservabilityRegistry()
    reg.record_http_request(method="GET", status_code=200, duration_seconds=0.025)
    reg.record_http_request(method="POST", status_code=500, duration_seconds=0.75)
    reg.record_rate_limited()
    reg.record_audit_event(source_module="vault", outcome="succeeded")
    reg.record_audit_failure()

    prom = reg.render_prometheus_text()
    assert 'qshield_http_requests_total{method="GET",status_class="2xx"} 1' in prom
    assert 'qshield_http_requests_total{method="POST",status_class="5xx"} 1' in prom
    assert 'qshield_http_request_duration_seconds_bucket{le="+Inf"} 2' in prom
    assert "qshield_rate_limited_total 1" in prom
    assert 'qshield_audit_events_total{source_module="vault"} 1' in prom
    assert "qshield_audit_failures_total 1" in prom

    snap = reg.snapshot()
    assert snap["rate_limited_total"] == 1
    assert snap["audit_failures_total"] == 1
    assert snap["http_latency_count"] == 2


def test_backup_manifest_checksum_and_tamper_detection(tmp_path: Path) -> None:
    mod = _load_backup_manifest_module()
    db_dump = tmp_path / "postgres_20261227T120000Z.dump"
    vault_tar = tmp_path / "vault_20261227T120000Z.tar.gz"
    manifest = tmp_path / "manifest.json"
    db_dump.write_bytes(b"pg-custom-dump-payload-bytes")
    vault_tar.write_bytes(b"encrypted-vault-tarball-bytes")

    created = mod.create_backup_manifest(  # type: ignore[attr-defined]
        db_dump_path=db_dump,
        vault_archive_path=vault_tar,
        manifest_path=manifest,
        environment="staging",
        alembic_revision="20261227_0013",
    )
    assert created["alembic_revision"] == "20261227_0013"

    verified = mod.verify_backup_manifest(  # type: ignore[attr-defined]
        backup_dir=tmp_path, manifest_path=manifest
    )
    assert verified["artifacts"]["database_dump"]["sha256"]

    # Tamper dump bytes -> checksum verification must fail closed
    db_dump.write_bytes(b"tampered-dump-payload-bytes")
    with pytest.raises(ValueError, match="Checksum or size mismatch"):
        mod.verify_backup_manifest(backup_dir=tmp_path, manifest_path=manifest)  # type: ignore[attr-defined]


def test_container_compose_and_ci_configurations_hardened() -> None:
    backend_df = (_REPO_ROOT / "backend" / "Dockerfile").read_text(encoding="utf-8")
    frontend_df = (_REPO_ROOT / "frontend" / "Dockerfile").read_text(encoding="utf-8")
    compose_prod = (_REPO_ROOT / "infra" / "docker" / "docker-compose.prod.yml").read_text(
        encoding="utf-8"
    )
    ci_yml = (_REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    deploy_yml = (_REPO_ROOT / ".github" / "workflows" / "deploy.yml").read_text(encoding="utf-8")

    assert "USER 10001:10001" in backend_df
    assert "--require-hashes -r requirements.lock" in backend_df
    assert "STOPSIGNAL SIGTERM" in backend_df
    assert "nginxinc/nginx-unprivileged" in frontend_df
    assert "read_only: true" in compose_prod
    assert "no-new-privileges:true" in compose_prod
    assert "internal: true" in compose_prod
    assert "migrate:" in compose_prod
    assert "pip-audit" in ci_yml and "trivy" in ci_yml.lower()
    assert "environment: production" in deploy_yml

    req_lock = (_REPO_ROOT / "backend" / "requirements.lock").read_text(encoding="utf-8")
    pkg_lock = (_REPO_ROOT / "frontend" / "package-lock.json").read_text(encoding="utf-8")
    assert "--hash=sha256:" in req_lock
    assert '"lockfileVersion": 3' in pkg_lock
