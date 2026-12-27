"""Integration tests for API v1 health, readiness, and error handling."""

import os
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import MagicMock

import pytest
from fastapi import APIRouter
from fastapi.testclient import TestClient
from pydantic import BaseModel, SecretStr
from sqlalchemy import Engine, create_engine
from sqlalchemy.exc import OperationalError

from app.core.errors import NotFoundError
from app.core.logging import request_id_var
from app.db.session import check_database_health
from app.factory import create_app
from tests.conftest import make_test_settings

pytestmark = pytest.mark.integration


def test_liveness_endpoints_return_ok() -> None:
    app = create_app(make_test_settings())
    with TestClient(app) as client:
        root_resp = client.get("/health")
        v1_resp = client.get("/api/v1/health/live")

        assert root_resp.status_code == 200
        assert root_resp.json()["status"] == "ok"
        assert v1_resp.status_code == 200
        assert v1_resp.json() == {"status": "ok", "version": "0.1.0"}


def test_readiness_returns_503_when_database_unavailable() -> None:
    failing_engine = MagicMock(spec=Engine)
    failing_engine.connect.side_effect = OperationalError("SELECT 1", {}, Exception("conn refused"))

    app = create_app(make_test_settings(), db_engine=failing_engine)
    with TestClient(app) as client:
        resp = client.get("/api/v1/health/ready")
        assert resp.status_code == 503
        assert resp.json() == {
            "status": "degraded",
            "database": "unavailable",
            "version": "0.1.0",
        }


def test_readiness_returns_200_when_database_reachable() -> None:
    healthy_conn = MagicMock()
    healthy_engine = MagicMock(spec=Engine)
    healthy_engine.connect.return_value.__enter__.return_value = healthy_conn

    app = create_app(make_test_settings(), db_engine=healthy_engine)
    with TestClient(app) as client:
        resp = client.get("/api/v1/health/ready")
        assert resp.status_code == 200
        assert resp.json() == {
            "status": "ready",
            "database": "ok",
            "version": "0.1.0",
        }


def test_error_handlers_sanitize_500_and_422_responses() -> None:
    app = create_app(make_test_settings())
    test_router = APIRouter()

    class SecretPayload(BaseModel):
        secret_token: str

    @test_router.get("/boom")
    def boom() -> None:
        raise RuntimeError("sensitive internal traceback detail: db_pass=12345")

    @test_router.get("/missing")
    def missing() -> None:
        raise NotFoundError("Resource not found.")

    @test_router.post("/validate")
    def validate_item(payload: SecretPayload) -> dict[str, int]:
        return {"len": len(payload.secret_token)}

    app.include_router(test_router, prefix="/api/v1/test")

    with TestClient(app, raise_server_exceptions=False) as client:
        r500 = client.get("/api/v1/test/boom", headers={"X-Request-ID": "trace-500-case"})
        assert r500.status_code == 500
        assert r500.headers["X-Request-ID"] == "trace-500-case"
        assert r500.headers["X-Content-Type-Options"] == "nosniff"
        assert r500.headers["X-Frame-Options"] == "DENY"
        body500 = r500.json()
        assert body500["error"]["code"] == "INTERNAL_ERROR"
        assert body500["error"]["request_id"] == "trace-500-case"
        assert "12345" not in r500.text
        assert "RuntimeError" not in r500.text

        # Malformed request ID header is never reflected in 500 response
        r500_bad = client.get("/api/v1/test/boom", headers={"X-Request-ID": "bad\nvalue"})
        assert r500_bad.status_code == 500
        assert r500_bad.json()["error"]["request_id"] != "bad\nvalue"
        assert r500_bad.json()["error"]["request_id"] != "-"

        r404 = client.get("/api/v1/test/missing")
        assert r404.status_code == 404
        assert r404.json()["error"]["code"] == "NOT_FOUND"

        r422 = client.post("/api/v1/test/validate", json={"wrong_field": "super-secret-value"})
        assert r422.status_code == 422
        assert "super-secret-value" not in r422.text
        assert r422.json()["error"]["code"] == "REQUEST_VALIDATION_ERROR"


def test_concurrent_requests_preserve_isolated_request_ids_across_500_and_200() -> None:
    app = create_app(make_test_settings())
    test_router = APIRouter()

    @test_router.get("/boom/{tag}")
    def boom_tagged(tag: str) -> None:
        raise RuntimeError(f"boom-{tag}")

    @test_router.get("/ok/{tag}")
    def ok_tagged(tag: str) -> dict[str, str]:
        return {"tag": tag, "request_id": request_id_var.get("-")}

    app.include_router(test_router, prefix="/api/v1/test-concurrency")

    with TestClient(app, raise_server_exceptions=False) as client:

        def _call_boom(idx: int) -> tuple[int, str | None, str | None]:
            rid = f"concurrent-boom-{idx}"
            resp = client.get(f"/api/v1/test-concurrency/boom/{idx}", headers={"X-Request-ID": rid})
            return (
                resp.status_code,
                resp.headers.get("X-Request-ID"),
                resp.json()["error"]["request_id"],
            )

        def _call_ok(idx: int) -> tuple[int, str | None, str]:
            rid = f"concurrent-ok-{idx}"
            resp = client.get(f"/api/v1/test-concurrency/ok/{idx}", headers={"X-Request-ID": rid})
            return resp.status_code, resp.headers.get("X-Request-ID"), resp.json()["request_id"]

        with ThreadPoolExecutor(max_workers=8) as pool:
            boom_futures = [pool.submit(_call_boom, i) for i in range(12)]
            ok_futures = [pool.submit(_call_ok, i) for i in range(12)]

        for idx, fut in enumerate(boom_futures):
            status_code, hdr_rid, body_rid = fut.result()
            assert status_code == 500
            assert hdr_rid == f"concurrent-boom-{idx}"
            assert body_rid == f"concurrent-boom-{idx}"

        for idx, ok_fut in enumerate(ok_futures):
            status_code, hdr_rid, body_rid = ok_fut.result()
            assert status_code == 200
            assert hdr_rid == f"concurrent-ok-{idx}"
            assert body_rid == f"concurrent-ok-{idx}"

    assert request_id_var.get("-") == "-"


def test_live_postgresql_readiness_when_configured() -> None:
    live_dsn = os.getenv("QSHIELD_TEST_DATABASE_URL")
    if not live_dsn:
        pytest.skip("QSHIELD_TEST_DATABASE_URL not set; skipping live PostgreSQL probe.")

    engine = create_engine(live_dsn, pool_pre_ping=True)
    try:
        assert check_database_health(engine) is True
        app = create_app(
            make_test_settings(database_url=SecretStr(live_dsn)),
            db_engine=engine,
        )
        with TestClient(app) as client:
            resp = client.get("/api/v1/health/ready")
            assert resp.status_code == 200
            assert resp.json()["database"] == "ok"
    finally:
        engine.dispose()
