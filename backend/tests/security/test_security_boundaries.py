"""Security boundary and baseline hardening tests."""

import pytest
from fastapi.testclient import TestClient

from app.core.security import validate_probe_target
from app.factory import create_app
from tests.conftest import make_test_settings

pytestmark = pytest.mark.security


def test_security_headers_and_request_id_sanitization() -> None:
    app = create_app(make_test_settings())
    with TestClient(app) as client:
        resp = client.get("/health", headers={"X-Request-ID": "bad\r\ninjected header"})
        assert resp.status_code == 200
        assert resp.headers["X-Content-Type-Options"] == "nosniff"
        assert resp.headers["X-Frame-Options"] == "DENY"
        assert resp.headers["Referrer-Policy"] == "no-referrer"
        assert resp.headers["Cache-Control"] == "no-store"
        assert "\r" not in resp.headers["X-Request-ID"]
        assert "\n" not in resp.headers["X-Request-ID"]
        assert resp.headers["X-Request-ID"] != "bad\r\ninjected header"


def test_openapi_docs_disabled_outside_development() -> None:
    prod_app = create_app(make_test_settings(environment="production"))
    with TestClient(prod_app) as client:
        assert client.get("/docs").status_code == 404
        assert client.get("/openapi.json").status_code == 404


def test_trusted_host_blocks_untrusted_host_header() -> None:
    app = create_app(make_test_settings(trusted_hosts=["api.qshield.internal"]))
    with TestClient(app, base_url="http://evil.example.com") as client:
        resp = client.get("/health")
        assert resp.status_code == 400


@pytest.mark.parametrize(
    "blocked_target",
    [
        "127.0.0.1",
        "::1",
        "10.0.0.5",
        "172.16.10.1",
        "192.168.1.1",
        "169.254.169.254",
        "0.0.0.0",  # noqa: S104 - explicit SSRF test input verifying rejection
        "localhost",
        "api.localhost",
        "https://example.com/path",
        "user@example.com",
    ],
)
def test_ssrf_probe_target_blocks_private_and_malformed_targets(blocked_target: str) -> None:
    with pytest.raises(ValueError):
        validate_probe_target(blocked_target, allow_private_networks=False)


def test_ssrf_probe_target_allows_valid_public_host_or_ip() -> None:
    assert validate_probe_target("tls.example.com") == "tls.example.com"
    assert validate_probe_target("93.184.216.34") == "93.184.216.34"
