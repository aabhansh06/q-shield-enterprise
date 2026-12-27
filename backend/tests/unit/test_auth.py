"""Unit tests for RS256 Bearer JWT authentication, JWKS verification, and RBAC."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Request
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials
from jwt.algorithms import RSAAlgorithm
from pydantic import ValidationError

from app.core.auth import (
    AuthenticatedPrincipal,
    JwtTokenVerifier,
    get_current_principal,
    require_permissions,
)
from app.core.errors import AppError, AuthenticationError, AuthorizationError
from app.factory import create_app
from tests.conftest import make_test_settings

pytestmark = pytest.mark.unit

_TEST_JWKS_URL = "https://idp.example.com/.well-known/jwks.json"
_TEST_ISSUER = "https://idp.example.com/"
_TEST_AUDIENCE = "q-shield-api"
_TEST_KID = "test-rs256-key-1"


@pytest.fixture(scope="module")
def rsa_keypair() -> tuple[rsa.RSAPrivateKey, dict[str, Any]]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = RSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    public_jwk["kid"] = _TEST_KID
    public_jwk["use"] = "sig"
    public_jwk["alg"] = "RS256"
    return private_key, public_jwk


def _mint_rs256_token(
    private_key: rsa.RSAPrivateKey,
    *,
    claims_override: dict[str, Any] | None = None,
    omit_claims: tuple[str, ...] = (),
    kid: str | None = _TEST_KID,
) -> str:
    now = datetime.now(UTC)
    payload: dict[str, Any] = {
        "sub": "user-analyst-1",
        "tenant_id": "tenant-alpha",
        "roles": ["security_analyst"],
        "permissions": ["crypto:assess:read", "crypto:assess:write"],
        "iss": _TEST_ISSUER,
        "aud": _TEST_AUDIENCE,
        "iat": int(now.timestamp()),
        "nbf": int((now - timedelta(seconds=10)).timestamp()),
        "exp": int((now + timedelta(minutes=15)).timestamp()),
        "jti": "jti-12345",
    }
    if claims_override:
        payload.update(claims_override)
    for claim in omit_claims:
        payload.pop(claim, None)
    headers = {"kid": kid} if kid is not None else {}
    return jwt.encode(payload, private_key, algorithm="RS256", headers=headers)


def _make_verifier(
    monkeypatch: pytest.MonkeyPatch,
    jwks_payload: dict[str, Any],
) -> JwtTokenVerifier:
    jwk_client = jwt.PyJWKClient(_TEST_JWKS_URL, cache_jwk_set=True, lifespan=300)
    monkeypatch.setattr(jwk_client, "fetch_data", lambda: jwks_payload)
    return JwtTokenVerifier(
        jwks_url=_TEST_JWKS_URL,
        issuer=_TEST_ISSUER,
        audience=_TEST_AUDIENCE,
        jwk_client=jwk_client,
    )


def test_verify_valid_rs256_token_returns_immutable_principal(
    monkeypatch: pytest.MonkeyPatch,
    rsa_keypair: tuple[rsa.RSAPrivateKey, dict[str, Any]],
) -> None:
    private_key, public_jwk = rsa_keypair
    verifier = _make_verifier(monkeypatch, {"keys": [public_jwk]})
    token = _mint_rs256_token(private_key)

    principal = verifier.verify_token(token)
    assert isinstance(principal, AuthenticatedPrincipal)
    assert principal.subject == "user-analyst-1"
    assert principal.actor_id == "user-analyst-1"
    assert principal.tenant_id == "tenant-alpha"
    assert principal.roles == frozenset({"security_analyst"})
    assert principal.permissions == frozenset({"crypto:assess:read", "crypto:assess:write"})
    assert principal.issuer == _TEST_ISSUER
    assert principal.audience == (_TEST_AUDIENCE,)
    assert principal.token_id == "jti-12345"

    with pytest.raises(ValidationError):
        principal.tenant_id = "tenant-beta"  # type: ignore[misc]


def test_verify_rejects_expired_and_immature_tokens(
    monkeypatch: pytest.MonkeyPatch,
    rsa_keypair: tuple[rsa.RSAPrivateKey, dict[str, Any]],
) -> None:
    private_key, public_jwk = rsa_keypair
    verifier = _make_verifier(monkeypatch, {"keys": [public_jwk]})
    now = datetime.now(UTC)

    expired_token = _mint_rs256_token(
        private_key,
        claims_override={"exp": int((now - timedelta(minutes=5)).timestamp())},
    )
    with pytest.raises(AuthenticationError):
        verifier.verify_token(expired_token)

    future_nbf_token = _mint_rs256_token(
        private_key,
        claims_override={"nbf": int((now + timedelta(minutes=5)).timestamp())},
    )
    with pytest.raises(AuthenticationError):
        verifier.verify_token(future_nbf_token)


def test_verify_rejects_tampered_and_wrong_key_and_unsigned_tokens(
    monkeypatch: pytest.MonkeyPatch,
    rsa_keypair: tuple[rsa.RSAPrivateKey, dict[str, Any]],
) -> None:
    private_key, public_jwk = rsa_keypair
    verifier = _make_verifier(monkeypatch, {"keys": [public_jwk]})

    valid_token = _mint_rs256_token(private_key)
    header_b64, payload_b64, sig_b64 = valid_token.split(".")
    tampered_sig = sig_b64[:-2] + ("AA" if not sig_b64.endswith("AA") else "BB")
    with pytest.raises(AuthenticationError):
        verifier.verify_token(f"{header_b64}.{payload_b64}.{tampered_sig}")

    other_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    wrong_key_token = _mint_rs256_token(other_private)
    with pytest.raises(AuthenticationError):
        verifier.verify_token(wrong_key_token)

    unsigned_token = jwt.encode(
        {
            "sub": "attacker",
            "tenant_id": "tenant-alpha",
            "roles": ["admin"],
            "iss": _TEST_ISSUER,
            "aud": _TEST_AUDIENCE,
            "exp": int((datetime.now(UTC) + timedelta(minutes=10)).timestamp()),
        },
        "",
        algorithm="none",
    )
    with pytest.raises(AuthenticationError):
        verifier.verify_token(unsigned_token)

    missing_kid = _mint_rs256_token(private_key, kid=None)
    with pytest.raises(AuthenticationError):
        verifier.verify_token(missing_kid)


def test_verify_rejects_wrong_issuer_and_audience(
    monkeypatch: pytest.MonkeyPatch,
    rsa_keypair: tuple[rsa.RSAPrivateKey, dict[str, Any]],
) -> None:
    private_key, public_jwk = rsa_keypair
    verifier = _make_verifier(monkeypatch, {"keys": [public_jwk]})

    wrong_iss = _mint_rs256_token(private_key, claims_override={"iss": "https://evil.example.com/"})
    with pytest.raises(AuthenticationError):
        verifier.verify_token(wrong_iss)

    wrong_aud = _mint_rs256_token(private_key, claims_override={"aud": "other-service"})
    with pytest.raises(AuthenticationError):
        verifier.verify_token(wrong_aud)


@pytest.mark.parametrize(
    "missing_claim",
    ["sub", "exp", "iss", "aud", "tenant_id"],
)
def test_verify_rejects_missing_required_claims(
    monkeypatch: pytest.MonkeyPatch,
    rsa_keypair: tuple[rsa.RSAPrivateKey, dict[str, Any]],
    missing_claim: str,
) -> None:
    private_key, public_jwk = rsa_keypair
    verifier = _make_verifier(monkeypatch, {"keys": [public_jwk]})

    token = _mint_rs256_token(private_key, omit_claims=(missing_claim,))
    with pytest.raises(AuthenticationError):
        verifier.verify_token(token)


def test_verify_rejects_missing_authz_claims_and_invalid_tenant_claims(
    monkeypatch: pytest.MonkeyPatch,
    rsa_keypair: tuple[rsa.RSAPrivateKey, dict[str, Any]],
) -> None:
    private_key, public_jwk = rsa_keypair
    verifier = _make_verifier(monkeypatch, {"keys": [public_jwk]})

    no_authz = _mint_rs256_token(private_key, omit_claims=("roles", "permissions"))
    with pytest.raises(AuthenticationError):
        verifier.verify_token(no_authz)

    for bad_tenant in ("", "   ", "tenant with space", "tenant\nline", "t" * 129, 12345):
        bad_tenant_token = _mint_rs256_token(
            private_key,
            claims_override={"tenant_id": bad_tenant},
        )
        with pytest.raises(AuthenticationError):
            verifier.verify_token(bad_tenant_token)

    bad_roles = _mint_rs256_token(private_key, claims_override={"roles": "not-a-list"})
    with pytest.raises(AuthenticationError):
        verifier.verify_token(bad_roles)


def test_dependencies_fail_closed_when_unconfigured_and_ignore_x_tenant_header(
    monkeypatch: pytest.MonkeyPatch,
    rsa_keypair: tuple[rsa.RSAPrivateKey, dict[str, Any]],
) -> None:
    private_key, public_jwk = rsa_keypair
    unconfigured_app = create_app(make_test_settings())
    assert unconfigured_app.state.token_verifier is None

    fake_request = Request(
        scope={
            "type": "http",
            "method": "GET",
            "path": "/",
            "headers": [(b"x-tenant-id", b"spoofed-tenant")],
            "app": unconfigured_app,
        }
    )
    token = _mint_rs256_token(private_key)
    creds = HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)

    with pytest.raises(AuthenticationError, match="not configured"):
        get_current_principal(fake_request, creds)

    configured_app = create_app(
        make_test_settings(
            auth_jwks_url=_TEST_JWKS_URL,
            auth_issuer=_TEST_ISSUER,
            auth_audience=_TEST_AUDIENCE,
        )
    )
    verifier = _make_verifier(monkeypatch, {"keys": [public_jwk]})
    configured_app.state.token_verifier = verifier

    spoof_request = Request(
        scope={
            "type": "http",
            "method": "GET",
            "path": "/",
            "headers": [(b"x-tenant-id", b"evil-other-tenant")],
            "app": configured_app,
        }
    )
    principal = get_current_principal(spoof_request, creds)
    assert principal.tenant_id == "tenant-alpha"

    with pytest.raises(AuthenticationError):
        get_current_principal(spoof_request, None)

    basic_creds = HTTPAuthorizationCredentials(scheme="Basic", credentials="dXNlcjpwYXNz")
    with pytest.raises(AuthenticationError):
        get_current_principal(spoof_request, basic_creds)


def test_require_permissions_enforces_403_and_rejects_empty_config() -> None:
    with pytest.raises(ValueError):
        require_permissions()
    with pytest.raises(ValueError):
        require_permissions("   ")

    dep = require_permissions("crypto:policy:write")
    analyst = AuthenticatedPrincipal(
        subject="user-1",
        tenant_id="tenant-alpha",
        roles=frozenset({"analyst"}),
        permissions=frozenset({"crypto:assess:read"}),
        issuer=_TEST_ISSUER,
        audience=(_TEST_AUDIENCE,),
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
    )
    with pytest.raises(AuthorizationError):
        dep(principal=analyst)

    admin = AuthenticatedPrincipal(
        subject="admin-1",
        tenant_id="tenant-alpha",
        roles=frozenset({"policy_admin"}),
        permissions=frozenset({"crypto:policy:write", "crypto:assess:read"}),
        issuer=_TEST_ISSUER,
        audience=(_TEST_AUDIENCE,),
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
    )
    assert dep(principal=admin) == admin


def test_auth_errors_and_logs_never_expose_bearer_tokens(
    monkeypatch: pytest.MonkeyPatch,
    rsa_keypair: tuple[rsa.RSAPrivateKey, dict[str, Any]],
    caplog: pytest.LogCaptureFixture,
) -> None:
    _, public_jwk = rsa_keypair
    verifier = _make_verifier(monkeypatch, {"keys": [public_jwk]})
    other_private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    secret_token = _mint_rs256_token(other_private)

    with (
        caplog.at_level(logging.WARNING, logger="app.core.auth"),
        pytest.raises(AuthenticationError) as exc_info,
    ):
        verifier.verify_token(secret_token)

    assert secret_token not in str(exc_info.value)
    assert secret_token not in caplog.text


def _invoke_sync_coroutine(coro: Any) -> JSONResponse:
    try:
        coro.send(None)
    except StopIteration as done:
        assert isinstance(done.value, JSONResponse)
        return done.value
    raise AssertionError("Expected exception handler coroutine to complete synchronously")


def test_fastapi_auth_dependencies_map_401_and_403_error_responses(
    monkeypatch: pytest.MonkeyPatch,
    rsa_keypair: tuple[rsa.RSAPrivateKey, dict[str, Any]],
) -> None:
    private_key, public_jwk = rsa_keypair
    app = create_app(
        make_test_settings(
            auth_jwks_url=_TEST_JWKS_URL,
            auth_issuer=_TEST_ISSUER,
            auth_audience=_TEST_AUDIENCE,
        )
    )
    app.state.token_verifier = _make_verifier(monkeypatch, {"keys": [public_jwk]})
    app_error_handler = app.exception_handlers[AppError]

    req = Request(
        scope={
            "type": "http",
            "method": "GET",
            "path": "/api/v1/probe-auth",
            "headers": [(b"x-tenant-id", b"spoofed-tenant")],
            "app": app,
        }
    )

    with pytest.raises(AuthenticationError) as unauth_exc:
        get_current_principal(req, None)
    r_unauth = _invoke_sync_coroutine(app_error_handler(req, unauth_exc.value))
    assert r_unauth.status_code == 401
    assert json.loads(bytes(r_unauth.body))["error"]["code"] == "AUTHENTICATION_REQUIRED"

    read_only_token = _mint_rs256_token(
        private_key,
        claims_override={"permissions": ["crypto:assess:read"]},
    )
    read_principal = get_current_principal(
        req, HTTPAuthorizationCredentials(scheme="Bearer", credentials=read_only_token)
    )
    enforce_write = require_permissions("crypto:policy:write")
    with pytest.raises(AuthorizationError) as forbidden_exc:
        enforce_write(principal=read_principal)
    r_forbidden = _invoke_sync_coroutine(app_error_handler(req, forbidden_exc.value))
    assert r_forbidden.status_code == 403
    assert json.loads(bytes(r_forbidden.body))["error"]["code"] == "FORBIDDEN"

    write_token = _mint_rs256_token(
        private_key,
        claims_override={"permissions": ["crypto:policy:write"]},
    )
    write_principal = get_current_principal(
        req, HTTPAuthorizationCredentials(scheme="Bearer", credentials=write_token)
    )
    authorized = enforce_write(principal=write_principal)
    assert authorized.tenant_id == "tenant-alpha"
    assert authorized.subject == "user-analyst-1"
