"""Unit and security tests for the Crypto Engine v1 REST API endpoints."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import MagicMock
from uuid import UUID, uuid4

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from fastapi.security import HTTPAuthorizationCredentials
from jwt.algorithms import RSAAlgorithm
from pydantic import ValidationError
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.v1.crypto_engine import (
    create_assessment,
    create_policy_version,
    get_assessment,
    list_algorithms,
    list_assessments,
    list_policy_versions,
)
from app.api.v1.crypto_engine import router as crypto_engine_router
from app.api.v1.schemas.crypto_engine import (
    CreateAssessmentPolicyRequest,
    CreateCryptoAssessmentRequest,
)
from app.core.auth import AuthenticatedPrincipal, JwtTokenVerifier, get_current_principal
from app.core.errors import AppError, AuthenticationError, AuthorizationError
from app.core.logging import request_id_var
from app.domain.types import CryptographicMode, PrimitiveRole, QuantumReadinessStatus
from app.factory import create_app
from app.modules.crypto_engine import (
    ALGORITHM_CATALOG,
    AssessmentPolicy,
    CryptoEngineService,
)
from app.modules.crypto_engine.models import (
    CryptoAlgorithmModel,
    CryptoAssessmentPolicyModel,
    CryptoAssessmentRecordModel,
)
from tests.conftest import make_test_settings

pytestmark = pytest.mark.unit

_TEST_JWKS_URL = "https://idp.example.com/.well-known/jwks.json"
_TEST_ISSUER = "https://idp.example.com/"
_TEST_AUDIENCE = "q-shield-api"
_TEST_KID = "api-test-rs256-key"

_ALL_CRYPTO_PERMISSIONS = [
    "crypto:assess:read",
    "crypto:assess:write",
    "crypto:policy:read",
    "crypto:policy:write",
    "crypto:algorithm:read",
]


@pytest.fixture(scope="module")
def rsa_keypair() -> tuple[rsa.RSAPrivateKey, dict[str, Any]]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = RSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    public_jwk["kid"] = _TEST_KID
    public_jwk["use"] = "sig"
    public_jwk["alg"] = "RS256"
    return private_key, public_jwk


def _mint_token(
    private_key: rsa.RSAPrivateKey,
    *,
    tenant_id: str = "tenant-alpha",
    subject: str = "user-analyst-1",
    permissions: list[str] | None = None,
) -> str:
    now = datetime.now(UTC)
    payload: dict[str, Any] = {
        "sub": subject,
        "tenant_id": tenant_id,
        "roles": ["security_analyst"],
        "permissions": _ALL_CRYPTO_PERMISSIONS if permissions is None else permissions,
        "iss": _TEST_ISSUER,
        "aud": _TEST_AUDIENCE,
        "iat": int(now.timestamp()),
        "nbf": int((now - timedelta(seconds=5)).timestamp()),
        "exp": int((now + timedelta(minutes=15)).timestamp()),
    }
    return jwt.encode(payload, private_key, algorithm="RS256", headers={"kid": _TEST_KID})


def _make_configured_app(
    monkeypatch: pytest.MonkeyPatch,
    public_jwk: dict[str, Any],
) -> Any:
    app = create_app(
        make_test_settings(
            auth_jwks_url=_TEST_JWKS_URL,
            auth_issuer=_TEST_ISSUER,
            auth_audience=_TEST_AUDIENCE,
        )
    )
    jwk_client = jwt.PyJWKClient(_TEST_JWKS_URL, cache_jwk_set=True, lifespan=300)
    monkeypatch.setattr(jwk_client, "fetch_data", lambda: {"keys": [public_jwk]})
    app.state.token_verifier = JwtTokenVerifier(
        jwks_url=_TEST_JWKS_URL,
        issuer=_TEST_ISSUER,
        audience=_TEST_AUDIENCE,
        jwk_client=jwk_client,
    )
    return app


def _invoke_sync_coro(coro: Any) -> JSONResponse:
    try:
        coro.send(None)
    except StopIteration as done:
        assert isinstance(done.value, JSONResponse)
        return done.value
    raise AssertionError("Expected handler coroutine to finish synchronously")


def _authenticate_request(
    app: Any,
    token: str | None,
    *,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
) -> AuthenticatedPrincipal:
    headers = list(extra_headers or [])
    creds: HTTPAuthorizationCredentials | None = None
    if token is not None:
        creds = HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)
    req = Request(
        scope={
            "type": "http",
            "method": "GET",
            "path": "/api/v1/crypto/assessments",
            "headers": headers,
            "app": app,
        }
    )
    return get_current_principal(req, creds)


def _find_crypto_route(path: str, method: str) -> APIRoute:
    router_path = path.removeprefix("/api/v1")
    for route in crypto_engine_router.routes:
        if (
            isinstance(route, APIRoute)
            and route.path == router_path
            and route.methods
            and method in route.methods
        ):
            return route
    raise AssertionError(f"Route {method} {path} not registered")


def _enforce_route_auth_and_permissions(
    route: APIRoute,
    principal: AuthenticatedPrincipal,
) -> AuthenticatedPrincipal:
    for dep in route.dependant.dependencies:
        if dep.name == "principal" or dep.name == "_principal":
            assert dep.call is not None
            return dep.call(principal=principal)  # type: ignore[no-any-return]
    raise AssertionError(f"Route {route.path} missing principal dependency")


def test_all_crypto_endpoints_registered_with_auth_and_permissions_in_openapi() -> None:
    app = create_app(make_test_settings())
    schema = app.openapi()
    paths = schema["paths"]

    expected_routes = [
        ("/api/v1/crypto/assessments", "post", 201),
        ("/api/v1/crypto/assessments/{assessment_id}", "get", 200),
        ("/api/v1/crypto/assessments", "get", 200),
        ("/api/v1/crypto/policies", "post", 201),
        ("/api/v1/crypto/policies", "get", 200),
        ("/api/v1/crypto/algorithms", "get", 200),
    ]
    for path, method, expected_status in expected_routes:
        assert path in paths
        assert method in paths[path]
        op = paths[path][method]
        assert str(expected_status) in op["responses"]
        assert "BearerAuth" in str(op.get("security", []))

        route = _find_crypto_route(path, method.upper())
        # Verify both get_current_principal and require_permissions are wired.
        principal_deps = [
            d for d in route.dependant.dependencies if d.name in {"principal", "_principal"}
        ]
        assert len(principal_deps) == 1
        nested_calls = [sub.call for sub in principal_deps[0].dependencies]
        assert get_current_principal in nested_calls


@pytest.mark.parametrize(
    ("path", "method", "required_perm"),
    [
        ("/api/v1/crypto/assessments", "POST", "crypto:assess:write"),
        ("/api/v1/crypto/assessments/{assessment_id}", "GET", "crypto:assess:read"),
        ("/api/v1/crypto/assessments", "GET", "crypto:assess:read"),
        ("/api/v1/crypto/policies", "POST", "crypto:policy:write"),
        ("/api/v1/crypto/policies", "GET", "crypto:policy:read"),
        ("/api/v1/crypto/algorithms", "GET", "crypto:algorithm:read"),
    ],
)
def test_every_endpoint_requires_auth_and_least_privilege_permission(
    monkeypatch: pytest.MonkeyPatch,
    rsa_keypair: tuple[rsa.RSAPrivateKey, dict[str, Any]],
    path: str,
    method: str,
    required_perm: str,
) -> None:
    private_key, public_jwk = rsa_keypair
    unconfigured_app = create_app(make_test_settings())
    token = _mint_token(private_key)
    with pytest.raises(AuthenticationError):
        _authenticate_request(unconfigured_app, token)

    configured_app = _make_configured_app(monkeypatch, public_jwk)
    with pytest.raises(AuthenticationError):
        _authenticate_request(configured_app, None)

    route = _find_crypto_route(path, method)

    # Token lacking the specific permission must be rejected with 403.
    other_perms = [p for p in _ALL_CRYPTO_PERMISSIONS if p != required_perm]
    insufficient_principal = _authenticate_request(
        configured_app,
        _mint_token(private_key, permissions=other_perms),
    )
    with pytest.raises(AuthorizationError):
        _enforce_route_auth_and_permissions(route, insufficient_principal)

    # Token with only the single least-privilege permission succeeds.
    allowed_principal = _authenticate_request(
        configured_app,
        _mint_token(private_key, permissions=[required_perm]),
    )
    assert _enforce_route_auth_and_permissions(route, allowed_principal) == allowed_principal


def test_create_get_and_list_assessments_with_tenant_isolation_and_pagination(
    monkeypatch: pytest.MonkeyPatch,
    rsa_keypair: tuple[rsa.RSAPrivateKey, dict[str, Any]],
) -> None:
    private_key, public_jwk = rsa_keypair
    app = _make_configured_app(monkeypatch, public_jwk)

    alpha_principal = _authenticate_request(
        app,
        _mint_token(private_key, tenant_id="tenant-alpha", subject="analyst-alpha"),
        extra_headers=[(b"x-tenant-id", b"tenant-beta")],
    )
    beta_principal = _authenticate_request(
        app,
        _mint_token(private_key, tenant_id="tenant-beta", subject="analyst-beta"),
    )
    assert alpha_principal.tenant_id == "tenant-alpha"

    now = datetime.now(UTC)
    stored_records: dict[UUID, CryptoAssessmentRecordModel] = {}

    def _capture_create(
        _self: Any,
        record: CryptoAssessmentRecordModel,
    ) -> CryptoAssessmentRecordModel:
        record.id = uuid4()
        record.created_at = now + timedelta(seconds=len(stored_records))
        record.updated_at = record.created_at
        stored_records[record.id] = record
        return record

    def _scoped_get(
        _self: Any,
        assessment_id: UUID,
        *,
        tenant_id: str,
    ) -> CryptoAssessmentRecordModel | None:
        row = stored_records.get(assessment_id)
        if row is None or row.tenant_id != tenant_id:
            return None
        return row

    def _scoped_list(
        _self: Any,
        *,
        tenant_id: str,
        readiness: QuantumReadinessStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[CryptoAssessmentRecordModel]:
        rows = [
            r
            for r in stored_records.values()
            if r.tenant_id == tenant_id and (readiness is None or r.readiness == readiness.value)
        ]
        rows.sort(key=lambda r: r.created_at, reverse=True)
        return rows[offset : offset + limit]

    def _scoped_count(
        _self: Any,
        *,
        tenant_id: str,
        readiness: QuantumReadinessStatus | None = None,
    ) -> int:
        return sum(
            1
            for r in stored_records.values()
            if r.tenant_id == tenant_id and (readiness is None or r.readiness == readiness.value)
        )

    from app.modules.crypto_engine.repository import (
        CryptoAlgorithmRepository,
        CryptoAssessmentRepository,
    )

    monkeypatch.setattr(CryptoAlgorithmRepository, "get_by_parameter_set", lambda _s, _p: None)
    monkeypatch.setattr(CryptoAssessmentRepository, "create_assessment", _capture_create)
    monkeypatch.setattr(CryptoAssessmentRepository, "get_by_id", _scoped_get)
    monkeypatch.setattr(CryptoAssessmentRepository, "list_assessments", _scoped_list)
    monkeypatch.setattr(CryptoAssessmentRepository, "count_assessments", _scoped_count)

    mock_db = MagicMock(spec=Session)
    svc = CryptoEngineService()

    req_token = request_id_var.set("req-create-1")
    try:
        created_1 = create_assessment(
            CreateCryptoAssessmentRequest(
                algorithm_name="ML-KEM-768",
                usage_context="key_establishment",
                provider_name="oqs-provider",
                provider_version="0.7.0",
                evidence_metadata={"asset": "gateway-1"},
            ),
            principal=alpha_principal,
            db=mock_db,
            service=svc,
        )
        created_2 = create_assessment(
            CreateCryptoAssessmentRequest(
                algorithm_name="RSA-2048",
                usage_context="tls_certificate",
            ),
            principal=alpha_principal,
            db=mock_db,
            service=svc,
        )
        _ = create_assessment(
            CreateCryptoAssessmentRequest(
                algorithm_name="ML-DSA-65",
                usage_context="digital_signature",
            ),
            principal=beta_principal,
            db=mock_db,
            service=svc,
        )
    finally:
        request_id_var.reset(req_token)

    assert created_1.tenant_id == "tenant-alpha"
    assert created_1.actor_id == "analyst-alpha"
    assert created_1.request_id == "req-create-1"
    assert created_1.result.readiness == QuantumReadinessStatus.QUANTUM_SAFE
    assert mock_db.commit.call_count == 3

    # Same tenant retrieves successfully.
    fetched = get_assessment(
        created_1.assessment_id,
        principal=alpha_principal,
        db=mock_db,
        service=svc,
    )
    assert fetched.assessment_id == created_1.assessment_id

    # Cross-tenant retrieval and missing ID both map to 404.
    app_error_handler = app.exception_handlers[AppError]
    req = Request(scope={"type": "http", "method": "GET", "path": "/", "headers": [], "app": app})
    for missing_id in (created_1.assessment_id, uuid4()):
        with pytest.raises(AppError) as not_found_exc:
            get_assessment(missing_id, principal=beta_principal, db=mock_db, service=svc)
        resp = _invoke_sync_coro(app_error_handler(req, not_found_exc.value))
        assert resp.status_code == 404
        assert json.loads(bytes(resp.body))["error"]["code"] == "NOT_FOUND"

    # Pagination & readiness filtering strictly scoped to caller tenant.
    page1 = list_assessments(
        readiness=None,
        limit=1,
        offset=0,
        principal=alpha_principal,
        db=mock_db,
        service=svc,
    )
    assert page1.total == 2
    assert len(page1.items) == 1
    assert page1.items[0].assessment_id == created_2.assessment_id

    filtered = list_assessments(
        readiness=QuantumReadinessStatus.QUANTUM_SAFE,
        limit=50,
        offset=0,
        principal=alpha_principal,
        db=mock_db,
        service=svc,
    )
    assert filtered.total == 1
    assert filtered.items[0].assessment_id == created_1.assessment_id


def test_policies_create_history_conflict_rollback_and_cross_tenant_rejection(
    monkeypatch: pytest.MonkeyPatch,
    rsa_keypair: tuple[rsa.RSAPrivateKey, dict[str, Any]],
) -> None:
    private_key, public_jwk = rsa_keypair
    app = _make_configured_app(monkeypatch, public_jwk)
    alpha_principal = _authenticate_request(
        app, _mint_token(private_key, tenant_id="tenant-alpha", subject="policy-admin")
    )
    beta_principal = _authenticate_request(
        app, _mint_token(private_key, tenant_id="tenant-beta", subject="beta-user")
    )

    mock_db = MagicMock(spec=Session)
    svc = CryptoEngineService()

    # Happy path policy creation & version history listing.
    now = datetime.now(UTC)
    v1_row = CryptoAssessmentPolicyModel(
        id=uuid4(),
        tenant_id="tenant-alpha",
        policy_name="corp-pqc",
        policy_version="1.0.0",
        is_active=False,
        policy_config=AssessmentPolicy(policy_name="corp-pqc", policy_version="1.0.0").model_dump(
            mode="json"
        ),
        created_by_actor_id="policy-admin",
        created_at=now,
        updated_at=now,
    )
    v2_row = CryptoAssessmentPolicyModel(
        id=uuid4(),
        tenant_id="tenant-alpha",
        policy_name="corp-pqc",
        policy_version="2.0.0",
        is_active=True,
        policy_config=AssessmentPolicy(policy_name="corp-pqc", policy_version="2.0.0").model_dump(
            mode="json"
        ),
        created_by_actor_id="policy-admin",
        created_at=now + timedelta(seconds=1),
        updated_at=now + timedelta(seconds=1),
    )

    from app.modules.crypto_engine.repository import AssessmentPolicyRepository

    def _mock_list_policies(
        _s: Any,
        tenant_id: str,
        *,
        policy_name: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[CryptoAssessmentPolicyModel]:
        rows = [v2_row, v1_row] if tenant_id == "tenant-alpha" else []
        if policy_name is not None:
            rows = [r for r in rows if r.policy_name == policy_name]
        return rows[offset : offset + limit]

    def _mock_count_policies(
        _s: Any,
        tenant_id: str,
        *,
        policy_name: str | None = None,
    ) -> int:
        rows = [v2_row, v1_row] if tenant_id == "tenant-alpha" else []
        if policy_name is not None:
            rows = [r for r in rows if r.policy_name == policy_name]
        return len(rows)

    monkeypatch.setattr(AssessmentPolicyRepository, "list_policy_versions", _mock_list_policies)
    monkeypatch.setattr(AssessmentPolicyRepository, "count_policy_versions", _mock_count_policies)

    def _assign_policy_id(obj: Any) -> None:
        if isinstance(obj, CryptoAssessmentPolicyModel) and obj.id is None:
            obj.id = uuid4()

    mock_db.add.side_effect = _assign_policy_id
    created_policy = create_policy_version(
        CreateAssessmentPolicyRequest(
            policy=AssessmentPolicy(policy_name="corp-pqc", policy_version="2.0.0"),
            activate=True,
        ),
        principal=alpha_principal,
        db=mock_db,
        service=svc,
    )
    assert created_policy.tenant_id == "tenant-alpha"
    assert created_policy.created_by_actor_id == "policy-admin"
    assert created_policy.is_active is True
    mock_db.commit.assert_called_once()

    alpha_policies = list_policy_versions(
        policy_name="corp-pqc",
        limit=50,
        offset=0,
        principal=alpha_principal,
        db=mock_db,
        service=svc,
    )
    assert alpha_policies.total == 2
    assert alpha_policies.limit == 50
    assert alpha_policies.offset == 0
    assert [p.policy_version for p in alpha_policies.items] == ["2.0.0", "1.0.0"]

    page_1 = list_policy_versions(
        policy_name="corp-pqc",
        limit=1,
        offset=0,
        principal=alpha_principal,
        db=mock_db,
        service=svc,
    )
    page_2 = list_policy_versions(
        policy_name="corp-pqc",
        limit=1,
        offset=1,
        principal=alpha_principal,
        db=mock_db,
        service=svc,
    )
    max_bound = list_policy_versions(
        policy_name="corp-pqc",
        limit=200,
        offset=0,
        principal=alpha_principal,
        db=mock_db,
        service=svc,
    )
    assert page_1.total == 2 and [p.policy_version for p in page_1.items] == ["2.0.0"]
    assert page_2.total == 2 and [p.policy_version for p in page_2.items] == ["1.0.0"]
    assert max_bound.limit == 200 and max_bound.total == 2

    beta_policies = list_policy_versions(
        policy_name=None,
        limit=50,
        offset=0,
        principal=beta_principal,
        db=mock_db,
        service=svc,
    )
    assert beta_policies.total == 0
    assert beta_policies.items == []

    # Conflict error rolls back transaction and returns 409.
    conflict_db = MagicMock(spec=Session)
    conflict_db.flush.side_effect = IntegrityError("INSERT", {}, Exception("duplicate key"))
    app_error_handler = app.exception_handlers[AppError]
    req = Request(scope={"type": "http", "method": "POST", "path": "/", "headers": [], "app": app})
    with pytest.raises(AppError) as conflict_exc:
        create_policy_version(
            CreateAssessmentPolicyRequest(
                policy=AssessmentPolicy(policy_name="corp-pqc", policy_version="2.0.0"),
                activate=True,
            ),
            principal=alpha_principal,
            db=conflict_db,
            service=svc,
        )
    conflict_db.rollback.assert_called_once()
    conflict_db.commit.assert_not_called()
    conflict_resp = _invoke_sync_coro(app_error_handler(req, conflict_exc.value))
    assert conflict_resp.status_code == 409
    assert json.loads(bytes(conflict_resp.body))["error"]["code"] == "CONFLICT"

    # Cross-tenant policy_id when creating an assessment returns 404 and rolls back.
    cross_db = MagicMock(spec=Session)
    monkeypatch.setattr(AssessmentPolicyRepository, "get_by_id", lambda _s, _id, *, tenant_id: None)
    with pytest.raises(AppError) as cross_exc:
        create_assessment(
            CreateCryptoAssessmentRequest(
                algorithm_name="ML-KEM-768",
                usage_context="key_establishment",
                policy_id=v2_row.id,
            ),
            principal=beta_principal,
            db=cross_db,
            service=svc,
        )
    cross_db.rollback.assert_called_once()
    cross_resp = _invoke_sync_coro(app_error_handler(req, cross_exc.value))
    assert cross_resp.status_code == 404


def test_sensitive_evidence_redaction_and_invalid_input_validation_and_500_sanitization(
    monkeypatch: pytest.MonkeyPatch,
    rsa_keypair: tuple[rsa.RSAPrivateKey, dict[str, Any]],
) -> None:
    private_key, public_jwk = rsa_keypair
    app = _make_configured_app(monkeypatch, public_jwk)
    principal = _authenticate_request(app, _mint_token(private_key))
    svc = CryptoEngineService()
    app_error_handler = app.exception_handlers[AppError]
    unexpected_handler = app.exception_handlers[Exception]
    validation_handler = app.exception_handlers[RequestValidationError]
    req = Request(scope={"type": "http", "method": "POST", "path": "/", "headers": [], "app": app})

    # Untrusted tenant_id in request payload is forbidden (422).
    with pytest.raises(ValidationError):
        CreateCryptoAssessmentRequest.model_validate(
            {
                "algorithm_name": "ML-KEM-768",
                "usage_context": "key_establishment",
                "tenant_id": "evil-tenant",
            }
        )
    with pytest.raises(ValidationError):
        CreateAssessmentPolicyRequest.model_validate(
            {
                "policy": {"policy_name": "p1", "policy_version": "1.0.0"},
                "tenant_id": "evil-tenant",
            }
        )
    # Misspelled or unknown fields inside AssessmentPolicy fail validation (extra="forbid").
    with pytest.raises(ValidationError):
        CreateAssessmentPolicyRequest.model_validate(
            {
                "policy": {
                    "policy_name": "p1",
                    "policy_version": "1.0.0",
                    "hybrid_severty": "critical",
                },
                "activate": True,
            }
        )

    # Sensitive evidence (PEM, Bearer, URL creds, KV secrets, deep nesting, huge collections)
    # fails with 422 without leaking secret values or causing RecursionError/500.
    from app.modules.crypto_engine.repository import CryptoAlgorithmRepository

    monkeypatch.setattr(CryptoAlgorithmRepository, "get_by_parameter_set", lambda _s, _p: None)
    secret_pem = "-----BEGIN PRIVATE KEY-----\nTOP_SECRET_KEY_MATERIAL\n-----END PRIVATE KEY-----"
    mock_db = MagicMock(spec=Session)
    for bad_evidence, leaked_token in (
        ({"artifact": secret_pem, "api_key": "ak_secret_999"}, "TOP_SECRET_KEY_MATERIAL"),
        ({"note": "Bearer eyJabc.def.ghi"}, "eyJabc.def.ghi"),
        ({"endpoint": "https://svc:super_secret_pw@db.internal:5432"}, "super_secret_pw"),
        ({"details": "password=hunter2_secret"}, "hunter2_secret"),
    ):
        mock_db.reset_mock()
        with pytest.raises(AppError) as sec_exc:
            create_assessment(
                CreateCryptoAssessmentRequest(
                    algorithm_name="ML-KEM-768",
                    usage_context="key_establishment",
                    evidence_metadata=bad_evidence,
                ),
                principal=principal,
                db=mock_db,
                service=svc,
            )
        mock_db.rollback.assert_called_once()
        sec_resp = _invoke_sync_coro(app_error_handler(req, sec_exc.value))
        assert sec_resp.status_code == 422
        assert leaked_token not in bytes(sec_resp.body).decode("utf-8")

    # Deeply nested evidence (> 16) returns controlled 422 rather than RecursionError/500.
    deep_evidence: dict[str, Any] = {}
    cursor = deep_evidence
    for _ in range(20):
        cursor["child"] = {}
        cursor = cursor["child"]
    mock_db.reset_mock()
    with pytest.raises(AppError) as depth_exc:
        create_assessment(
            CreateCryptoAssessmentRequest(
                algorithm_name="ML-KEM-768",
                usage_context="key_establishment",
                evidence_metadata=deep_evidence,
            ),
            principal=principal,
            db=mock_db,
            service=svc,
        )
    mock_db.rollback.assert_called_once()
    assert _invoke_sync_coro(app_error_handler(req, depth_exc.value)).status_code == 422

    # Excessive collection size (> 256 items) returns controlled 422.
    mock_db.reset_mock()
    with pytest.raises(AppError) as size_exc:
        create_assessment(
            CreateCryptoAssessmentRequest(
                algorithm_name="ML-KEM-768",
                usage_context="key_establishment",
                evidence_metadata={"tags": [f"tag-{i}" for i in range(257)]},
            ),
            principal=principal,
            db=mock_db,
            service=svc,
        )
    mock_db.rollback.assert_called_once()
    assert _invoke_sync_coro(app_error_handler(req, size_exc.value)).status_code == 422

    # Whitespace-only policy_name query fails with 422.
    with pytest.raises(AppError) as bad_query_exc:
        list_policy_versions(
            policy_name="   ",
            limit=50,
            offset=0,
            principal=principal,
            db=mock_db,
            service=svc,
        )
    assert _invoke_sync_coro(app_error_handler(req, bad_query_exc.value)).status_code == 422

    # Pagination bounds validated by FastAPI Query schema (limit 1..200, offset >= 0).
    for route_path in ("/api/v1/crypto/assessments", "/api/v1/crypto/policies"):
        list_route = _find_crypto_route(route_path, "GET")
        limit_param = next(p for p in list_route.dependant.query_params if p.name == "limit")
        offset_param = next(p for p in list_route.dependant.query_params if p.name == "offset")
        for invalid_limit in (0, 201):
            _, errs = limit_param.validate(invalid_limit, {}, loc=("query", "limit"))
            assert errs
            err_resp = _invoke_sync_coro(validation_handler(req, RequestValidationError(errs)))
            assert err_resp.status_code == 422
        _, offset_errs = offset_param.validate(-1, {}, loc=("query", "offset"))
        assert offset_errs
        for valid_limit in (1, 200):
            _, ok_errs = limit_param.validate(valid_limit, {}, loc=("query", "limit"))
            assert not ok_errs

    # Unhandled internal errors never leak DB internals.
    internal_resp = _invoke_sync_coro(
        unexpected_handler(req, RuntimeError("psycopg detail: password=leak"))
    )
    assert internal_resp.status_code == 500
    assert "leak" not in bytes(internal_resp.body).decode("utf-8")


def test_list_algorithms_returns_catalog_entries_and_filters(
    monkeypatch: pytest.MonkeyPatch,
    rsa_keypair: tuple[rsa.RSAPrivateKey, dict[str, Any]],
) -> None:
    private_key, public_jwk = rsa_keypair
    app = _make_configured_app(monkeypatch, public_jwk)
    principal = _authenticate_request(app, _mint_token(private_key))
    svc = CryptoEngineService()

    # Empty DB catalog falls back to authoritative ALGORITHM_CATALOG entries.
    empty_db = MagicMock(spec=Session)
    empty_db.scalars.return_value.all.return_value = []
    full_catalog = list_algorithms(
        cryptographic_mode=None,
        primitive_role=None,
        _principal=principal,
        db=empty_db,
        service=svc,
    )
    assert full_catalog.total == len(ALGORITHM_CATALOG)
    assert {item.parameter_set for item in full_catalog.items} == {
        item.parameter_set for item in ALGORITHM_CATALOG
    }

    hybrid_only = list_algorithms(
        cryptographic_mode=CryptographicMode.HYBRID,
        primitive_role=PrimitiveRole.HYBRID_KEY_AGREEMENT,
        _principal=principal,
        db=empty_db,
        service=svc,
    )
    assert hybrid_only.total == 1
    assert hybrid_only.items[0].parameter_set == "X25519MLKEM768"

    # When persisted catalog rows exist in DB, service returns them faithfully.
    persisted_row = CryptoAlgorithmModel(
        algorithm_id="ML-KEM",
        parameter_set="ML-KEM-768",
        standard_reference="NIST FIPS 203",
        primitive_role=PrimitiveRole.KEM.value,
        cryptographic_mode=CryptographicMode.POST_QUANTUM.value,
        standardization_status="standardized",
        security_purpose="Post-quantum KEM",
        oid="2.16.840.1.101.3.4.4.2",
        signature_oids=[],
        aliases=["MLKEM768"],
    )
    seeded_db = MagicMock(spec=Session)
    seeded_db.scalars.return_value.all.return_value = [persisted_row]
    from_db = list_algorithms(
        cryptographic_mode=None,
        primitive_role=None,
        _principal=principal,
        db=seeded_db,
        service=svc,
    )
    assert from_db.total == 1
    assert from_db.items[0].parameter_set == "ML-KEM-768"
