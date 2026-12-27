"""Unit, authorization, tenant-isolation, and security tests for Discovery target API v1."""

from __future__ import annotations

import logging
import uuid
from collections.abc import Coroutine, Generator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any, cast

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from fastapi.security import HTTPAuthorizationCredentials
from jwt.algorithms import RSAAlgorithm
from pydantic import ValidationError
from sqlalchemy import create_engine, event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.api.v1.discovery import (
    get_discovery_target,
    list_discovery_targets,
    register_discovery_target,
    set_discovery_target_authorization,
    update_discovery_target,
)
from app.api.v1.discovery import (
    router as discovery_router,
)
from app.api.v1.router import api_v1_router
from app.api.v1.schemas.discovery import (
    CreateDiscoveryTargetRequest,
    SetTargetAuthorizationRequest,
    UpdateDiscoveryTargetRequest,
)
from app.core.auth import (
    AuthenticatedPrincipal,
    JwtTokenVerifier,
    get_current_principal,
    require_permissions,
)
from app.core.errors import (
    AppError,
    AuthenticationError,
    AuthorizationError,
    ConflictError,
    NotFoundError,
    ValidationDomainError,
    register_exception_handlers,
)
from app.core.logging import request_id_var
from app.db.base import Base
from app.modules.discovery import DiscoveryService, DiscoveryTargetType

_TEST_JWKS_URL = "https://auth.qshield.test/.well-known/jwks.json"
_TEST_ISSUER = "https://auth.qshield.test"
_TEST_AUDIENCE = "qshield-api"
_TEST_KID = "kid-1"


@pytest.fixture
def db_session() -> Generator[Session, None, None]:
    """Create an isolated in-memory SQLite session for discovery_targets."""
    engine = create_engine("sqlite:///:memory:", future=True)

    @event.listens_for(engine, "connect")
    def _set_sqlite_functions(dbapi_connection: Any, _connection_record: Any) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()
        dbapi_connection.create_function(
            "btrim",
            1,
            lambda s: s.strip() if isinstance(s, str) else s,
        )
        dbapi_connection.create_function(
            "char_length",
            1,
            lambda s: len(s) if s is not None else 0,
        )

    Base.metadata.create_all(
        engine,
        tables=[Base.metadata.tables["discovery_targets"], Base.metadata.tables["audit_events"]],
    )
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    session = session_factory()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _invoke_sync_coro[T](coro: Coroutine[Any, Any, T]) -> T:
    """Drive a non-blocking FastAPI handler coroutine without opening a Windows event loop."""
    try:
        coro.send(None)
    except StopIteration as exc:
        return cast(T, exc.value)
    finally:
        coro.close()
    raise AssertionError("Coroutine unexpectedly yielded")


def _make_principal(
    *,
    tenant_id: str = "tenant-alpha",
    subject: str = "user-123",
    permissions: tuple[str, ...] = (
        "discovery:target:read",
        "discovery:target:write",
        "discovery:target:authorize",
    ),
) -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(
        subject=subject,
        tenant_id=tenant_id,
        roles=frozenset({"discovery-admin"}),
        permissions=frozenset(permissions),
        issuer=_TEST_ISSUER,
        expires_at=datetime.now(UTC) + timedelta(minutes=15),
        token_id="jti-discovery-test",
    )


def _make_request(
    *,
    headers: dict[str, str] | None = None,
    token_verifier: Any = None,
) -> Request:
    scope: dict[str, Any] = {
        "type": "http",
        "method": "GET",
        "path": "/api/v1/discovery/targets",
        "headers": [
            (k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()
        ],
        "app": SimpleNamespace(state=SimpleNamespace(token_verifier=token_verifier)),
    }
    return Request(scope)


def _find_route(path: str, method: str) -> APIRoute:
    full_path = f"/discovery{path}" if not path.startswith("/discovery") else path
    for route in discovery_router.routes:
        if (
            isinstance(route, APIRoute)
            and route.path == full_path
            and route.methods is not None
            and method in route.methods
        ):
            return route
    raise AssertionError(f"Route {method} {full_path} not registered on discovery_router")


def _build_signed_jwt(
    private_key: RSAPrivateKey,
    *,
    tenant_id: str,
    permissions: list[str],
    subject: str = "jwt-actor-1",
) -> str:
    now = datetime.now(UTC)
    return jwt.encode(
        {
            "sub": subject,
            "tenant_id": tenant_id,
            "permissions": permissions,
            "iss": _TEST_ISSUER,
            "aud": _TEST_AUDIENCE,
            "iat": int(now.timestamp()),
            "nbf": int((now - timedelta(seconds=10)).timestamp()),
            "exp": int((now + timedelta(minutes=15)).timestamp()),
            "jti": "jti-1",
        },
        private_key,
        algorithm="RS256",
        headers={"kid": _TEST_KID},
    )


class _TrackingSession:
    """Wrap a SQLAlchemy Session to observe rollback behavior and optionally simulate failure."""

    def __init__(self, inner: Session, *, fail_on_commit: bool = False) -> None:
        self._inner = inner
        self._fail_on_commit = fail_on_commit
        self.rollback_calls = 0

    def commit(self) -> None:
        if self._fail_on_commit:
            raise IntegrityError("UPDATE", {}, Exception("simulated commit failure"))
        self._inner.commit()

    def rollback(self) -> None:
        self.rollback_calls += 1
        self._inner.rollback()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


@pytest.mark.unit
@pytest.mark.security
def test_discovery_router_registered_and_openapi_declares_security() -> None:
    app = FastAPI()
    app.include_router(api_v1_router, prefix="/api/v1")
    schema = app.openapi()

    expected_paths = {
        "/api/v1/discovery/targets": {"get", "post"},
        "/api/v1/discovery/targets/{target_id}": {"get", "patch"},
        "/api/v1/discovery/targets/{target_id}/authorization": {"post"},
    }
    for path, methods in expected_paths.items():
        assert path in schema["paths"]
        for method in methods:
            operation = schema["paths"][path][method]
            assert operation["security"], f"Missing security declaration on {method} {path}"
            assert "401" in operation["responses"]
            assert "403" in operation["responses"]


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.parametrize(
    ("path", "method", "required_permission"),
    [
        ("/targets", "POST", "discovery:target:write"),
        ("/targets", "GET", "discovery:target:read"),
        ("/targets/{target_id}", "GET", "discovery:target:read"),
        ("/targets/{target_id}", "PATCH", "discovery:target:write"),
        ("/targets/{target_id}/authorization", "POST", "discovery:target:authorize"),
    ],
)
def test_every_discovery_endpoint_enforces_exact_permission(
    path: str,
    method: str,
    required_permission: str,
) -> None:
    route = _find_route(path, method)
    principal = _make_principal(permissions=(required_permission,))
    wrong_principal = _make_principal(permissions=("crypto:assess:read",))

    matched = False
    for dep in route.dependant.dependencies:
        if dep.call is not None and any(
            sub.call is get_current_principal for sub in dep.dependencies
        ):
            matched = True
            assert dep.call(principal) == principal
            with pytest.raises(AuthorizationError):
                dep.call(wrong_principal)
    assert matched, f"Missing require_permissions dependency on {method} {path}"


@pytest.mark.unit
@pytest.mark.security
def test_auth_fails_closed_ignores_x_tenant_header_and_enforces_rbac(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Unconfigured auth verifier -> 401 fail closed
    request_no_auth = _make_request(token_verifier=None)
    creds = HTTPAuthorizationCredentials(scheme="Bearer", credentials="fake.jwt.token")
    with pytest.raises(AuthenticationError):
        get_current_principal(request_no_auth, creds)

    # Real RS256 verification ignores X-Tenant-ID header
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = RSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    public_jwk["kid"] = _TEST_KID
    public_jwk["use"] = "sig"
    public_jwk["alg"] = "RS256"

    jwk_client = jwt.PyJWKClient(_TEST_JWKS_URL, cache_jwk_set=True, lifespan=300)
    monkeypatch.setattr(jwk_client, "fetch_data", lambda: {"keys": [public_jwk]})

    verifier = JwtTokenVerifier(
        jwks_url=_TEST_JWKS_URL,
        issuer=_TEST_ISSUER,
        audience=_TEST_AUDIENCE,
        jwk_client=jwk_client,
    )
    token = _build_signed_jwt(
        private_key,
        tenant_id="tenant-from-jwt",
        permissions=["discovery:target:read", "discovery:target:write"],
    )
    request_with_spoofed_header = _make_request(
        headers={"X-Tenant-ID": "tenant-spoofed"},
        token_verifier=verifier,
    )
    principal = get_current_principal(
        request_with_spoofed_header,
        HTTPAuthorizationCredentials(scheme="Bearer", credentials=token),
    )
    assert principal.tenant_id == "tenant-from-jwt"
    assert principal.actor_id == "jwt-actor-1"

    # Tampered token rejected without leaking token text
    with pytest.raises(AuthenticationError) as tampered_exc:
        get_current_principal(
            request_with_spoofed_header,
            HTTPAuthorizationCredentials(scheme="Bearer", credentials=f"{token}tamper"),
        )
    assert token not in tampered_exc.value.message

    # RBAC check: write user cannot invoke authorize dependency
    authorize_dep = require_permissions("discovery:target:authorize")
    with pytest.raises(AuthorizationError):
        authorize_dep(principal)

    read_dep = require_permissions("discovery:target:read")
    assert read_dep(principal) == principal


@pytest.mark.unit
def test_register_and_retrieve_discovery_target_with_tenant_isolation(
    db_session: Session,
) -> None:
    service = DiscoveryService()
    principal_a = _make_principal(tenant_id="tenant-a", subject="actor-a")
    principal_b = _make_principal(tenant_id="tenant-b", subject="actor-b")

    created = register_discovery_target(
        payload=CreateDiscoveryTargetRequest(
            name="Core API TLS Config",
            target_type=DiscoveryTargetType.TLS_CONFIG,
            target_identifier="repo://org/core-api/nginx.conf",
            target_metadata={"environment": "staging", "owner_team": "platform"},
        ),
        principal=principal_a,
        db=db_session,
        service=service,
    )

    assert created.tenant_id == "tenant-a"
    assert created.is_authorized is False
    assert created.allow_private_network is False
    assert created.authorized_by_actor_id is None
    assert created.authorized_at is None
    assert created.target_metadata == {"environment": "staging", "owner_team": "platform"}

    fetched = get_discovery_target(
        target_id=created.target_id,
        principal=principal_a,
        db=db_session,
        service=service,
    )
    assert fetched == created

    # Cross-tenant retrieval returns safe NotFoundError
    with pytest.raises(NotFoundError):
        get_discovery_target(
            target_id=created.target_id,
            principal=principal_b,
            db=db_session,
            service=service,
        )

    # Missing UUID returns NotFoundError
    with pytest.raises(NotFoundError):
        get_discovery_target(
            target_id=uuid.uuid4(),
            principal=principal_a,
            db=db_session,
            service=service,
        )

    # Duplicate target for same tenant triggers ConflictError + rollback
    tracked = _TrackingSession(db_session)
    with pytest.raises(ConflictError):
        register_discovery_target(
            payload=CreateDiscoveryTargetRequest(
                name="Duplicate Target",
                target_type=DiscoveryTargetType.TLS_CONFIG,
                target_identifier="repo://org/core-api/nginx.conf",
            ),
            principal=principal_a,
            db=cast(Session, tracked),
            service=service,
        )
    assert tracked.rollback_calls == 1

    # Different tenant can register identical (target_type, target_identifier)
    tenant_b_target = register_discovery_target(
        payload=CreateDiscoveryTargetRequest(
            name="Tenant B Core API TLS Config",
            target_type=DiscoveryTargetType.TLS_CONFIG,
            target_identifier="repo://org/core-api/nginx.conf",
        ),
        principal=principal_b,
        db=db_session,
        service=service,
    )
    assert tenant_b_target.tenant_id == "tenant-b"
    assert tenant_b_target.target_id != created.target_id


@pytest.mark.unit
def test_list_targets_pagination_filters_and_deterministic_ordering(
    db_session: Session,
) -> None:
    service = DiscoveryService()
    principal_a = _make_principal(tenant_id="tenant-a")
    principal_b = _make_principal(tenant_id="tenant-b")

    created_ids: list[uuid.UUID] = []
    for idx in range(5):
        target_type = (
            DiscoveryTargetType.X509_ARTIFACT
            if idx % 2 == 0
            else DiscoveryTargetType.DEPENDENCY_MANIFEST
        )
        created = register_discovery_target(
            payload=CreateDiscoveryTargetRequest(
                name=f"Target {idx}",
                target_type=target_type,
                target_identifier=f"artifact://service-{idx}",
            ),
            principal=principal_a,
            db=db_session,
            service=service,
        )
        created_ids.append(created.target_id)

    # Authorize two targets
    set_discovery_target_authorization(
        target_id=created_ids[0],
        payload=SetTargetAuthorizationRequest(is_authorized=True),
        principal=principal_a,
        db=db_session,
        service=service,
    )
    set_discovery_target_authorization(
        target_id=created_ids[1],
        payload=SetTargetAuthorizationRequest(is_authorized=True),
        principal=principal_a,
        db=db_session,
        service=service,
    )

    # Add noise target in Tenant B
    register_discovery_target(
        payload=CreateDiscoveryTargetRequest(
            name="Tenant B Target",
            target_type=DiscoveryTargetType.X509_ARTIFACT,
            target_identifier="artifact://tenant-b-only",
        ),
        principal=principal_b,
        db=db_session,
        service=service,
    )

    page1 = list_discovery_targets(
        target_type=None,
        is_authorized=None,
        limit=2,
        offset=0,
        principal=principal_a,
        db=db_session,
        service=service,
    )
    page2 = list_discovery_targets(
        target_type=None,
        is_authorized=None,
        limit=2,
        offset=2,
        principal=principal_a,
        db=db_session,
        service=service,
    )
    page3 = list_discovery_targets(
        target_type=None,
        is_authorized=None,
        limit=2,
        offset=4,
        principal=principal_a,
        db=db_session,
        service=service,
    )
    repeat_page1 = list_discovery_targets(
        target_type=None,
        is_authorized=None,
        limit=2,
        offset=0,
        principal=principal_a,
        db=db_session,
        service=service,
    )

    assert page1.total == 5
    assert page1.limit == 2
    assert page1.offset == 0
    assert repeat_page1 == page1

    seen_ids = [item.target_id for item in (*page1.items, *page2.items, *page3.items)]
    assert len(seen_ids) == 5
    assert set(seen_ids) == set(created_ids)

    filtered = list_discovery_targets(
        target_type=DiscoveryTargetType.X509_ARTIFACT,
        is_authorized=True,
        limit=50,
        offset=0,
        principal=principal_a,
        db=db_session,
        service=service,
    )
    assert filtered.total == 1
    assert [item.target_id for item in filtered.items] == [created_ids[0]]

    # Check FastAPI Query parameter bounds on list route (limit 1..200, offset >= 0)
    list_route = _find_route("/targets", "GET")
    query_params = {p.name: p for p in list_route.dependant.query_params}
    for bad_limit in (0, 201):
        _, errs = query_params["limit"].validate(bad_limit, {}, loc=("query", "limit"))
        assert errs
    _, offset_errs = query_params["offset"].validate(-1, {}, loc=("query", "offset"))
    assert offset_errs
    for ok_limit in (1, 200):
        _, ok_errs = query_params["limit"].validate(ok_limit, {}, loc=("query", "limit"))
        assert not ok_errs
    _, ok_offset_errs = query_params["offset"].validate(0, {}, loc=("query", "offset"))
    assert not ok_offset_errs


@pytest.mark.unit
@pytest.mark.security
def test_patch_update_and_mass_assignment_protection(db_session: Session) -> None:
    service = DiscoveryService()
    principal_a = _make_principal(tenant_id="tenant-a", subject="writer-a")
    principal_b = _make_principal(tenant_id="tenant-b", subject="writer-b")

    # Registering tls_endpoint starts unauthorized and never triggers active network scanning
    created = register_discovery_target(
        payload=CreateDiscoveryTargetRequest(
            name="Initial Name",
            target_type=DiscoveryTargetType.TLS_ENDPOINT,
            target_identifier="api.example.com:443",
            target_metadata={"tier": "tier-1"},
        ),
        principal=principal_a,
        db=db_session,
        service=service,
    )

    updated = update_discovery_target(
        target_id=created.target_id,
        payload=UpdateDiscoveryTargetRequest(
            name="Renamed Endpoint",
            target_metadata={"tier": "tier-0", "region": "eu-west-1"},
        ),
        principal=principal_a,
        db=db_session,
        service=service,
    )
    assert updated.name == "Renamed Endpoint"
    assert updated.target_metadata == {"tier": "tier-0", "region": "eu-west-1"}
    assert updated.target_type == DiscoveryTargetType.TLS_ENDPOINT
    assert updated.target_identifier == "api.example.com:443"
    assert updated.is_authorized is False
    assert updated.allow_private_network is False

    # Partial PATCH (name only) preserves existing target_metadata
    renamed_only = update_discovery_target(
        target_id=created.target_id,
        payload=UpdateDiscoveryTargetRequest(name="Renamed Twice"),
        principal=principal_a,
        db=db_session,
        service=service,
    )
    assert renamed_only.name == "Renamed Twice"
    assert renamed_only.target_metadata == {"tier": "tier-0", "region": "eu-west-1"}

    # Cross-tenant PATCH returns 404 without modifying target
    with pytest.raises(NotFoundError):
        update_discovery_target(
            target_id=created.target_id,
            payload=UpdateDiscoveryTargetRequest(name="Hijacked"),
            principal=principal_b,
            db=db_session,
            service=service,
        )
    still_intact = get_discovery_target(
        target_id=created.target_id,
        principal=principal_a,
        db=db_session,
        service=service,
    )
    assert still_intact.name == "Renamed Twice"

    # Mass-assignment rejection on POST
    for forbidden_field in (
        {"tenant_id": "tenant-evil"},
        {"is_authorized": True},
        {"allow_private_network": True},
        {"authorized_by_actor_id": "forged"},
        {"authorized_at": "2026-12-16T00:00:00Z"},
    ):
        with pytest.raises(ValidationError):
            CreateDiscoveryTargetRequest.model_validate(
                {
                    "name": "Target",
                    "target_type": "tls_config",
                    "target_identifier": "nginx.conf",
                    **forbidden_field,
                }
            )

    # Mass-assignment & empty PATCH rejection
    with pytest.raises(ValidationError):
        UpdateDiscoveryTargetRequest.model_validate({})

    for forbidden_patch in (
        {"tenant_id": "tenant-evil"},
        {"target_id": str(uuid.uuid4())},
        {"target_type": "tls_config"},
        {"target_identifier": "other"},
        {"is_authorized": True},
        {"allow_private_network": True},
        {"authorized_by_actor_id": "forged"},
    ):
        with pytest.raises(ValidationError):
            UpdateDiscoveryTargetRequest.model_validate({"name": "Valid", **forbidden_patch})

    with pytest.raises(ValidationError):
        SetTargetAuthorizationRequest.model_validate(
            {"is_authorized": True, "allow_private_network": True}
        )


@pytest.mark.unit
@pytest.mark.security
def test_secret_rejection_and_target_authorization_flow(
    db_session: Session,
    caplog: pytest.LogCaptureFixture,
) -> None:
    service = DiscoveryService()
    principal_a = _make_principal(tenant_id="tenant-a", subject="sec-officer")
    principal_b = _make_principal(tenant_id="tenant-b", subject="other-officer")

    # Invalid / secret / blank input rejection
    for bad_payload in (
        {"name": "   ", "target_type": "tls_config", "target_identifier": "conf-1"},
        {"name": "Bad\nName", "target_type": "tls_config", "target_identifier": "conf-1"},
        {"name": "BadType", "target_type": "invalid_type", "target_identifier": "conf-1"},
        {
            "name": "URL Creds",
            "target_type": "tls_config",
            "target_identifier": "https://user:secretpass@internal.example.com/conf",
        },
        {
            "name": "PEM Note",
            "target_type": "tls_config",
            "target_identifier": "conf-1",
            "target_metadata": {"note": "-----BEGIN PRIVATE KEY-----"},
        },
    ):
        with pytest.raises(ValidationError):
            CreateDiscoveryTargetRequest.model_validate(bad_payload)

    with pytest.raises(ValidationError):
        UpdateDiscoveryTargetRequest.model_validate(
            {"target_metadata": {"auth": "Bearer topsecrettoken12345"}}
        )

    caplog.set_level(logging.INFO, logger="app.api.v1.discovery")
    created = register_discovery_target(
        payload=CreateDiscoveryTargetRequest(
            name="Auth Flow Target",
            target_type=DiscoveryTargetType.X509_ARTIFACT,
            target_identifier="bundle://prod/edge.pem",
            target_metadata={"classification": "internal-note-only"},
        ),
        principal=principal_a,
        db=db_session,
        service=service,
    )
    authorized = set_discovery_target_authorization(
        target_id=created.target_id,
        payload=SetTargetAuthorizationRequest(is_authorized=True),
        principal=principal_a,
        db=db_session,
        service=service,
    )
    assert authorized.is_authorized is True
    assert authorized.authorized_by_actor_id == "sec-officer"
    assert authorized.authorized_at is not None

    revoked = set_discovery_target_authorization(
        target_id=created.target_id,
        payload=SetTargetAuthorizationRequest(is_authorized=False),
        principal=principal_a,
        db=db_session,
        service=service,
    )
    assert revoked.is_authorized is False
    assert revoked.authorized_by_actor_id is None
    assert revoked.authorized_at is None

    # Cross-tenant authorization fails safely
    with pytest.raises(NotFoundError):
        set_discovery_target_authorization(
            target_id=created.target_id,
            payload=SetTargetAuthorizationRequest(is_authorized=True),
            principal=principal_b,
            db=db_session,
            service=service,
        )

    # Audit log messages do not leak target_metadata or target_identifier
    assert "internal-note-only" not in caplog.text
    assert "bundle://prod/edge.pem" not in caplog.text
    assert "discovery_target_registered" in caplog.text
    assert "discovery_target_authorization_updated" in caplog.text


@pytest.mark.unit
@pytest.mark.security
def test_exception_handler_mappings_and_rollback_on_db_failure(
    db_session: Session,
) -> None:
    app = FastAPI()
    register_exception_handlers(app)

    token = request_id_var.set("req-discovery-test")
    req = _make_request()
    try:
        cases: list[tuple[AppError, int, str]] = [
            (AuthenticationError("Authentication required"), 401, "AUTHENTICATION_REQUIRED"),
            (AuthorizationError("Insufficient permissions"), 403, "FORBIDDEN"),
            (NotFoundError("Discovery target was not found."), 404, "NOT_FOUND"),
            (ConflictError("Discovery target already exists."), 409, "CONFLICT"),
            (ValidationDomainError("Invalid target field."), 422, "VALIDATION_ERROR"),
        ]
        app_handler = cast(Any, app.exception_handlers[AppError])
        for exc, expected_status, expected_code in cases:
            resp = _invoke_sync_coro(app_handler(req, exc))
            assert resp.status_code == expected_status
            assert f'"code":"{expected_code}"'.encode() in resp.body

        rve = RequestValidationError(
            [
                {
                    "loc": ("query", "limit"),
                    "msg": "Input should be <= 200",
                    "type": "less_than_equal",
                }
            ]
        )
        rve_handler = cast(Any, app.exception_handlers[RequestValidationError])
        rve_resp = _invoke_sync_coro(rve_handler(req, rve))
        assert rve_resp.status_code == 422

        unexpected_handler = cast(Any, app.exception_handlers[Exception])
        err_resp = _invoke_sync_coro(
            unexpected_handler(req, RuntimeError("internal-secret-db-password=leak"))
        )
        assert err_resp.status_code == 500
        assert "leak" not in bytes(err_resp.body).decode("utf-8")
    finally:
        request_id_var.reset(token)

    # DB failure during PATCH rolls back cleanly
    service = DiscoveryService()
    principal = _make_principal(tenant_id="tenant-rollback")
    created = register_discovery_target(
        payload=CreateDiscoveryTargetRequest(
            name="Rollback Target",
            target_type=DiscoveryTargetType.TLS_CONFIG,
            target_identifier="conf://rollback",
        ),
        principal=principal,
        db=db_session,
        service=service,
    )
    failing_session = _TrackingSession(db_session, fail_on_commit=True)
    with pytest.raises(ConflictError):
        update_discovery_target(
            target_id=created.target_id,
            payload=UpdateDiscoveryTargetRequest(name="Will Rollback"),
            principal=principal,
            db=cast(Session, failing_session),
            service=service,
        )
    assert failing_session.rollback_calls == 1
    persisted = get_discovery_target(
        target_id=created.target_id,
        principal=principal,
        db=db_session,
        service=service,
    )
    assert persisted.name == "Rollback Target"


@pytest.mark.unit
def test_target_metadata_rejects_non_finite_floats_and_oversized_ints_while_allowing_finite(
    db_session: Session,
) -> None:
    from pydantic import ValidationError

    for bad_val in (float("nan"), float("inf"), float("-inf"), 10**5000):
        with pytest.raises(ValidationError):
            CreateDiscoveryTargetRequest(
                name="Bad Target Meta",
                target_type=DiscoveryTargetType.TLS_CONFIG,
                target_identifier="conf://bad-meta",
                target_metadata={"metric": bad_val},
            )
        with pytest.raises(ValidationError):
            UpdateDiscoveryTargetRequest(target_metadata={"metric": bad_val})

    service = DiscoveryService()
    principal = _make_principal(tenant_id="tenant-finite-meta")
    created = register_discovery_target(
        payload=CreateDiscoveryTargetRequest(
            name="Finite Float Target",
            target_type=DiscoveryTargetType.TLS_CONFIG,
            target_identifier="conf://finite-meta",
            target_metadata={"latency_ms": 4.25, "threshold": 0.0},
        ),
        principal=principal,
        db=db_session,
        service=service,
    )
    assert created.target_metadata == {"latency_ms": 4.25, "threshold": 0.0}
    updated = update_discovery_target(
        target_id=created.target_id,
        payload=UpdateDiscoveryTargetRequest(target_metadata={"latency_ms": 2.5}),
        principal=principal,
        db=db_session,
        service=service,
    )
    assert updated.target_metadata == {"latency_ms": 2.5}
