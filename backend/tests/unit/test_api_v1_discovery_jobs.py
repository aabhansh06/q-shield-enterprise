"""Unit, RBAC, tenant-isolation, lifecycle, and security tests for Discovery jobs API v1."""

from __future__ import annotations

import base64
import logging
import socket
import uuid
from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from fastapi.routing import APIRoute
from pydantic import ValidationError
from sqlalchemy import create_engine, event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.api.v1.discovery import (
    get_discovery_job,
    get_discovery_job_results,
    list_discovery_jobs,
    register_discovery_target,
    set_discovery_target_authorization,
    submit_offline_discovery_job,
)
from app.api.v1.discovery import (
    router as discovery_router,
)
from app.api.v1.router import api_v1_router
from app.api.v1.schemas.discovery import (
    CreateDiscoveryTargetRequest,
    SetTargetAuthorizationRequest,
    SubmitOfflineDiscoveryJobRequest,
)
from app.core.auth import AuthenticatedPrincipal, get_current_principal
from app.core.errors import (
    AuthorizationError,
    ConflictError,
    NotFoundError,
    ValidationDomainError,
)
from app.core.logging import request_id_var
from app.db.base import Base
from app.domain.types import CryptographicMode
from app.modules.discovery import (
    CryptoAssetType,
    DiscoveryJobStatus,
    DiscoveryService,
    DiscoveryTargetType,
    DiscoveryTriggerType,
)
from app.modules.discovery.models import DiscoveryJobModel

_DISCOVERY_TABLES = (
    "discovery_targets",
    "discovery_jobs",
    "cbom_snapshots",
    "crypto_assets",
    "audit_events",
)


@pytest.fixture
def db_session() -> Generator[Session, None, None]:
    """Create an isolated in-memory SQLite database for all Discovery persistence tables."""
    engine = create_engine("sqlite:///:memory:", future=True)

    @event.listens_for(engine, "connect")
    def _set_sqlite_functions(dbapi_connection: Any, _connection_record: Any) -> None:
        # Disable pysqlite implicit transaction handling so SAVEPOINTs roll back cleanly
        # with an outer BEGIN managed by SQLAlchemy.
        dbapi_connection.isolation_level = None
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

    @event.listens_for(engine, "begin")
    def _do_sqlite_begin(conn: Any) -> None:
        conn.exec_driver_sql("BEGIN")

    Base.metadata.create_all(
        engine,
        tables=[Base.metadata.tables[name] for name in _DISCOVERY_TABLES],
    )
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    session = session_factory()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _make_principal(
    *,
    tenant_id: str = "tenant-alpha",
    subject: str = "sec-operator",
    permissions: tuple[str, ...] = (
        "discovery:target:read",
        "discovery:target:write",
        "discovery:target:authorize",
        "discovery:job:write",
        "discovery:job:read",
        "discovery:result:read",
    ),
) -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(
        subject=subject,
        tenant_id=tenant_id,
        roles=frozenset({"security-operator"}),
        permissions=frozenset(permissions),
        issuer="https://auth.qshield.test",
        expires_at=datetime.now(UTC) + timedelta(minutes=15),
        token_id="jti-jobs-test",
    )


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


def _create_authorized_target(
    db_session: Session,
    service: DiscoveryService,
    principal: AuthenticatedPrincipal,
    *,
    target_type: DiscoveryTargetType,
    identifier: str,
    authorize: bool = True,
) -> uuid.UUID:
    created = register_discovery_target(
        payload=CreateDiscoveryTargetRequest(
            name=f"Target {identifier}",
            target_type=target_type,
            target_identifier=identifier,
        ),
        principal=principal,
        db=db_session,
        service=service,
    )
    if authorize:
        set_discovery_target_authorization(
            target_id=created.target_id,
            payload=SetTargetAuthorizationRequest(is_authorized=True),
            principal=principal,
            db=db_session,
            service=service,
        )
    return created.target_id


def _sample_x509_der_and_pem() -> tuple[bytes, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api.qshield.test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .sign(private_key=key, algorithm=hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.DER),
        cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
    )


class _TrackingSession:
    """Wrap a SQLAlchemy Session to observe rollback behavior and simulate commit failures."""

    def __init__(self, inner: Session, *, fail_on_commit: bool = False) -> None:
        self._inner = inner
        self._fail_on_commit = fail_on_commit
        self.rollback_calls = 0

    def commit(self) -> None:
        if self._fail_on_commit:
            raise IntegrityError("INSERT", {}, Exception("simulated commit conflict"))
        self._inner.commit()

    def rollback(self) -> None:
        self.rollback_calls += 1
        self._inner.rollback()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


@pytest.mark.unit
@pytest.mark.security
def test_discovery_job_routes_registered_with_openapi_security_and_separate_rbac() -> None:
    app = FastAPI()
    app.include_router(api_v1_router, prefix="/api/v1")
    schema = app.openapi()

    expected = {
        "/api/v1/discovery/targets/{target_id}/jobs": {"post"},
        "/api/v1/discovery/jobs": {"get"},
        "/api/v1/discovery/jobs/{job_id}": {"get"},
        "/api/v1/discovery/jobs/{job_id}/results": {"get"},
    }
    for path, methods in expected.items():
        assert path in schema["paths"]
        for method in methods:
            op = schema["paths"][path][method]
            assert op["security"]
            assert "401" in op["responses"]
            assert "403" in op["responses"]


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.parametrize(
    ("path", "method", "required_permission", "denied_permissions"),
    [
        (
            "/targets/{target_id}/jobs",
            "POST",
            "discovery:job:write",
            ("discovery:job:read", "discovery:result:read", "discovery:target:write"),
        ),
        (
            "/jobs",
            "GET",
            "discovery:job:read",
            ("discovery:job:write", "discovery:result:read"),
        ),
        (
            "/jobs/{job_id}",
            "GET",
            "discovery:job:read",
            ("discovery:job:write", "discovery:result:read"),
        ),
        (
            "/jobs/{job_id}/results",
            "GET",
            "discovery:result:read",
            ("discovery:job:write", "discovery:job:read"),
        ),
    ],
)
def test_job_endpoints_enforce_separate_rbac_permissions(
    path: str,
    method: str,
    required_permission: str,
    denied_permissions: tuple[str, ...],
) -> None:
    route = _find_route(path, method)
    allowed_principal = _make_principal(permissions=(required_permission,))
    denied_principal = _make_principal(permissions=denied_permissions)

    matched = False
    for dep in route.dependant.dependencies:
        if dep.call is not None and any(
            sub.call is get_current_principal for sub in dep.dependencies
        ):
            matched = True
            assert dep.call(allowed_principal) == allowed_principal
            with pytest.raises(AuthorizationError):
                dep.call(denied_principal)
    assert matched, f"Missing permission dependency on {method} {path}"


@pytest.mark.unit
@pytest.mark.security
def test_authorized_offline_execution_and_unauthorized_target_rejection(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    # Prove zero network connections can occur during offline job submission.
    def _forbid_network(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("Network access is forbidden during offline discovery!")

    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    monkeypatch.setattr(socket, "getaddrinfo", _forbid_network)

    service = DiscoveryService()
    principal = _make_principal(tenant_id="tenant-a", subject="analyst-1")

    unauth_target = _create_authorized_target(
        db_session,
        service,
        principal,
        target_type=DiscoveryTargetType.TLS_CONFIG,
        identifier="gateway/unauth.conf",
        authorize=False,
    )
    with pytest.raises(AuthorizationError):
        submit_offline_discovery_job(
            target_id=unauth_target,
            payload=SubmitOfflineDiscoveryJobRequest(
                source_kind=DiscoveryTargetType.TLS_CONFIG,
                source_location="gateway/unauth.conf",
                payload="ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;\n",
            ),
            principal=principal,
            db=db_session,
            service=service,
        )
    assert (
        service.count_jobs(tenant_id="tenant-a", target_id=unauth_target, session=db_session) == 0
    )

    auth_target = _create_authorized_target(
        db_session,
        service,
        principal,
        target_type=DiscoveryTargetType.TLS_CONFIG,
        identifier="gateway/prod-nginx.conf",
        authorize=True,
    )
    caplog.set_level(logging.INFO, logger="app.api.v1.discovery")
    result = submit_offline_discovery_job(
        target_id=auth_target,
        payload=SubmitOfflineDiscoveryJobRequest(
            source_kind=DiscoveryTargetType.TLS_CONFIG,
            source_location="gateway/prod-nginx.conf",
            payload="ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;\n",
            trigger_type=DiscoveryTriggerType.MANUAL,
        ),
        principal=principal,
        db=db_session,
        service=service,
    )

    assert result.job.tenant_id == "tenant-a"
    assert result.job.target_id == auth_target
    assert result.job.status == DiscoveryJobStatus.COMPLETED
    assert result.job.requested_by_actor_id == "analyst-1"
    assert result.job.started_at is not None
    assert result.job.completed_at is not None
    assert result.snapshot.snapshot_version == 1
    assert result.snapshot.asset_count == 2
    assert result.snapshot.cbom_document["specVersion"] == "1.6"

    # Base64-encoded X.509 DER certificate submission also works safely offline.
    der_bytes, _pem_text = _sample_x509_der_and_pem()
    x509_target = _create_authorized_target(
        db_session,
        service,
        principal,
        target_type=DiscoveryTargetType.X509_ARTIFACT,
        identifier="certs/api.der",
        authorize=True,
    )
    der_result = submit_offline_discovery_job(
        target_id=x509_target,
        payload=SubmitOfflineDiscoveryJobRequest(
            source_kind=DiscoveryTargetType.X509_ARTIFACT,
            source_location="certs/api.der",
            payload=base64.b64encode(der_bytes).decode("ascii"),
            payload_encoding="base64",
        ),
        principal=principal,
        db=db_session,
        service=service,
    )
    assert der_result.job.status == DiscoveryJobStatus.COMPLETED
    assert der_result.snapshot.asset_count >= 2

    # Logs must not leak raw configuration payload content
    assert "ssl_ecdh_curve" not in caplog.text
    assert "discovery_offline_job_completed" in caplog.text


@pytest.mark.unit
@pytest.mark.security
def test_cross_tenant_isolation_for_jobs_and_results(db_session: Session) -> None:
    service = DiscoveryService()
    principal_a = _make_principal(tenant_id="tenant-alpha", subject="op-a")
    principal_b = _make_principal(tenant_id="tenant-beta", subject="op-b")

    target_a = _create_authorized_target(
        db_session,
        service,
        principal_a,
        target_type=DiscoveryTargetType.DEPENDENCY_MANIFEST,
        identifier="backend/requirements.txt",
        authorize=True,
    )

    # Tenant B cannot submit a job on Tenant A's target
    with pytest.raises(NotFoundError):
        submit_offline_discovery_job(
            target_id=target_a,
            payload=SubmitOfflineDiscoveryJobRequest(
                source_kind=DiscoveryTargetType.DEPENDENCY_MANIFEST,
                source_location="requirements.txt",
                payload="cryptography==44.0.0\n",
            ),
            principal=principal_b,
            db=db_session,
            service=service,
        )

    completed = submit_offline_discovery_job(
        target_id=target_a,
        payload=SubmitOfflineDiscoveryJobRequest(
            source_kind=DiscoveryTargetType.DEPENDENCY_MANIFEST,
            source_location="requirements.txt",
            payload="cryptography==44.0.0\n",
        ),
        principal=principal_a,
        db=db_session,
        service=service,
    )
    job_id = completed.job.job_id

    # Tenant A sees its job and results; Tenant B receives 404 NotFoundError / empty list
    assert (
        get_discovery_job(
            job_id=job_id, principal=principal_a, db=db_session, service=service
        ).job_id
        == job_id
    )
    with pytest.raises(NotFoundError):
        get_discovery_job(job_id=job_id, principal=principal_b, db=db_session, service=service)
    with pytest.raises(NotFoundError):
        get_discovery_job_results(
            job_id=job_id,
            asset_type=None,
            readiness=None,
            severity=None,
            cryptographic_mode=None,
            include_cbom=True,
            limit=50,
            offset=0,
            principal=principal_b,
            db=db_session,
            service=service,
        )

    tenant_b_jobs = list_discovery_jobs(
        target_id=None,
        status_filter=None,
        limit=50,
        offset=0,
        principal=principal_b,
        db=db_session,
        service=service,
    )
    assert tenant_b_jobs.total == 0
    assert tenant_b_jobs.items == []


@pytest.mark.unit
def test_list_jobs_and_paginated_job_results_filtering(db_session: Session) -> None:
    service = DiscoveryService()
    principal = _make_principal(tenant_id="tenant-pag")

    target_id = _create_authorized_target(
        db_session,
        service,
        principal,
        target_type=DiscoveryTargetType.TLS_CONFIG,
        identifier="edge/tls.conf",
        authorize=True,
    )

    jobs: list[uuid.UUID] = []
    for idx in range(3):
        res = submit_offline_discovery_job(
            target_id=target_id,
            payload=SubmitOfflineDiscoveryJobRequest(
                source_kind=DiscoveryTargetType.TLS_CONFIG,
                source_location=f"edge/tls-{idx}.conf",
                payload=(
                    "ssl_protocols TLSv1.2 TLSv1.3;\n"
                    "ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384;\n"
                    "ssl_ecdh_curve X25519MLKEM768;\n"
                ),
            ),
            principal=principal,
            db=db_session,
            service=service,
        )
        jobs.append(res.job.job_id)

    page1 = list_discovery_jobs(
        target_id=target_id,
        status_filter=DiscoveryJobStatus.COMPLETED,
        limit=2,
        offset=0,
        principal=principal,
        db=db_session,
        service=service,
    )
    page2 = list_discovery_jobs(
        target_id=target_id,
        status_filter=DiscoveryJobStatus.COMPLETED,
        limit=2,
        offset=2,
        principal=principal,
        db=db_session,
        service=service,
    )
    assert page1.total == 3
    assert len(page1.items) == 2
    assert len(page2.items) == 1
    assert {item.job_id for item in (*page1.items, *page2.items)} == set(jobs)

    # Paginated results retrieval with and without embedded CBOM
    latest_job_id = jobs[-1]
    full_res = get_discovery_job_results(
        job_id=latest_job_id,
        asset_type=None,
        readiness=None,
        severity=None,
        cryptographic_mode=None,
        include_cbom=True,
        limit=2,
        offset=0,
        principal=principal,
        db=db_session,
        service=service,
    )
    assert full_res.cbom_document is not None
    assert full_res.cbom_document["specVersion"] == "1.6"
    assert full_res.total_assets == full_res.asset_count
    assert len(full_res.assets) == 2

    next_slice = get_discovery_job_results(
        job_id=latest_job_id,
        asset_type=None,
        readiness=None,
        severity=None,
        cryptographic_mode=None,
        include_cbom=False,
        limit=2,
        offset=2,
        principal=principal,
        db=db_session,
        service=service,
    )
    last_slice = get_discovery_job_results(
        job_id=latest_job_id,
        asset_type=None,
        readiness=None,
        severity=None,
        cryptographic_mode=None,
        include_cbom=False,
        limit=2,
        offset=4,
        principal=principal,
        db=db_session,
        service=service,
    )
    assert next_slice.cbom_document is None
    seen_asset_ids = [
        a.asset_id for a in (*full_res.assets, *next_slice.assets, *last_slice.assets)
    ]
    assert len(seen_asset_ids) == len(set(seen_asset_ids)) == full_res.asset_count

    hybrid_filtered = get_discovery_job_results(
        job_id=latest_job_id,
        asset_type=CryptoAssetType.ALGORITHM,
        readiness=None,
        severity=None,
        cryptographic_mode=CryptographicMode.HYBRID,
        include_cbom=False,
        limit=50,
        offset=0,
        principal=principal,
        db=db_session,
        service=service,
    )
    assert hybrid_filtered.total_assets == 1
    assert hybrid_filtered.assets[0].normalized_algorithm == "X25519MLKEM768"

    # Query pagination bounds check on GET /jobs and GET /jobs/{job_id}/results
    for route_path in ("/jobs", "/jobs/{job_id}/results"):
        route = _find_route(route_path, "GET")
        qparams = {p.name: p for p in route.dependant.query_params}
        _, errs_zero = qparams["limit"].validate(0, {}, loc=("query", "limit"))
        _, errs_over = qparams["limit"].validate(201, {}, loc=("query", "limit"))
        _, errs_offset = qparams["offset"].validate(-1, {}, loc=("query", "offset"))
        assert errs_zero and errs_over and errs_offset


@pytest.mark.unit
@pytest.mark.security
def test_invalid_oversized_private_key_and_failed_job_handling(db_session: Session) -> None:
    service = DiscoveryService()
    principal = _make_principal(tenant_id="tenant-sec")
    x509_target = _create_authorized_target(
        db_session,
        service,
        principal,
        target_type=DiscoveryTargetType.X509_ARTIFACT,
        identifier="certs/sec.pem",
        authorize=True,
    )

    # TLS_ENDPOINT rejected at request schema level
    with pytest.raises(ValidationError):
        SubmitOfflineDiscoveryJobRequest.model_validate(
            {
                "source_kind": "tls_endpoint",
                "source_location": "https://prod.example.com",
                "payload": "{}",
            }
        )

    # Oversized text (> 5 MiB) rejected at schema level
    with pytest.raises(ValidationError):
        SubmitOfflineDiscoveryJobRequest.model_validate(
            {
                "source_kind": "cbom_import",
                "source_location": "huge.cbom.json",
                "payload": "x" * ((5 * 1024 * 1024) + 1),
            }
        )

    # Untrusted mass assignment fields rejected
    for extra in (
        {"tenant_id": "tenant-evil"},
        {"status": "completed"},
        {"assessment_policy_id": str(uuid.uuid4())},
    ):
        with pytest.raises(ValidationError):
            SubmitOfflineDiscoveryJobRequest.model_validate(
                {
                    "source_kind": "tls_config",
                    "source_location": "nginx.conf",
                    "payload": "ssl_protocols TLSv1.3;",
                    **extra,
                }
            )

    # Malformed base64 & private key PEM rejected with safe ValidationDomainError (no echo)
    with pytest.raises(ValidationDomainError):
        submit_offline_discovery_job(
            target_id=x509_target,
            payload=SubmitOfflineDiscoveryJobRequest(
                source_kind=DiscoveryTargetType.X509_ARTIFACT,
                source_location="certs/bad.der",
                payload="!!!not-base64!!!",
                payload_encoding="base64",
            ),
            principal=principal,
            db=db_session,
            service=service,
        )

    with pytest.raises(ValidationDomainError) as pem_exc:
        submit_offline_discovery_job(
            target_id=x509_target,
            payload=SubmitOfflineDiscoveryJobRequest(
                source_kind=DiscoveryTargetType.X509_ARTIFACT,
                source_location="certs/secret.pem",
                payload="-----BEGIN PRIVATE KEY-----\nTOPSECRET_DATA_12345",
            ),
            principal=principal,
            db=db_session,
            service=service,
        )
    assert "TOPSECRET_DATA_12345" not in pem_exc.value.message

    # Mismatched target_type vs source_kind rejected
    with pytest.raises(ValidationDomainError):
        submit_offline_discovery_job(
            target_id=x509_target,
            payload=SubmitOfflineDiscoveryJobRequest(
                source_kind=DiscoveryTargetType.TLS_CONFIG,
                source_location="nginx.conf",
                payload="ssl_protocols TLSv1.3;",
            ),
            principal=principal,
            db=db_session,
            service=service,
        )
    assert service.count_jobs(tenant_id="tenant-sec", session=db_session) == 0

    # A persisted FAILED job reports FAILED status and cannot serve results
    failed_job = DiscoveryJobModel(
        tenant_id="tenant-sec",
        target_id=x509_target,
        status=DiscoveryJobStatus.FAILED.value,
        trigger_type=DiscoveryTriggerType.MANUAL.value,
        requested_by_actor_id="sec-operator",
        request_id="req-failed-1",
        started_at=datetime.now(UTC),
        completed_at=datetime.now(UTC),
        error_summary="Adapter validation failed safely.",
        summary_counts={"total_assets": 0},
    )
    db_session.add(failed_job)
    db_session.commit()

    fetched_failed = get_discovery_job(
        job_id=failed_job.id,
        principal=principal,
        db=db_session,
        service=service,
    )
    assert fetched_failed.status == DiscoveryJobStatus.FAILED
    assert fetched_failed.error_summary == "Adapter validation failed safely."

    with pytest.raises(ConflictError):
        get_discovery_job_results(
            job_id=failed_job.id,
            asset_type=None,
            readiness=None,
            severity=None,
            cryptographic_mode=None,
            include_cbom=True,
            limit=50,
            offset=0,
            principal=principal,
            db=db_session,
            service=service,
        )


@pytest.mark.unit
@pytest.mark.security
def test_duplicate_job_submission_and_commit_failure_rollback(db_session: Session) -> None:
    service = DiscoveryService()
    principal_a = _make_principal(tenant_id="tenant-dup-a")
    principal_b = _make_principal(tenant_id="tenant-dup-b")

    target_a = _create_authorized_target(
        db_session,
        service,
        principal_a,
        target_type=DiscoveryTargetType.TLS_CONFIG,
        identifier="dup-a/nginx.conf",
        authorize=True,
    )
    target_b = _create_authorized_target(
        db_session,
        service,
        principal_b,
        target_type=DiscoveryTargetType.TLS_CONFIG,
        identifier="dup-b/nginx.conf",
        authorize=True,
    )

    # First submission with explicit request_id succeeds
    first = submit_offline_discovery_job(
        target_id=target_a,
        payload=SubmitOfflineDiscoveryJobRequest(
            source_kind=DiscoveryTargetType.TLS_CONFIG,
            source_location="dup-a/nginx.conf",
            payload="ssl_protocols TLSv1.3;",
            request_id="idem-key-1",
        ),
        principal=principal_a,
        db=db_session,
        service=service,
    )
    assert first.job.request_id == "idem-key-1"

    # Replaying identical request_id (body or context var) raises ConflictError (409)
    with pytest.raises(ConflictError):
        submit_offline_discovery_job(
            target_id=target_a,
            payload=SubmitOfflineDiscoveryJobRequest(
                source_kind=DiscoveryTargetType.TLS_CONFIG,
                source_location="dup-a/nginx.conf",
                payload="ssl_protocols TLSv1.3;",
                request_id="idem-key-1",
            ),
            principal=principal_a,
            db=db_session,
            service=service,
        )

    tok = request_id_var.set("idem-key-1")
    try:
        with pytest.raises(ConflictError):
            submit_offline_discovery_job(
                target_id=target_a,
                payload=SubmitOfflineDiscoveryJobRequest(
                    source_kind=DiscoveryTargetType.TLS_CONFIG,
                    source_location="dup-a/nginx.conf",
                    payload="ssl_protocols TLSv1.3;",
                ),
                principal=principal_a,
                db=db_session,
                service=service,
            )
    finally:
        request_id_var.reset(tok)

    # Same request_id in another tenant succeeds
    other_tenant_job = submit_offline_discovery_job(
        target_id=target_b,
        payload=SubmitOfflineDiscoveryJobRequest(
            source_kind=DiscoveryTargetType.TLS_CONFIG,
            source_location="dup-b/nginx.conf",
            payload="ssl_protocols TLSv1.3;",
            request_id="idem-key-1",
        ),
        principal=principal_b,
        db=db_session,
        service=service,
    )
    assert other_tenant_job.job.tenant_id == "tenant-dup-b"

    # Active RUNNING job on same target blocks concurrent submission
    running_job = DiscoveryJobModel(
        tenant_id="tenant-dup-a",
        target_id=target_a,
        status=DiscoveryJobStatus.RUNNING.value,
        trigger_type=DiscoveryTriggerType.MANUAL.value,
        requested_by_actor_id="sec-operator",
        request_id="req-running-1",
        started_at=datetime.now(UTC),
        summary_counts={},
    )
    db_session.add(running_job)
    db_session.commit()

    with pytest.raises(ConflictError):
        submit_offline_discovery_job(
            target_id=target_a,
            payload=SubmitOfflineDiscoveryJobRequest(
                source_kind=DiscoveryTargetType.TLS_CONFIG,
                source_location="dup-a/nginx.conf",
                payload="ssl_protocols TLSv1.3;",
                request_id="idem-key-2",
            ),
            principal=principal_a,
            db=db_session,
            service=service,
        )

    # DB commit failure rolls back completely so failed submission never leaves COMPLETED job
    db_session.delete(running_job)
    db_session.commit()
    before_count = service.count_jobs(tenant_id="tenant-dup-a", session=db_session)
    failing_session = _TrackingSession(db_session, fail_on_commit=True)
    with pytest.raises(ConflictError):
        submit_offline_discovery_job(
            target_id=target_a,
            payload=SubmitOfflineDiscoveryJobRequest(
                source_kind=DiscoveryTargetType.TLS_CONFIG,
                source_location="dup-a/nginx.conf",
                payload="ssl_protocols TLSv1.3;",
                request_id="idem-rollback",
            ),
            principal=principal_a,
            db=cast(Session, failing_session),
            service=service,
        )
    assert failing_session.rollback_calls == 1
    assert service.count_jobs(tenant_id="tenant-dup-a", session=db_session) == before_count


@pytest.mark.unit
@pytest.mark.security
def test_request_id_target_scoping_monotonic_versions_and_lock_order(
    db_session: Session,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.modules.discovery import (
        CbomSnapshotRepository,
        DiscoveryJobRepository,
        DiscoveryTargetRepository,
    )
    from app.modules.discovery.models import CbomSnapshotModel

    service = DiscoveryService()
    principal_a = _make_principal(tenant_id="tenant-scope-a")
    target_a1 = _create_authorized_target(
        db_session,
        service,
        principal_a,
        target_type=DiscoveryTargetType.TLS_CONFIG,
        identifier="scope-a1/nginx.conf",
        authorize=True,
    )
    target_a2 = _create_authorized_target(
        db_session,
        service,
        principal_a,
        target_type=DiscoveryTargetType.TLS_CONFIG,
        identifier="scope-a2/nginx.conf",
        authorize=True,
    )

    # Same explicit request_id on DIFFERENT targets within the SAME tenant succeeds
    res_1 = submit_offline_discovery_job(
        target_id=target_a1,
        payload=SubmitOfflineDiscoveryJobRequest(
            source_kind=DiscoveryTargetType.TLS_CONFIG,
            source_location="scope-a1/nginx.conf",
            payload="ssl_protocols TLSv1.3;",
            request_id="shared-idem-key",
        ),
        principal=principal_a,
        db=db_session,
        service=service,
    )
    res_2 = submit_offline_discovery_job(
        target_id=target_a2,
        payload=SubmitOfflineDiscoveryJobRequest(
            source_kind=DiscoveryTargetType.TLS_CONFIG,
            source_location="scope-a2/nginx.conf",
            payload="ssl_protocols TLSv1.3;",
            request_id="shared-idem-key",
        ),
        principal=principal_a,
        db=db_session,
        service=service,
    )
    assert res_1.snapshot.snapshot_version == 1
    assert res_2.snapshot.snapshot_version == 1

    # Sequential omitted request_id submissions advance snapshot_version monotonically
    res_3 = submit_offline_discovery_job(
        target_id=target_a1,
        payload=SubmitOfflineDiscoveryJobRequest(
            source_kind=DiscoveryTargetType.TLS_CONFIG,
            source_location="scope-a1/nginx.conf",
            payload="ssl_protocols TLSv1.3;",
        ),
        principal=principal_a,
        db=db_session,
        service=service,
    )
    res_4 = submit_offline_discovery_job(
        target_id=target_a1,
        payload=SubmitOfflineDiscoveryJobRequest(
            source_kind=DiscoveryTargetType.TLS_CONFIG,
            source_location="scope-a1/nginx.conf",
            payload="ssl_protocols TLSv1.2 TLSv1.3;",
        ),
        principal=principal_a,
        db=db_session,
        service=service,
    )
    assert res_3.snapshot.snapshot_version == 2
    assert res_4.snapshot.snapshot_version == 3

    # Verify target row lock executes BEFORE active-job, request_id, and version reads
    call_order: list[str] = []
    orig_for_update = DiscoveryTargetRepository.get_by_id_for_update
    orig_active = DiscoveryJobRepository.count_active_jobs
    orig_req_count = DiscoveryJobRepository.count_by_request_id
    orig_max_ver = CbomSnapshotRepository.get_max_snapshot_version

    def _rec_for_update(
        self: DiscoveryTargetRepository, target_id: uuid.UUID, *, tenant_id: str
    ) -> Any:
        call_order.append("lock_target")
        return orig_for_update(self, target_id, tenant_id=tenant_id)

    def _rec_active(self: DiscoveryJobRepository, *, tenant_id: str, target_id: uuid.UUID) -> int:
        call_order.append("check_active_jobs")
        return orig_active(self, tenant_id=tenant_id, target_id=target_id)

    def _rec_req(
        self: DiscoveryJobRepository, *, tenant_id: str, target_id: uuid.UUID, request_id: str
    ) -> int:
        call_order.append("check_request_id")
        return orig_req_count(self, tenant_id=tenant_id, target_id=target_id, request_id=request_id)

    def _rec_ver(self: CbomSnapshotRepository, *, tenant_id: str, target_id: uuid.UUID) -> int:
        call_order.append("read_max_version")
        return orig_max_ver(self, tenant_id=tenant_id, target_id=target_id)

    monkeypatch.setattr(DiscoveryTargetRepository, "get_by_id_for_update", _rec_for_update)
    monkeypatch.setattr(DiscoveryJobRepository, "count_active_jobs", _rec_active)
    monkeypatch.setattr(DiscoveryJobRepository, "count_by_request_id", _rec_req)
    monkeypatch.setattr(CbomSnapshotRepository, "get_max_snapshot_version", _rec_ver)

    submit_offline_discovery_job(
        target_id=target_a1,
        payload=SubmitOfflineDiscoveryJobRequest(
            source_kind=DiscoveryTargetType.TLS_CONFIG,
            source_location="scope-a1/nginx.conf",
            payload="ssl_protocols TLSv1.3;",
            request_id="ordered-lock-key",
        ),
        principal=principal_a,
        db=db_session,
        service=service,
    )
    assert call_order == [
        "lock_target",
        "check_active_jobs",
        "check_request_id",
        "read_max_version",
    ]

    # Bypassing service hits repository IntegrityError -> safe ConflictError without SQL leak
    job_repo = DiscoveryJobRepository(db_session)
    snapshot_repo = CbomSnapshotRepository(db_session)
    with pytest.raises(ConflictError) as exc_dup_req:
        job_repo.create_job(
            DiscoveryJobModel(
                tenant_id="tenant-scope-a",
                target_id=target_a1,
                status=DiscoveryJobStatus.COMPLETED.value,
                trigger_type=DiscoveryTriggerType.MANUAL.value,
                requested_by_actor_id="sec-operator",
                request_id="shared-idem-key",
                started_at=datetime.now(UTC),
                completed_at=datetime.now(UTC),
                summary_counts={},
            )
        )
    assert "uq_discovery_jobs" not in str(exc_dup_req.value)
    assert "SQL" not in str(exc_dup_req.value)
    db_session.rollback()

    # Duplicate active job on same target raises ConflictError via partial unique index
    first_active = job_repo.create_job(
        DiscoveryJobModel(
            tenant_id="tenant-scope-a",
            target_id=target_a1,
            status=DiscoveryJobStatus.PENDING.value,
            trigger_type=DiscoveryTriggerType.MANUAL.value,
            requested_by_actor_id="sec-operator",
            request_id="active-job-1",
            summary_counts={},
        )
    )
    with pytest.raises(ConflictError) as exc_dup_active:
        job_repo.create_job(
            DiscoveryJobModel(
                tenant_id="tenant-scope-a",
                target_id=target_a1,
                status=DiscoveryJobStatus.RUNNING.value,
                trigger_type=DiscoveryTriggerType.MANUAL.value,
                requested_by_actor_id="sec-operator",
                request_id="active-job-2",
                summary_counts={},
            )
        )
    assert "uq_discovery_jobs_active_tenant_target" not in str(exc_dup_active.value)
    db_session.rollback()
    assert first_active.request_id == "active-job-1"

    # Duplicate snapshot_version on same (tenant_id, target_id) raises ConflictError cleanly
    dup_job = job_repo.create_job(
        DiscoveryJobModel(
            tenant_id="tenant-scope-a",
            target_id=target_a1,
            status=DiscoveryJobStatus.COMPLETED.value,
            trigger_type=DiscoveryTriggerType.MANUAL.value,
            requested_by_actor_id="sec-operator",
            request_id="dup-ver-job",
            started_at=datetime.now(UTC),
            completed_at=datetime.now(UTC),
            summary_counts={},
        )
    )
    with pytest.raises(ConflictError) as exc_dup_ver:
        snapshot_repo.create_snapshot(
            CbomSnapshotModel(
                tenant_id="tenant-scope-a",
                target_id=target_a1,
                job_id=dup_job.id,
                bom_format="CycloneDX",
                spec_version="1.6",
                serial_number=f"urn:uuid:{uuid.uuid4()}",
                snapshot_version=1,
                asset_count=0,
                risk_summary={},
                cbom_document={"bomFormat": "CycloneDX", "specVersion": "1.6"},
                created_by_actor_id="sec-operator",
            )
        )
    assert "uq_cbom_snapshots_tenant_target_version" not in str(exc_dup_ver.value)
    db_session.rollback()


@pytest.mark.unit
def test_submit_job_dict_payload_enforces_bytes_depth_nodes_finite_and_int_bounds(
    db_session: Session,
) -> None:
    from pydantic import ValidationError

    # 1. TLS dict payload enforces 1 MiB / depth-16 / 256-item / finite / int bounds
    oversized_tls_dict = {
        "protocols": ["TLSv1.3"],
        "notes": [("x" * 4096) for _ in range(300)],  # > 1 MiB and > 256 items
    }
    with pytest.raises(ValidationError):
        SubmitOfflineDiscoveryJobRequest(
            source_kind=DiscoveryTargetType.TLS_CONFIG,
            source_location="tls/oversized.json",
            payload=oversized_tls_dict,
        )

    deep_tls: dict[str, Any] = {"leaf": 1}
    for _ in range(20):
        deep_tls = {"nested": deep_tls}
    with pytest.raises(ValidationError, match="maximum nesting depth"):
        SubmitOfflineDiscoveryJobRequest(
            source_kind=DiscoveryTargetType.TLS_CONFIG,
            source_location="tls/deep.json",
            payload=deep_tls,
        )

    for bad_tls_val in (float("nan"), float("inf"), float("-inf"), 10**5000):
        with pytest.raises(ValidationError):
            SubmitOfflineDiscoveryJobRequest(
                source_kind=DiscoveryTargetType.TLS_CONFIG,
                source_location="tls/badnum.json",
                payload={"protocols": ["TLSv1.3"], "val": bad_tls_val},
            )

    # 2. CBOM dict payload enforces 5 MiB / depth-24 / 5,000-item / 250k-node / finite / int bounds
    deep_cbom: dict[str, Any] = {"leaf": 1}
    for _ in range(28):
        deep_cbom = {"nested": deep_cbom}
    with pytest.raises(ValidationError, match="maximum nesting depth"):
        SubmitOfflineDiscoveryJobRequest(
            source_kind=DiscoveryTargetType.CBOM_IMPORT,
            source_location="cbom/deep.json",
            payload=deep_cbom,
        )

    too_many_items_cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{"i": idx} for idx in range(5001)],
    }
    with pytest.raises(ValidationError, match="maximum item count"):
        SubmitOfflineDiscoveryJobRequest(
            source_kind=DiscoveryTargetType.CBOM_IMPORT,
            source_location="cbom/too-many.json",
            payload=too_many_items_cbom,
        )

    oversized_cbom_dict = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{"pad": "A" * 4096} for _ in range(1500)],  # > 5 MiB
    }
    with pytest.raises(ValidationError, match="exceeds maximum allowed size"):
        SubmitOfflineDiscoveryJobRequest(
            source_kind=DiscoveryTargetType.CBOM_IMPORT,
            source_location="cbom/too-big.json",
            payload=oversized_cbom_dict,
        )

    for bad_cbom_val in (float("nan"), float("inf"), float("-inf"), 10**5000):
        with pytest.raises(ValidationError):
            SubmitOfflineDiscoveryJobRequest(
                source_kind=DiscoveryTargetType.CBOM_IMPORT,
                source_location="cbom/badnum.json",
                payload={"bomFormat": "CycloneDX", "specVersion": "1.6", "v": bad_cbom_val},
            )

    # 3. String-only source kinds reject dict payloads cleanly at schema boundary
    for str_only_kind in (
        DiscoveryTargetType.X509_ARTIFACT,
        DiscoveryTargetType.DEPENDENCY_MANIFEST,
    ):
        with pytest.raises(ValidationError, match="requires a string payload"):
            SubmitOfflineDiscoveryJobRequest(
                source_kind=str_only_kind,
                source_location="artifact.txt",
                payload={"unexpected": "dict"},
            )

    # 4. Valid dict payload for CBOM & TLS succeeds end-to-end through API route
    service = DiscoveryService()
    principal = _make_principal(tenant_id="tenant-dict-ok")
    cbom_target_id = _create_authorized_target(
        db_session,
        service,
        principal,
        target_type=DiscoveryTargetType.CBOM_IMPORT,
        identifier="dict-cbom-target",
        authorize=True,
    )
    tls_target_id = _create_authorized_target(
        db_session,
        service,
        principal,
        target_type=DiscoveryTargetType.TLS_CONFIG,
        identifier="dict-tls-target",
        authorize=True,
    )
    cbom_req = SubmitOfflineDiscoveryJobRequest(
        source_kind=DiscoveryTargetType.CBOM_IMPORT,
        source_location="cbom/valid-dict.cdx.json",
        payload={
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": f"urn:uuid:{uuid.uuid4()}",
            "version": 1,
            "components": [
                {
                    "type": "cryptographic-asset",
                    "bom-ref": "alg-1",
                    "name": "ML-KEM-768",
                    "cryptoProperties": {
                        "assetType": "algorithm",
                        "algorithmProperties": {
                            "primitive": "kem",
                            "parameterSetIdentifier": "ML-KEM-768",
                        },
                    },
                }
            ],
        },
    )
    res_cbom = submit_offline_discovery_job(
        target_id=cbom_target_id,
        payload=cbom_req,
        principal=principal,
        db=db_session,
        service=service,
    )
    assert res_cbom.snapshot.asset_count == 1

    tls_req = SubmitOfflineDiscoveryJobRequest(
        source_kind=DiscoveryTargetType.TLS_CONFIG,
        source_location="tls/valid-dict.json",
        payload={"protocols": ["TLSv1.3"], "ciphers": ["TLS_AES_256_GCM_SHA384"]},
    )
    res_tls = submit_offline_discovery_job(
        target_id=tls_target_id,
        payload=tls_req,
        principal=principal,
        db=db_session,
        service=service,
    )
    assert res_tls.snapshot.asset_count >= 1
