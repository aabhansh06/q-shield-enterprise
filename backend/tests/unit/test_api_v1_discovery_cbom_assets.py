"""Unit, RBAC, tenant-isolation, query-efficiency, and CBOM-export tests for Discovery API v1."""

from __future__ import annotations

import json
import uuid
from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi import FastAPI
from fastapi.routing import APIRoute
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.api.v1.discovery import (
    export_cbom_snapshot,
    get_cbom_snapshot_metadata,
    get_discovered_asset,
    list_cbom_snapshots,
    list_discovered_assets,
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
from app.core.errors import AuthorizationError, NotFoundError, ValidationDomainError
from app.db.base import Base
from app.domain.types import CryptographicMode, QuantumReadinessStatus
from app.modules.discovery import (
    CbomImportAdapter,
    CryptoAssetType,
    DiscoveryService,
    DiscoveryTargetType,
    OfflineDiscoveryResult,
    validate_cyclonedx_cbom,
)
from app.modules.discovery.models import CbomSnapshotModel

_DISCOVERY_TABLES = (
    "discovery_targets",
    "discovery_jobs",
    "cbom_snapshots",
    "crypto_assets",
    "audit_events",
)


@pytest.fixture
def db_session() -> Generator[Session, None, None]:
    """Create an isolated SQLite session with all Discovery tables."""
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
    subject: str = "auditor-1",
    permissions: tuple[str, ...] = (
        "discovery:target:read",
        "discovery:target:write",
        "discovery:target:authorize",
        "discovery:job:write",
        "discovery:job:read",
        "discovery:result:read",
        "discovery:cbom:read",
        "discovery:asset:read",
    ),
) -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(
        subject=subject,
        tenant_id=tenant_id,
        roles=frozenset({"security-auditor"}),
        permissions=frozenset(permissions),
        issuer="https://auth.qshield.test",
        expires_at=datetime.now(UTC) + timedelta(minutes=15),
        token_id="jti-cbom-asset-test",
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


def _sample_ec_cert_pem(common_name: str) -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=90))
        .sign(private_key=key, algorithm=hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _run_offline_scan(
    db_session: Session,
    service: DiscoveryService,
    principal: AuthenticatedPrincipal,
    *,
    target_type: DiscoveryTargetType,
    identifier: str,
    payload: str | dict[str, Any],
) -> OfflineDiscoveryResult:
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
    set_discovery_target_authorization(
        target_id=created.target_id,
        payload=SetTargetAuthorizationRequest(is_authorized=True),
        principal=principal,
        db=db_session,
        service=service,
    )
    return submit_offline_discovery_job(
        target_id=created.target_id,
        payload=SubmitOfflineDiscoveryJobRequest(
            source_kind=target_type,
            source_location=identifier,
            payload=payload,
        ),
        principal=principal,
        db=db_session,
        service=service,
    )


@pytest.mark.unit
@pytest.mark.security
def test_snapshot_cbom_and_asset_routes_registered_with_openapi_security() -> None:
    app = FastAPI()
    app.include_router(api_v1_router, prefix="/api/v1")
    schema = app.openapi()

    expected_paths = (
        "/api/v1/discovery/snapshots",
        "/api/v1/discovery/snapshots/{snapshot_id}",
        "/api/v1/discovery/snapshots/{snapshot_id}/cbom",
        "/api/v1/discovery/assets",
        "/api/v1/discovery/assets/{asset_id}",
    )
    for path in expected_paths:
        assert path in schema["paths"]
        op = schema["paths"][path]["get"]
        assert op["security"]
        assert "401" in op["responses"]
        assert "403" in op["responses"]

    cbom_op = schema["paths"]["/api/v1/discovery/snapshots/{snapshot_id}/cbom"]["get"]
    assert "application/vnd.cyclonedx+json" in cbom_op["responses"]["200"]["content"]


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.parametrize(
    ("path", "required_permission", "denied_permissions"),
    [
        (
            "/snapshots",
            "discovery:cbom:read",
            ("discovery:asset:read", "discovery:job:read", "discovery:result:read"),
        ),
        (
            "/snapshots/{snapshot_id}",
            "discovery:cbom:read",
            ("discovery:asset:read", "discovery:job:read", "discovery:result:read"),
        ),
        (
            "/snapshots/{snapshot_id}/cbom",
            "discovery:cbom:read",
            ("discovery:asset:read", "discovery:job:read", "discovery:result:read"),
        ),
        (
            "/assets",
            "discovery:asset:read",
            ("discovery:cbom:read", "discovery:job:read", "discovery:result:read"),
        ),
        (
            "/assets/{asset_id}",
            "discovery:asset:read",
            ("discovery:cbom:read", "discovery:job:read", "discovery:result:read"),
        ),
    ],
)
def test_snapshot_and_asset_routes_enforce_separate_rbac(
    path: str,
    required_permission: str,
    denied_permissions: tuple[str, ...],
) -> None:
    route = _find_route(path, "GET")
    allowed = _make_principal(permissions=(required_permission,))
    denied = _make_principal(permissions=denied_permissions)

    matched = False
    for dep in route.dependant.dependencies:
        if dep.call is not None and any(
            sub.call is get_current_principal for sub in dep.dependencies
        ):
            matched = True
            assert dep.call(allowed) == allowed
            with pytest.raises(AuthorizationError):
                dep.call(denied)
    assert matched, f"Missing permission dependency on GET {path}"


@pytest.mark.unit
@pytest.mark.security
def test_cross_tenant_isolation_and_missing_resources(db_session: Session) -> None:
    service = DiscoveryService()
    principal_a = _make_principal(tenant_id="tenant-a", subject="user-a")
    principal_b = _make_principal(tenant_id="tenant-b", subject="user-b")

    res = _run_offline_scan(
        db_session,
        service,
        principal_a,
        target_type=DiscoveryTargetType.TLS_CONFIG,
        identifier="edge/gateway.conf",
        payload="ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;\n",
    )
    snapshot_id = res.snapshot.snapshot_id
    asset_id = res.snapshot.assets[0].asset_id

    # Tenant A retrieves its snapshot metadata, CBOM, and assets
    meta_a = get_cbom_snapshot_metadata(
        snapshot_id=snapshot_id,
        principal=principal_a,
        db=db_session,
        service=service,
    )
    assert meta_a.snapshot_id == snapshot_id
    assert meta_a.asset_count == 2

    asset_a = get_discovered_asset(
        asset_id=asset_id,
        principal=principal_a,
        db=db_session,
        service=service,
    )
    assert asset_a.asset_id == asset_id

    # Tenant B receives 404 NotFoundError and empty paginated lists
    with pytest.raises(NotFoundError):
        get_cbom_snapshot_metadata(
            snapshot_id=snapshot_id,
            principal=principal_b,
            db=db_session,
            service=service,
        )
    with pytest.raises(NotFoundError):
        export_cbom_snapshot(
            snapshot_id=snapshot_id,
            principal=principal_b,
            db=db_session,
            service=service,
        )
    with pytest.raises(NotFoundError):
        get_discovered_asset(
            asset_id=asset_id,
            principal=principal_b,
            db=db_session,
            service=service,
        )

    snap_list_b = list_cbom_snapshots(
        target_id=None,
        limit=50,
        offset=0,
        principal=principal_b,
        db=db_session,
        service=service,
    )
    asset_list_b = list_discovered_assets(
        snapshot_id=snapshot_id,
        asset_type=None,
        readiness=None,
        severity=None,
        cryptographic_mode=None,
        limit=50,
        offset=0,
        principal=principal_b,
        db=db_session,
        service=service,
    )
    assert snap_list_b.total == 0 and snap_list_b.items == []
    assert asset_list_b.total == 0 and asset_list_b.items == []

    # Missing UUIDs return safe NotFoundError
    missing_id = uuid.uuid4()
    with pytest.raises(NotFoundError):
        get_cbom_snapshot_metadata(
            snapshot_id=missing_id, principal=principal_a, db=db_session, service=service
        )
    with pytest.raises(NotFoundError):
        export_cbom_snapshot(
            snapshot_id=missing_id, principal=principal_a, db=db_session, service=service
        )
    with pytest.raises(NotFoundError):
        get_discovered_asset(
            asset_id=missing_id, principal=principal_a, db=db_session, service=service
        )


@pytest.mark.unit
def test_snapshot_and_asset_pagination_filters_ordering_and_query_efficiency(
    db_session: Session,
) -> None:
    service = DiscoveryService()
    principal = _make_principal(tenant_id="tenant-scale")

    res_tls = _run_offline_scan(
        db_session,
        service,
        principal,
        target_type=DiscoveryTargetType.TLS_CONFIG,
        identifier="edge/nginx.conf",
        payload=(
            "ssl_protocols TLSv1.2 TLSv1.3;\n"
            "ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384;\n"
            "ssl_ecdh_curve X25519MLKEM768;\n"
        ),
    )
    res_x509 = _run_offline_scan(
        db_session,
        service,
        principal,
        target_type=DiscoveryTargetType.X509_ARTIFACT,
        identifier="edge/leaf.pem",
        payload=_sample_ec_cert_pem("leaf.qshield.test"),
    )
    res_deps = _run_offline_scan(
        db_session,
        service,
        principal,
        target_type=DiscoveryTargetType.DEPENDENCY_MANIFEST,
        identifier="requirements.txt",
        payload="cryptography==44.0.0\npynacl==1.5.0\n",
    )

    all_snapshots = {
        res_tls.snapshot.snapshot_id,
        res_x509.snapshot.snapshot_id,
        res_deps.snapshot.snapshot_id,
    }

    # Count SQL statements on snapshot listing and metadata fetch to verify zero N+1 queries.
    engine = db_session.get_bind()
    executed_sql: list[str] = []

    def _capture_sql(_conn: Any, _cursor: Any, statement: str, *_args: Any, **_kwargs: Any) -> None:
        executed_sql.append(statement)

    event.listen(engine, "before_cursor_execute", _capture_sql)
    try:
        p1 = list_cbom_snapshots(
            target_id=None, limit=2, offset=0, principal=principal, db=db_session, service=service
        )
        p2 = list_cbom_snapshots(
            target_id=None, limit=2, offset=2, principal=principal, db=db_session, service=service
        )
        assert len(executed_sql) == 4  # 2 calls x (list SELECT + COUNT SELECT), zero asset queries
        assert p1.total == 3
        assert {s.snapshot_id for s in (*p1.items, *p2.items)} == all_snapshots

        executed_sql.clear()
        meta = get_cbom_snapshot_metadata(
            snapshot_id=res_tls.snapshot.snapshot_id,
            principal=principal,
            db=db_session,
            service=service,
        )
        assert len(executed_sql) == 1
        assert meta.snapshot_id == res_tls.snapshot.snapshot_id
    finally:
        event.remove(engine, "before_cursor_execute", _capture_sql)

    # Filter snapshots by target_id
    filtered_snaps = list_cbom_snapshots(
        target_id=res_x509.snapshot.target_id,
        limit=50,
        offset=0,
        principal=principal,
        db=db_session,
        service=service,
    )
    assert filtered_snaps.total == 1
    assert filtered_snaps.items[0].snapshot_id == res_x509.snapshot.snapshot_id

    # Tenant-wide asset pagination & deterministic ordering across repeated reads
    asset_p1 = list_discovered_assets(
        snapshot_id=None,
        asset_type=None,
        readiness=None,
        severity=None,
        cryptographic_mode=None,
        limit=3,
        offset=0,
        principal=principal,
        db=db_session,
        service=service,
    )
    asset_p1_repeat = list_discovered_assets(
        snapshot_id=None,
        asset_type=None,
        readiness=None,
        severity=None,
        cryptographic_mode=None,
        limit=3,
        offset=0,
        principal=principal,
        db=db_session,
        service=service,
    )
    assert asset_p1 == asset_p1_repeat
    total_expected = (
        res_tls.snapshot.asset_count + res_x509.snapshot.asset_count + res_deps.snapshot.asset_count
    )
    assert asset_p1.total == total_expected

    collected_assets = []
    offset = 0
    while offset < total_expected:
        page = list_discovered_assets(
            snapshot_id=None,
            asset_type=None,
            readiness=None,
            severity=None,
            cryptographic_mode=None,
            limit=3,
            offset=offset,
            principal=principal,
            db=db_session,
            service=service,
        )
        collected_assets.extend(page.items)
        offset += 3
    assert len(collected_assets) == total_expected
    assert len({a.asset_id for a in collected_assets}) == total_expected

    # Filter assets by model attributes: asset_type, readiness, severity, cryptographic_mode
    certs_only = list_discovered_assets(
        snapshot_id=None,
        asset_type=CryptoAssetType.CERTIFICATE,
        readiness=None,
        severity=None,
        cryptographic_mode=None,
        limit=50,
        offset=0,
        principal=principal,
        db=db_session,
        service=service,
    )
    assert certs_only.total == 1
    assert certs_only.items[0].asset_type == CryptoAssetType.CERTIFICATE

    x25519_asset = next(a for a in collected_assets if a.normalized_algorithm == "X25519MLKEM768")
    hybrid_only = list_discovered_assets(
        snapshot_id=None,
        asset_type=None,
        readiness=QuantumReadinessStatus.HYBRID,
        severity=x25519_asset.severity,
        cryptographic_mode=CryptographicMode.HYBRID,
        limit=50,
        offset=0,
        principal=principal,
        db=db_session,
        service=service,
    )
    assert hybrid_only.total == 1
    assert hybrid_only.items[0].normalized_algorithm == "X25519MLKEM768"

    # FastAPI query parameter bounds check (limit 1..200, offset >= 0)
    for route_path in ("/snapshots", "/assets"):
        route = _find_route(route_path, "GET")
        qparams = {p.name: p for p in route.dependant.query_params}
        _, e_zero = qparams["limit"].validate(0, {}, loc=("query", "limit"))
        _, e_over = qparams["limit"].validate(201, {}, loc=("query", "limit"))
        _, e_off = qparams["offset"].validate(-1, {}, loc=("query", "offset"))
        assert e_zero and e_over and e_off


@pytest.mark.unit
@pytest.mark.security
def test_cbom_export_exact_round_trip_size_bounds_and_tamper_rejection(
    db_session: Session,
) -> None:
    service = DiscoveryService()
    principal = _make_principal(tenant_id="tenant-cbom-export")

    # Build a multi-cert bundle to generate a rich CBOM with companion algorithm references & deps.
    bundle_pem = "\n".join(_sample_ec_cert_pem(f"svc-{i}.qshield.test") for i in range(15))
    scan = _run_offline_scan(
        db_session,
        service,
        principal,
        target_type=DiscoveryTargetType.X509_ARTIFACT,
        identifier="certs/bundle.pem",
        payload=bundle_pem,
    )
    snapshot_id = scan.snapshot.snapshot_id

    response = export_cbom_snapshot(
        snapshot_id=snapshot_id,
        principal=principal,
        db=db_session,
        service=service,
    )
    assert response.media_type == "application/vnd.cyclonedx+json"
    assert (
        response.headers["content-disposition"] == f'attachment; filename="cbom-{snapshot_id}.json"'
    )
    assert response.headers["x-content-type-options"] == "nosniff"

    exported_doc = json.loads(bytes(response.body).decode("utf-8"))
    # Exact preservation of CycloneDX 1.6 document and component/dependency graphs
    assert exported_doc == scan.snapshot.cbom_document
    validate_cyclonedx_cbom(exported_doc)

    # Round-trip exported document back through CbomImportAdapter cleanly
    imported = CbomImportAdapter().discover(exported_doc, source_location="exported.cbom.json")
    assert len(imported) == scan.snapshot.asset_count

    # Export rejects oversized serialized CBOM strictly without silent truncation
    with pytest.raises(ValidationDomainError, match="maximum export size"):
        service.export_snapshot_cbom(
            snapshot_id=snapshot_id,
            tenant_id="tenant-cbom-export",
            max_export_bytes=256,
            session=db_session,
        )

    # Defense-in-depth: if stored CBOM JSON contains private-key material, export fails closed
    snap_row = db_session.get(CbomSnapshotModel, snapshot_id)
    assert snap_row is not None
    tampered_doc = dict(snap_row.cbom_document)
    tampered_meta = dict(tampered_doc.get("metadata", {}))
    tampered_meta["properties"] = [
        {"name": "leaked", "value": "-----BEGIN PRIVATE KEY-----\nSECRET_SHOULD_NOT_EXPORT"}
    ]
    tampered_doc["metadata"] = tampered_meta
    snap_row.cbom_document = tampered_doc
    db_session.commit()

    with pytest.raises(ValidationDomainError) as export_exc:
        export_cbom_snapshot(
            snapshot_id=snapshot_id,
            principal=principal,
            db=db_session,
            service=service,
        )
    assert "SECRET_SHOULD_NOT_EXPORT" not in export_exc.value.message
