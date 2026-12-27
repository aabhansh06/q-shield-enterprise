"""Unit, RBAC, tenant-isolation, download integrity, and OpenAPI tests for Reporting API v1."""

from __future__ import annotations

import json
from collections.abc import Generator
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute
from pydantic import ValidationError
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.api.v1.reporting import (
    cleanup_expired_reports,
    create_executive_report,
    download_executive_report,
    get_asset_analytics,
    get_dashboard_summary,
    get_dashboard_trends,
    get_executive_report,
    get_migration_analytics,
    get_risk_analytics,
    list_executive_reports,
)
from app.api.v1.reporting import (
    router as reporting_router,
)
from app.api.v1.router import api_v1_router
from app.core.auth import AuthenticatedPrincipal, get_current_principal
from app.core.errors import AuthorizationError, NotFoundError
from app.db.base import Base
from app.modules.discovery import DiscoveryService, DiscoveryTargetCreate, DiscoveryTargetType
from app.modules.reporting import (
    CreateExecutiveReportRequest,
    ReportFormat,
    ReportingService,
    ReportType,
)
from app.modules.risk_engine import (
    AssetBusinessContextInput,
    AssetCriticalityTier,
    DataSensitivityTier,
    ExternalExposureLevel,
    HndlRiskAssessmentRequest,
    HndlRiskService,
)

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


@pytest.fixture
def db_session() -> Generator[Session, None, None]:
    engine = create_engine("sqlite:///:memory:", future=True)

    @event.listens_for(engine, "connect")
    def _configure_sqlite(dbapi_connection: Any, _connection_record: Any) -> None:
        dbapi_connection.isolation_level = None
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()
        dbapi_connection.create_function(
            "btrim", 1, lambda s: s.strip() if isinstance(s, str) else s
        )
        dbapi_connection.create_function("char_length", 1, lambda s: len(s) if s is not None else 0)

    @event.listens_for(engine, "begin")
    def _do_sqlite_begin(conn: Any) -> None:
        conn.exec_driver_sql("BEGIN")

    Base.metadata.create_all(engine, tables=[Base.metadata.tables[name] for name in _ALL_TABLES])
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    session = session_factory()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _principal(tenant_id: str, permissions: tuple[str, ...]) -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(
        subject="user-exec",
        tenant_id=tenant_id,
        roles=("security_executive",),
        permissions=permissions,
        issuer="https://idp.qshield.internal",
        token_id=str(uuid4()),
        issued_at=datetime.now(UTC),
        expires_at=datetime.now(UTC),
    )


def _route_for(method: str, path: str) -> APIRoute:
    for route in reporting_router.routes:
        if (
            isinstance(route, APIRoute)
            and route.path == path
            and route.methods is not None
            and method in route.methods
        ):
            return route
    raise AssertionError(f"Route {method} {path} not found")


def test_reporting_routes_registered_with_openapi_security() -> None:
    app = FastAPI()
    app.include_router(api_v1_router, prefix="/api/v1")
    schema = app.openapi()
    paths = schema["paths"]

    expected = [
        ("/api/v1/dashboard/summary", "get"),
        ("/api/v1/dashboard/analytics/assets", "get"),
        ("/api/v1/dashboard/analytics/risk", "get"),
        ("/api/v1/dashboard/analytics/migration", "get"),
        ("/api/v1/dashboard/trends", "get"),
        ("/api/v1/reports", "post"),
        ("/api/v1/reports", "get"),
        ("/api/v1/reports/{report_id}", "get"),
        ("/api/v1/reports/{report_id}/download", "get"),
        ("/api/v1/reports/cleanup", "post"),
    ]
    for path, method in expected:
        assert path in paths, f"Missing OpenAPI path {path}"
        op = paths[path][method]
        assert op.get("security"), f"Missing security scheme on {method.upper()} {path}"


@pytest.mark.parametrize(
    ("method", "path", "required_perm"),
    [
        ("GET", "/dashboard/summary", "reporting:dashboard:read"),
        ("GET", "/dashboard/analytics/assets", "reporting:dashboard:read"),
        ("GET", "/dashboard/analytics/risk", "reporting:dashboard:read"),
        ("GET", "/dashboard/analytics/migration", "reporting:dashboard:read"),
        ("GET", "/dashboard/trends", "reporting:dashboard:read"),
        ("POST", "/reports", "reporting:report:write"),
        ("GET", "/reports", "reporting:report:read"),
        ("GET", "/reports/{report_id}", "reporting:report:read"),
        ("GET", "/reports/{report_id}/download", "reporting:report:read"),
        ("POST", "/reports/cleanup", "reporting:report:write"),
    ],
)
def test_reporting_rbac_rejects_missing_permissions(
    method: str, path: str, required_perm: str
) -> None:
    route = _route_for(method, path)
    allowed = _principal("tenant-a", (required_perm,))
    denied = _principal("tenant-a", ("other:read",))
    matched = False
    for dep in route.dependant.dependencies:
        if dep.call is not None and any(
            sub.call is get_current_principal for sub in dep.dependencies
        ):
            matched = True
            assert dep.call(allowed) == allowed
            with pytest.raises(AuthorizationError):
                dep.call(denied)
    assert matched, f"Missing permission dependency on {method} {path}"


def test_request_schema_forbids_tenant_id_injection() -> None:
    with pytest.raises(ValidationError):
        CreateExecutiveReportRequest.model_validate(
            {
                "title": "Injected",
                "report_type": "executive_posture",
                "report_format": "pdf",
                "tenant_id": "tenant-victim",
            }
        )


def test_reporting_api_end_to_end_and_tenant_isolation(db_session: Session) -> None:
    tenant_a = "tenant-api-a"
    tenant_b = "tenant-api-b"
    discovery = DiscoveryService(db_session)
    target = discovery.register_target(
        tenant_id=tenant_a,
        target_in=DiscoveryTargetCreate(
            name="api-gw",
            target_type=DiscoveryTargetType.TLS_CONFIG,
            target_identifier="gw.api.internal",
            is_authorized=True,
        ),
        actor_id="seed",
        session=db_session,
    )
    snap = discovery.discover_offline(
        tenant_id=tenant_a,
        target_id=target.target_id,
        source_kind=DiscoveryTargetType.TLS_CONFIG,
        payload=json.dumps(
            {
                "format": "nginx",
                "server_name": "gw.api.internal",
                "protocols": ["TLSv1.3"],
                "curves": ["X25519"],
                "ciphers": ["TLS_AES_256_GCM_SHA384"],
            }
        ),
        source_location="gw/nginx.conf",
        actor_id="seed",
        session=db_session,
    ).snapshot
    HndlRiskService(db_session).create_assessment(
        tenant_id=tenant_a,
        request=HndlRiskAssessmentRequest(
            snapshot_id=snap.snapshot_id,
            default_context=AssetBusinessContextInput(
                data_sensitivity=DataSensitivityTier.CRITICAL_REGULATED,
                confidentiality_lifetime_years=15.0,
                asset_criticality=AssetCriticalityTier.CRITICAL,
                external_exposure=ExternalExposureLevel.PUBLIC_INTERNET,
            ),
            request_id="seed-api-risk",
        ),
        actor_id="seed",
    )

    svc = ReportingService()
    principal_a = _principal(
        tenant_a,
        ("reporting:dashboard:read", "reporting:report:read", "reporting:report:write"),
    )
    principal_b = _principal(
        tenant_b,
        ("reporting:dashboard:read", "reporting:report:read", "reporting:report:write"),
    )

    dash = get_dashboard_summary(principal=principal_a, db=db_session, service=svc)
    assert dash.tenant_id == tenant_a
    assert dash.total_discovered_assets > 0

    assert (
        get_asset_analytics(
            limit=50, offset=0, principal=principal_a, db=db_session, service=svc
        ).total_unique_assets
        == dash.total_discovered_assets
    )
    assert (
        get_risk_analytics(
            limit=50, offset=0, principal=principal_a, db=db_session, service=svc
        ).total_assessments_evaluated
        == 1
    )
    assert (
        get_migration_analytics(
            limit=50, offset=0, principal=principal_a, db=db_session, service=svc
        ).total_plans
        == 0
    )
    assert (
        get_dashboard_trends(
            days=30,
            start_date=None,
            end_date=None,
            limit=50,
            offset=0,
            principal=principal_a,
            db=db_session,
            service=svc,
        ).total_points
        == 1
    )

    created = create_executive_report(
        payload=CreateExecutiveReportRequest(
            title="Board Security Briefing",
            report_type=ReportType.EXECUTIVE_POSTURE,
            report_format=ReportFormat.PDF,
            request_id="api-rep-1",
        ),
        principal=principal_a,
        db=db_session,
        service=svc,
    )
    assert created.tenant_id == tenant_a

    listed = list_executive_reports(
        report_type=ReportType.EXECUTIVE_POSTURE,
        report_format=ReportFormat.PDF,
        report_status=None,
        limit=20,
        offset=0,
        principal=principal_a,
        db=db_session,
        service=svc,
    )
    assert listed.total == 1
    assert listed.items[0].report_id == created.report_id

    fetched = get_executive_report(
        report_id=created.report_id, principal=principal_a, db=db_session, service=svc
    )
    assert fetched.content_sha256 == created.content_sha256

    resp = download_executive_report(
        report_id=created.report_id, principal=principal_a, db=db_session, service=svc
    )
    assert resp.media_type == "application/pdf"
    assert resp.headers["X-Report-SHA256"] == created.content_sha256
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["Cache-Control"] == "no-store"
    assert "attachment; filename=" in resp.headers["Content-Disposition"]
    assert bytes(resp.body).startswith(b"%PDF-")

    # Cross-tenant isolation returns NotFoundError (mapped to 404)
    with pytest.raises(NotFoundError):
        get_executive_report(
            report_id=created.report_id, principal=principal_b, db=db_session, service=svc
        )
    with pytest.raises(NotFoundError):
        download_executive_report(
            report_id=created.report_id, principal=principal_b, db=db_session, service=svc
        )
    assert (
        list_executive_reports(
            report_type=None,
            report_format=None,
            report_status=None,
            limit=20,
            offset=0,
            principal=principal_b,
            db=db_session,
            service=svc,
        ).total
        == 0
    )

    cleaned = cleanup_expired_reports(principal=principal_a, db=db_session, service=svc)
    assert cleaned.deleted_count == 0
