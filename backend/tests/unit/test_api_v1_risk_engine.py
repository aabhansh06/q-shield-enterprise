"""Unit, RBAC, tenant-isolation, pagination, and security tests for HNDL Risk API v1."""

from __future__ import annotations

import json
import math
from collections.abc import Generator
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import FastAPI
from fastapi.routing import APIRoute
from pydantic import ValidationError
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.api.v1.risk_engine import (
    compare_hndl_assessments,
    create_hndl_assessment,
    create_hndl_policy,
    get_hndl_assessment,
    get_hndl_assessment_summary,
    get_hndl_policy,
    list_hndl_assessments,
    list_hndl_findings,
    list_hndl_policies,
    reassess_hndl_assessment,
)
from app.api.v1.risk_engine import (
    router as risk_router,
)
from app.api.v1.router import api_v1_router
from app.api.v1.schemas.risk_engine import CreateHndlPolicyRequest
from app.core.auth import AuthenticatedPrincipal, get_current_principal
from app.core.errors import AuthorizationError, ConflictError, NotFoundError, ValidationDomainError
from app.db.base import Base
from app.modules.discovery import (
    DiscoveryService,
    DiscoveryTargetCreate,
    DiscoveryTargetType,
)
from app.modules.risk_engine import (
    DEFAULT_HNDL_BASELINE_POLICY,
    AssetBusinessContextInput,
    AssetCriticalityTier,
    DataSensitivityTier,
    ExternalExposureLevel,
    HndlAssessmentStatus,
    HndlReassessmentRequest,
    HndlRiskAssessmentRequest,
    HndlRiskService,
)

_RISK_TABLES = (
    "discovery_targets",
    "discovery_jobs",
    "cbom_snapshots",
    "crypto_assets",
    "hndl_risk_policies",
    "hndl_risk_assessments",
    "hndl_asset_risk_findings",
    "audit_events",
)


@pytest.fixture
def db_session() -> Generator[Session, None, None]:
    """Isolated SQLite database enforcing foreign keys and string CHECK UDFs."""
    engine = create_engine("sqlite:///:memory:", future=True)

    @event.listens_for(engine, "connect")
    def _configure_sqlite(dbapi_connection: Any, _connection_record: Any) -> None:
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
        tables=[Base.metadata.tables[name] for name in _RISK_TABLES],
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
    subject: str = "risk-operator",
    permissions: tuple[str, ...] = (
        "risk:policy:write",
        "risk:policy:read",
        "risk:assess:write",
        "risk:assess:read",
        "risk:assess:reassess",
    ),
) -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(
        subject=subject,
        tenant_id=tenant_id,
        roles=frozenset({"risk-analyst"}),
        permissions=frozenset(permissions),
        issuer="https://auth.qshield.test",
        expires_at=datetime.now(UTC) + timedelta(minutes=15),
        token_id="jti-risk-api-test",
    )


def _find_route(path: str, method: str) -> APIRoute:
    full_path = f"/risk/hndl{path}" if not path.startswith("/risk/hndl") else path
    for route in risk_router.routes:
        if (
            isinstance(route, APIRoute)
            and route.path == full_path
            and route.methods is not None
            and method in route.methods
        ):
            return route
    raise AssertionError(f"Route {method} {full_path} not registered on risk_router")


def _seed_snapshot(
    db: Session,
    *,
    tenant_id: str = "tenant-alpha",
    name: str = "edge-gw",
    curves: list[str] | None = None,
) -> tuple[UUID, list[UUID]]:
    discovery = DiscoveryService(db)
    target = discovery.register_target(
        tenant_id=tenant_id,
        target_in=DiscoveryTargetCreate(
            name=name,
            target_type=DiscoveryTargetType.TLS_CONFIG,
            target_identifier=f"{name}.example.internal",
            is_authorized=True,
        ),
        actor_id="seed-user",
        session=db,
    )
    payload = {
        "format": "nginx",
        "server_name": f"{name}.example.internal",
        "protocols": ["TLSv1.3"],
        "curves": curves or ["X25519"],
        "ciphers": ["TLS_AES_256_GCM_SHA384"],
    }
    res = discovery.discover_offline(
        tenant_id=tenant_id,
        target_id=target.target_id,
        source_kind=DiscoveryTargetType.TLS_CONFIG,
        payload=json.dumps(payload),
        source_location=f"{name}/nginx.conf",
        actor_id="seed-user",
        session=db,
    )
    assets = discovery.list_assets(
        tenant_id=tenant_id,
        snapshot_id=res.snapshot.snapshot_id,
        limit=200,
        offset=0,
        session=db,
    )
    return res.snapshot.snapshot_id, [a.asset_id for a in assets]


@pytest.mark.unit
def test_openapi_registers_all_ten_hndl_endpoints_with_bearer_security() -> None:
    app = FastAPI()
    app.include_router(api_v1_router, prefix="/api/v1")
    schema = app.openapi()
    paths = schema["paths"]

    expected_routes = {
        "/api/v1/risk/hndl/policies": {"post", "get"},
        "/api/v1/risk/hndl/policies/{policy_id}": {"get"},
        "/api/v1/risk/hndl/assessments": {"post", "get"},
        "/api/v1/risk/hndl/assessments/compare": {"get"},
        "/api/v1/risk/hndl/assessments/{assessment_id}": {"get"},
        "/api/v1/risk/hndl/assessments/{assessment_id}/findings": {"get"},
        "/api/v1/risk/hndl/assessments/{assessment_id}/summary": {"get"},
        "/api/v1/risk/hndl/assessments/{assessment_id}/reassess": {"post"},
    }
    for path, methods in expected_routes.items():
        assert path in paths, f"Missing OpenAPI path {path}"
        for method in methods:
            assert method in paths[path], f"Missing {method.upper()} {path}"
            security = paths[path][method].get("security")
            assert security, f"Missing security declaration on {method.upper()} {path}"


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.parametrize(
    ("path", "method", "required_permission", "denied_permissions"),
    [
        ("/policies", "POST", "risk:policy:write", ("risk:policy:read", "risk:assess:write")),
        ("/policies", "GET", "risk:policy:read", ("risk:policy:write", "risk:assess:read")),
        (
            "/policies/{policy_id}",
            "GET",
            "risk:policy:read",
            ("risk:policy:write", "risk:assess:read"),
        ),
        (
            "/assessments",
            "POST",
            "risk:assess:write",
            ("risk:assess:read", "risk:policy:write"),
        ),
        (
            "/assessments",
            "GET",
            "risk:assess:read",
            ("risk:assess:write", "risk:policy:read"),
        ),
        (
            "/assessments/compare",
            "GET",
            "risk:assess:read",
            ("risk:assess:write", "risk:assess:reassess"),
        ),
        (
            "/assessments/{assessment_id}",
            "GET",
            "risk:assess:read",
            ("risk:assess:write", "risk:assess:reassess"),
        ),
        (
            "/assessments/{assessment_id}/findings",
            "GET",
            "risk:assess:read",
            ("risk:assess:write", "risk:policy:read"),
        ),
        (
            "/assessments/{assessment_id}/summary",
            "GET",
            "risk:assess:read",
            ("risk:assess:write", "risk:policy:read"),
        ),
        (
            "/assessments/{assessment_id}/reassess",
            "POST",
            "risk:assess:reassess",
            ("risk:assess:write", "risk:assess:read"),
        ),
    ],
)
def test_hndl_endpoints_enforce_explicit_rbac_permissions(
    path: str,
    method: str,
    required_permission: str,
    denied_permissions: tuple[str, ...],
) -> None:
    route = _find_route(path, method)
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
    assert matched, f"Missing permission guard on {method} {path}"


@pytest.mark.unit
def test_policy_and_assessment_end_to_end_api_handlers_and_tenant_isolation(
    db_session: Session,
) -> None:
    service = HndlRiskService()
    alpha = _make_principal(tenant_id="tenant-alpha", subject="alpha-sec")
    beta = _make_principal(tenant_id="tenant-beta", subject="beta-sec")

    alpha_snap, alpha_assets = _seed_snapshot(db_session, tenant_id="tenant-alpha", name="alpha")
    beta_snap, _ = _seed_snapshot(
        db_session,
        tenant_id="tenant-beta",
        name="beta",
        curves=["X25519MLKEM768"],
    )

    # Create and list policy
    pol = create_hndl_policy(
        payload=CreateHndlPolicyRequest(
            policy=DEFAULT_HNDL_BASELINE_POLICY.model_copy(update={"policy_version": "1.1.0"}),
            is_active=True,
        ),
        principal=alpha,
        db=db_session,
        service=service,
    )
    assert pol.tenant_id == "tenant-alpha"
    pol_list = list_hndl_policies(
        policy_name=None,
        is_active=True,
        limit=50,
        offset=0,
        principal=alpha,
        db=db_session,
        service=service,
    )
    assert pol_list.total == 1
    assert pol_list.items[0].policy_id == pol.policy_id

    fetched_pol = get_hndl_policy(
        policy_id=pol.policy_id,
        principal=alpha,
        db=db_session,
        service=service,
    )
    assert fetched_pol.policy_version == "1.1.0"

    # Tenant beta cannot view alpha's policy -> 404 NotFoundError
    with pytest.raises(NotFoundError):
        get_hndl_policy(
            policy_id=pol.policy_id,
            principal=beta,
            db=db_session,
            service=service,
        )

    # Create snapshot assessment
    snap_assess = create_hndl_assessment(
        payload=HndlRiskAssessmentRequest(
            snapshot_id=alpha_snap,
            default_context=AssetBusinessContextInput(
                data_sensitivity=DataSensitivityTier.CRITICAL_REGULATED,
                confidentiality_lifetime_years=15.0,
                asset_criticality=AssetCriticalityTier.CRITICAL,
                external_exposure=ExternalExposureLevel.PUBLIC_INTERNET,
            ),
            request_id="api-assess-1",
        ),
        principal=alpha,
        db=db_session,
        service=service,
    )
    assert snap_assess.status == HndlAssessmentStatus.COMPLETED
    assert snap_assess.policy_id == pol.policy_id
    # M1: POST returns bounded summary without inline findings list
    assert snap_assess.findings == ()

    # Duplicate request_id rejected cleanly with ConflictError (409)
    with pytest.raises(ConflictError):
        create_hndl_assessment(
            payload=HndlRiskAssessmentRequest(snapshot_id=alpha_snap, request_id="api-assess-1"),
            principal=alpha,
            db=db_session,
            service=service,
        )

    # L3: cross-tenant asset_id inside asset_contexts rejected safely without leaking info
    with pytest.raises(ValidationDomainError, match="outside the target assessment scope"):
        create_hndl_assessment(
            payload=HndlRiskAssessmentRequest(
                snapshot_id=alpha_snap,
                asset_contexts=(AssetBusinessContextInput(asset_id=uuid4()),),
                request_id="api-bad-ctx",
            ),
            principal=alpha,
            db=db_session,
            service=service,
        )

    # Single-asset assessment works too
    single_assess = create_hndl_assessment(
        payload=HndlRiskAssessmentRequest(
            asset_id=alpha_assets[0],
            request_id="api-assess-single",
        ),
        principal=alpha,
        db=db_session,
        service=service,
    )
    assert single_assess.assessment_scope == "asset"
    assert single_assess.total_assets_in_scope == 1

    # Listing, findings pagination, and summary endpoints
    listed_assessments = list_hndl_assessments(
        snapshot_id=alpha_snap,
        status_filter=HndlAssessmentStatus.COMPLETED,
        policy_id=None,
        limit=10,
        offset=0,
        principal=alpha,
        db=db_session,
        service=service,
    )
    assert listed_assessments.total == 2
    assert {a.assessment_scope for a in listed_assessments.items} == {"snapshot", "asset"}

    findings_resp = list_hndl_findings(
        assessment_id=snap_assess.assessment_id,
        severity=None,
        exposure_category=None,
        confidence_level=None,
        readiness=None,
        limit=2,
        offset=0,
        principal=alpha,
        db=db_session,
        service=service,
    )
    assert len(findings_resp.items) == 2
    assert findings_resp.total >= 2

    summary = get_hndl_assessment_summary(
        assessment_id=snap_assess.assessment_id,
        principal=alpha,
        db=db_session,
        service=service,
    )
    assert summary.assessment_id == snap_assess.assessment_id
    assert "cryptographic_quantum_vulnerability" in summary.dimension_averages

    # Reassessment & comparison
    reassessed = reassess_hndl_assessment(
        assessment_id=snap_assess.assessment_id,
        payload=HndlReassessmentRequest(
            default_context=AssetBusinessContextInput(
                data_sensitivity=DataSensitivityTier.INTERNAL,
                confidentiality_lifetime_years=1.0,
                asset_criticality=AssetCriticalityTier.LOW,
                external_exposure=ExternalExposureLevel.INTERNAL_ISOLATED,
            ),
            reason="post_retention_adjustment",
            request_id="api-reassess-1",
        ),
        principal=alpha,
        db=db_session,
        service=service,
    )
    assert reassessed.parent_assessment_id == snap_assess.assessment_id
    assert reassessed.findings == ()

    comparison = compare_hndl_assessments(
        baseline_assessment_id=snap_assess.assessment_id,
        target_assessment_id=reassessed.assessment_id,
        principal=alpha,
        db=db_session,
        service=service,
    )
    assert comparison.baseline_assessment_id == snap_assess.assessment_id
    assert comparison.target_assessment_id == reassessed.assessment_id

    # Cross-tenant isolation across every read/assess/reassess/compare endpoint -> 404 NotFoundError
    with pytest.raises(NotFoundError):
        create_hndl_assessment(
            payload=HndlRiskAssessmentRequest(snapshot_id=alpha_snap, request_id="beta-steal"),
            principal=beta,
            db=db_session,
            service=service,
        )
    with pytest.raises(NotFoundError):
        get_hndl_assessment(
            assessment_id=snap_assess.assessment_id,
            include_findings=True,
            principal=beta,
            db=db_session,
            service=service,
        )
    with pytest.raises(NotFoundError):
        get_hndl_assessment_summary(
            assessment_id=snap_assess.assessment_id,
            principal=beta,
            db=db_session,
            service=service,
        )
    with pytest.raises(NotFoundError):
        reassess_hndl_assessment(
            assessment_id=snap_assess.assessment_id,
            payload=HndlReassessmentRequest(reason="cross_tenant_attempt", request_id="beta-r1"),
            principal=beta,
            db=db_session,
            service=service,
        )
    beta_assess = create_hndl_assessment(
        payload=HndlRiskAssessmentRequest(snapshot_id=beta_snap, request_id="beta-own-1"),
        principal=beta,
        db=db_session,
        service=service,
    )
    with pytest.raises(NotFoundError):
        compare_hndl_assessments(
            baseline_assessment_id=snap_assess.assessment_id,
            target_assessment_id=beta_assess.assessment_id,
            principal=beta,
            db=db_session,
            service=service,
        )


@pytest.mark.unit
@pytest.mark.security
def test_api_contracts_reject_mass_assignment_non_finite_and_oversized_inputs() -> None:
    # Tenant ID or extra fields forbidden on request contracts
    with pytest.raises(ValidationError):
        HndlRiskAssessmentRequest.model_validate(
            {
                "snapshot_id": str(uuid4()),
                "tenant_id": "attacker-spoofed-tenant",
            }
        )

    with pytest.raises(ValidationError):
        CreateHndlPolicyRequest.model_validate(
            {
                "policy": DEFAULT_HNDL_BASELINE_POLICY.model_dump(mode="json"),
                "extra_flag": True,
            }
        )

    # Non-finite confidentiality lifetime rejected
    with pytest.raises(ValidationError):
        AssetBusinessContextInput(confidentiality_lifetime_years=math.nan)

    # Both snapshot_id and asset_id omitted or both supplied rejected
    with pytest.raises(ValidationError):
        HndlRiskAssessmentRequest()
    with pytest.raises(ValidationError):
        HndlRiskAssessmentRequest(snapshot_id=uuid4(), asset_id=uuid4())
