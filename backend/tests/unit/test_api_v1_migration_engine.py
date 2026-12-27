"""Unit, RBAC, tenant-isolation, pagination, and security tests for Migration API v1."""

from __future__ import annotations

import json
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

from app.api.v1.migration_engine import (
    assess_migration,
    check_migration_plan_staleness,
    compare_migration_plans,
    create_agility_profile,
    create_migration_plan,
    create_migration_policy,
    get_agility_profile,
    get_migration_dependency_graph,
    get_migration_plan,
    get_migration_policy,
    list_agility_profiles,
    list_migration_blockers,
    list_migration_decisions,
    list_migration_plan_versions,
    list_migration_plans,
    list_migration_policies,
    refresh_migration_plan,
    resolve_migration_blocker,
    transition_migration_plan,
)
from app.api.v1.migration_engine import (
    router as migration_router,
)
from app.api.v1.router import api_v1_router
from app.api.v1.schemas.migration_engine import (
    CreateCryptoAgilityProfileRequest,
    CreateMigrationPolicyRequest,
)
from app.core.auth import AuthenticatedPrincipal, get_current_principal
from app.core.errors import AuthorizationError, NotFoundError
from app.db.base import Base
from app.modules.discovery import DiscoveryService, DiscoveryTargetCreate, DiscoveryTargetType
from app.modules.migration_engine import (
    DEFAULT_CRYPTO_AGILITY_PROFILE,
    DEFAULT_MIGRATION_POLICY,
    CreateMigrationPlanRequest,
    MigrationAssessmentRequest,
    MigrationPlanningService,
    MigrationPlanStatus,
    RefreshMigrationPlanRequest,
    ResolveMigrationBlockerRequest,
    TransitionMigrationPlanRequest,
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
        tables=[Base.metadata.tables[name] for name in _ALL_TABLES],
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
    subject: str = "mig-architect",
    permissions: tuple[str, ...] = (
        "migration:policy:write",
        "migration:policy:read",
        "migration:plan:write",
        "migration:plan:read",
        "migration:plan:update",
    ),
) -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(
        subject=subject,
        tenant_id=tenant_id,
        roles=frozenset({"pqc-migration-architect"}),
        permissions=frozenset(permissions),
        issuer="https://auth.qshield.test",
        expires_at=datetime.now(UTC) + timedelta(minutes=15),
        token_id="jti-migration-api-test",
    )


def _find_route(path: str, method: str) -> APIRoute:
    full_path = f"/migrations{path}" if not path.startswith("/migrations") else path
    for route in migration_router.routes:
        if (
            isinstance(route, APIRoute)
            and route.path == full_path
            and route.methods is not None
            and method in route.methods
        ):
            return route
    raise AssertionError(f"Route {method} {full_path} not registered on migration_router")


def _seed_snapshot(db: Session, *, tenant_id: str, name: str) -> UUID:
    discovery = DiscoveryService(db)
    target = discovery.register_target(
        tenant_id=tenant_id,
        target_in=DiscoveryTargetCreate(
            name=name,
            target_type=DiscoveryTargetType.TLS_CONFIG,
            target_identifier=f"{name}.internal",
            is_authorized=True,
        ),
        actor_id="seed",
        session=db,
    )
    res = discovery.discover_offline(
        tenant_id=tenant_id,
        target_id=target.target_id,
        source_kind=DiscoveryTargetType.TLS_CONFIG,
        payload=json.dumps(
            {
                "format": "nginx",
                "server_name": f"{name}.internal",
                "protocols": ["TLSv1.3"],
                "ciphers": ["TLS_AES_256_GCM_SHA384"],
            }
        ),
        source_location=f"{name}/nginx.conf",
        actor_id="seed",
        session=db,
    )
    return res.snapshot.snapshot_id


@pytest.mark.unit
def test_openapi_registers_all_migration_endpoints_with_bearer_security() -> None:
    app = FastAPI()
    app.include_router(api_v1_router, prefix="/api/v1")
    schema = app.openapi()
    paths = schema["paths"]

    expected = {
        "/api/v1/migrations/policies": {"post", "get"},
        "/api/v1/migrations/policies/{policy_id}": {"get"},
        "/api/v1/migrations/agility-profiles": {"post", "get"},
        "/api/v1/migrations/agility-profiles/{profile_id}": {"get"},
        "/api/v1/migrations/assess": {"post"},
        "/api/v1/migrations/plans": {"post", "get"},
        "/api/v1/migrations/plans/compare": {"get"},
        "/api/v1/migrations/plans/{plan_id}": {"get"},
        "/api/v1/migrations/plans/{plan_id}/transition": {"post"},
        "/api/v1/migrations/plans/{plan_id}/refresh": {"post"},
        "/api/v1/migrations/plans/{plan_id}/check-staleness": {"post"},
        "/api/v1/migrations/plans/{plan_id}/versions": {"get"},
        "/api/v1/migrations/plans/{plan_id}/decisions": {"get"},
        "/api/v1/migrations/plans/{plan_id}/dependencies": {"get"},
        "/api/v1/migrations/plans/{plan_id}/blockers": {"get"},
        "/api/v1/migrations/plans/{plan_id}/blockers/{blocker_id}/resolve": {"post"},
    }
    for path, methods in expected.items():
        assert path in paths, f"Missing OpenAPI path {path}"
        for method in methods:
            assert method in paths[path]
            assert paths[path][method].get("security"), f"Missing security on {method} {path}"


@pytest.mark.unit
@pytest.mark.security
@pytest.mark.parametrize(
    ("path", "method", "required_permission", "denied_permissions"),
    [
        ("/policies", "POST", "migration:policy:write", ("migration:policy:read",)),
        ("/policies", "GET", "migration:policy:read", ("migration:policy:write",)),
        ("/policies/{policy_id}", "GET", "migration:policy:read", ("migration:plan:read",)),
        ("/agility-profiles", "POST", "migration:policy:write", ("migration:policy:read",)),
        ("/agility-profiles", "GET", "migration:policy:read", ("migration:policy:write",)),
        (
            "/agility-profiles/{profile_id}",
            "GET",
            "migration:policy:read",
            ("migration:plan:read",),
        ),
        ("/assess", "POST", "migration:plan:write", ("migration:plan:read",)),
        ("/plans", "POST", "migration:plan:write", ("migration:plan:read",)),
        ("/plans", "GET", "migration:plan:read", ("migration:plan:write",)),
        ("/plans/compare", "GET", "migration:plan:read", ("migration:plan:write",)),
        ("/plans/{plan_id}", "GET", "migration:plan:read", ("migration:plan:write",)),
        ("/plans/{plan_id}/transition", "POST", "migration:plan:update", ("migration:plan:read",)),
        ("/plans/{plan_id}/refresh", "POST", "migration:plan:update", ("migration:plan:write",)),
        (
            "/plans/{plan_id}/check-staleness",
            "POST",
            "migration:plan:update",
            ("migration:plan:read",),
        ),
        ("/plans/{plan_id}/versions", "GET", "migration:plan:read", ("migration:plan:write",)),
        ("/plans/{plan_id}/decisions", "GET", "migration:plan:read", ("migration:plan:write",)),
        ("/plans/{plan_id}/dependencies", "GET", "migration:plan:read", ("migration:plan:write",)),
        ("/plans/{plan_id}/blockers", "GET", "migration:plan:read", ("migration:plan:write",)),
        (
            "/plans/{plan_id}/blockers/{blocker_id}/resolve",
            "POST",
            "migration:plan:update",
            ("migration:plan:read",),
        ),
    ],
)
def test_migration_endpoints_enforce_explicit_rbac_permissions(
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
    assert matched, f"Missing permission dependency on {method} {path}"


@pytest.mark.unit
def test_migration_api_end_to_end_handlers_and_tenant_isolation(db_session: Session) -> None:
    service = MigrationPlanningService()
    alpha = _make_principal(tenant_id="tenant-alpha")
    beta = _make_principal(tenant_id="tenant-beta")

    alpha_snap = _seed_snapshot(db_session, tenant_id="tenant-alpha", name="api-alpha")
    beta_snap = _seed_snapshot(db_session, tenant_id="tenant-beta", name="api-beta")
    assert beta_snap is not None

    pol = create_migration_policy(
        payload=CreateMigrationPolicyRequest(
            policy=DEFAULT_MIGRATION_POLICY.model_copy(update={"policy_version": "1.1.0"})
        ),
        principal=alpha,
        db=db_session,
        service=service,
    )
    prof = create_agility_profile(
        payload=CreateCryptoAgilityProfileRequest(
            profile=DEFAULT_CRYPTO_AGILITY_PROFILE.model_copy(update={"profile_version": "1.1.0"})
        ),
        principal=alpha,
        db=db_session,
        service=service,
    )
    assert (
        list_migration_policies(
            policy_name=None,
            is_active=True,
            limit=50,
            offset=0,
            principal=alpha,
            db=db_session,
            service=service,
        ).total
        == 1
    )
    assert (
        get_migration_policy(
            policy_id=pol.policy_id, principal=alpha, db=db_session, service=service
        ).policy_version
        == "1.1.0"
    )
    assert (
        list_agility_profiles(
            profile_name=None,
            is_active=True,
            limit=50,
            offset=0,
            principal=alpha,
            db=db_session,
            service=service,
        ).total
        == 1
    )
    assert (
        get_agility_profile(
            profile_id=prof.profile_id, principal=alpha, db=db_session, service=service
        ).profile_version
        == "1.1.0"
    )

    preview = assess_migration(
        payload=MigrationAssessmentRequest(
            snapshot_id=alpha_snap,
            policy_id=pol.policy_id,
            agility_profile_id=prof.profile_id,
        ),
        principal=alpha,
        db=db_session,
        service=service,
    )
    assert preview.total_assets_evaluated >= 1

    plan = create_migration_plan(
        payload=CreateMigrationPlanRequest(
            plan_name="API Plan Alpha",
            snapshot_id=alpha_snap,
            policy_id=pol.policy_id,
            agility_profile_id=prof.profile_id,
            request_id="api-plan-1",
        ),
        principal=alpha,
        db=db_session,
        service=service,
    )
    assert (
        list_migration_plans(
            snapshot_id=alpha_snap,
            status_filter=None,
            reassessment_required=None,
            limit=50,
            offset=0,
            principal=alpha,
            db=db_session,
            service=service,
        ).total
        == 1
    )
    assert (
        get_migration_plan(
            plan_id=plan.plan_id, principal=alpha, db=db_session, service=service
        ).plan_id
        == plan.plan_id
    )

    # Transition, refresh, versions, decisions, dependencies, blockers, staleness, compare
    transitioned = transition_migration_plan(
        plan_id=plan.plan_id,
        payload=TransitionMigrationPlanRequest(
            target_status=MigrationPlanStatus.IN_REVIEW,
            reason="api_review",
        ),
        principal=alpha,
        db=db_session,
        service=service,
    )
    assert transitioned.status == MigrationPlanStatus.IN_REVIEW

    refreshed = refresh_migration_plan(
        plan_id=plan.plan_id,
        payload=RefreshMigrationPlanRequest(change_summary="v2 check", request_id="api-ref-2"),
        principal=alpha,
        db=db_session,
        service=service,
    )
    assert refreshed.current_version == 2

    versions = list_migration_plan_versions(
        plan_id=plan.plan_id, limit=50, offset=0, principal=alpha, db=db_session, service=service
    )
    assert versions.total == 2

    decisions = list_migration_decisions(
        plan_id=plan.plan_id,
        version_number=None,
        decision=None,
        stage=None,
        limit=50,
        offset=0,
        principal=alpha,
        db=db_session,
        service=service,
    )
    assert decisions.total >= 1

    graph = get_migration_dependency_graph(
        plan_id=plan.plan_id, version_number=None, principal=alpha, db=db_session, service=service
    )
    assert graph.snapshot_id == alpha_snap

    blockers = list_migration_blockers(
        plan_id=plan.plan_id,
        version_number=None,
        severity=None,
        category=None,
        is_resolved=None,
        limit=50,
        offset=0,
        principal=alpha,
        db=db_session,
        service=service,
    )
    assert blockers.total >= 0

    staleness = check_migration_plan_staleness(
        plan_id=plan.plan_id, principal=alpha, db=db_session, service=service
    )
    assert staleness.reassessment_required is False

    comparison = compare_migration_plans(
        baseline_plan_id=plan.plan_id,
        target_plan_id=plan.plan_id,
        baseline_version=1,
        target_version=2,
        principal=alpha,
        db=db_session,
        service=service,
    )
    assert comparison.baseline_version == 1
    assert comparison.target_version == 2

    # Tenant beta cannot access alpha policies, profiles, snapshots, or plans -> 404
    for call in (
        lambda: get_migration_policy(
            policy_id=pol.policy_id, principal=beta, db=db_session, service=service
        ),
        lambda: get_agility_profile(
            profile_id=prof.profile_id, principal=beta, db=db_session, service=service
        ),
        lambda: get_migration_plan(
            plan_id=plan.plan_id, principal=beta, db=db_session, service=service
        ),
        lambda: assess_migration(
            payload=MigrationAssessmentRequest(snapshot_id=alpha_snap),
            principal=beta,
            db=db_session,
            service=service,
        ),
    ):
        with pytest.raises(NotFoundError):
            call()


@pytest.mark.unit
@pytest.mark.security
def test_migration_api_contracts_reject_mass_assignment_and_invalid_selectors() -> None:
    with pytest.raises(ValidationError):
        CreateMigrationPlanRequest.model_validate(
            {"plan_name": "p", "snapshot_id": str(uuid4()), "tenant_id": "spoofed"}
        )
    with pytest.raises(ValidationError):
        CreateMigrationPolicyRequest.model_validate(
            {"policy": DEFAULT_MIGRATION_POLICY.model_dump(mode="json"), "extra": True}
        )
    with pytest.raises(ValidationError):
        CreateCryptoAgilityProfileRequest.model_validate(
            {"profile": DEFAULT_CRYPTO_AGILITY_PROFILE.model_dump(mode="json"), "extra": True}
        )
    same_id = uuid4()
    with pytest.raises(ValidationError, match="against itself"):
        compare_migration_plans(
            baseline_plan_id=same_id,
            target_plan_id=same_id,
            baseline_version=1,
            target_version=1,
            principal=_make_principal(),
            db=None,  # type: ignore[arg-type]
            service=MigrationPlanningService(),
        )


@pytest.mark.unit
@pytest.mark.security
def test_migration_api_bounded_assess_paginated_dependencies_and_blocker_resolution(
    db_session: Session,
) -> None:
    from app.core.errors import ConflictError
    from app.domain.types import (
        CryptographicMode,
        PrimitiveRole,
        QuantumReadinessStatus,
        RiskSeverity,
    )
    from app.modules.discovery import CryptoAssetType
    from app.modules.discovery.models import CryptoAssetModel

    service = MigrationPlanningService()
    alpha = _make_principal(tenant_id="tenant-alpha")
    beta = _make_principal(tenant_id="tenant-beta")
    snap_id = _seed_snapshot(db_session, tenant_id="tenant-alpha", name="bounded-gw")

    now = datetime.now(UTC)
    for i in range(60):
        db_session.add(
            CryptoAssetModel(
                tenant_id="tenant-alpha",
                snapshot_id=snap_id,
                asset_type=CryptoAssetType.ALGORITHM.value,
                source_type="tls_config",
                source_location=f"svc-{i}/nginx.conf",
                observed_at=now,
                is_inferred=False,
                raw_algorithm_name="X25519",
                normalized_algorithm="X25519",
                primitive_role=PrimitiveRole.KEY_AGREEMENT.value,
                cryptographic_mode=CryptographicMode.CLASSICAL.value,
                parameter_set="X25519",
                readiness=QuantumReadinessStatus.QUANTUM_VULNERABLE.value,
                severity=RiskSeverity.HIGH.value,
                rationale="X25519",
                evidence_metadata={"migration_constraints": [f"vendor-{i}"]} if i == 0 else {},
            )
        )
    db_session.commit()

    # M3: /assess bounds inline items and exposes explicit truncation flags
    bounded = assess_migration(
        payload=MigrationAssessmentRequest(snapshot_id=snap_id),
        include_details=True,
        max_inline_items=10,
        principal=alpha,
        db=db_session,
        service=service,
    )
    assert bounded.total_assets_evaluated >= 61
    assert len(bounded.decisions) == 10
    assert bounded.decisions_truncated is True

    plan = create_migration_plan(
        payload=CreateMigrationPlanRequest(
            plan_name="Bounded API Plan",
            snapshot_id=snap_id,
            request_id="bounded-plan-1",
        ),
        principal=alpha,
        db=db_session,
        service=service,
    )

    # M3: /dependencies paginates cleanly and never silently truncates
    dep_page1 = get_migration_dependency_graph(
        plan_id=plan.plan_id,
        version_number=None,
        edge_limit=10,
        edge_offset=0,
        principal=alpha,
        db=db_session,
        service=service,
    )
    assert len(dep_page1.edges) == 10
    assert dep_page1.total_edges is not None and dep_page1.total_edges >= 60
    assert dep_page1.edges_truncated is True

    # L3: /blockers/{id}/resolve works for eligible blocker and enforces tenant isolation
    blks = list_migration_blockers(
        plan_id=plan.plan_id,
        version_number=None,
        severity=None,
        category=None,
        is_resolved=False,
        limit=50,
        offset=0,
        principal=alpha,
        db=db_session,
        service=service,
    )
    target_blk = next(b for b in blks.items if "vendor-0" in b.title)
    assert target_blk.blocker_id is not None

    with pytest.raises(NotFoundError):
        resolve_migration_blocker(
            plan_id=plan.plan_id,
            blocker_id=target_blk.blocker_id,
            payload=ResolveMigrationBlockerRequest(
                resolution_rationale="Cross-tenant override attempt",
                resolution_evidence_refs=("ticket://x",),
            ),
            principal=beta,
            db=db_session,
            service=service,
        )

    res_blk = resolve_migration_blocker(
        plan_id=plan.plan_id,
        blocker_id=target_blk.blocker_id,
        payload=ResolveMigrationBlockerRequest(
            resolution_rationale="Confirmed vendor firmware upgrade completed.",
            resolution_evidence_refs=("ticket://PQC-900",),
            request_id="api-resolve-blk-1",
        ),
        principal=alpha,
        db=db_session,
        service=service,
    )
    assert res_blk.is_resolved is True
    with pytest.raises(ConflictError):
        resolve_migration_blocker(
            plan_id=plan.plan_id,
            blocker_id=target_blk.blocker_id,
            payload=ResolveMigrationBlockerRequest(
                resolution_rationale="Duplicate resolve call",
                resolution_evidence_refs=("ticket://PQC-900",),
            ),
            principal=alpha,
            db=db_session,
            service=service,
        )
