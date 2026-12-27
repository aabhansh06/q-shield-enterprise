"""Unit tests for HNDL Risk Engine persistence, constraints, and service orchestration."""

from __future__ import annotations

import json
from collections.abc import Generator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from pydantic import ValidationError
from sqlalchemy import create_engine, event, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.core.errors import ConflictError, NotFoundError, ValidationDomainError
from app.db.base import Base
from app.domain.types import (
    CorrelationContext,
    CryptographicMode,
    ModuleName,
    PrimitiveRole,
    QuantumReadinessStatus,
    RiskSeverity,
)
from app.modules.audit.contracts import AuditEventInput, AuditEventRecord
from app.modules.discovery import (
    CryptoAssetType,
    DiscoveryService,
    DiscoveryTargetCreate,
    DiscoveryTargetType,
)
from app.modules.discovery.models import CryptoAssetModel
from app.modules.risk_engine import (
    DEFAULT_HNDL_BASELINE_POLICY,
    MAX_HNDL_ASSET_CONTEXTS,
    MAX_HNDL_SNAPSHOT_ASSETS,
    AssetBusinessContextInput,
    AssetCriticalityTier,
    DataSensitivityTier,
    ExternalExposureLevel,
    HndlAssessmentStatus,
    HndlReassessmentRequest,
    HndlRiskAssessmentRequest,
    HndlRiskPolicyRepository,
    HndlRiskService,
    SeverityThresholds,
)
from app.modules.risk_engine.models import (
    HndlAssetRiskFindingModel,
    HndlRiskAssessmentModel,
    HndlRiskPolicyModel,
)

_RISK_TABLES = (
    "discovery_targets",
    "discovery_jobs",
    "cbom_snapshots",
    "crypto_assets",
    "hndl_risk_policies",
    "hndl_risk_assessments",
    "hndl_asset_risk_findings",
)


class _SpyAuditPort:
    def __init__(self) -> None:
        self.events: list[tuple[AuditEventInput, CorrelationContext]] = []

    def record_event(
        self,
        event_input: AuditEventInput,
        *,
        context: CorrelationContext,
    ) -> AuditEventRecord:
        self.events.append((event_input, context))
        return AuditEventRecord(
            event_id=uuid4(),
            recorded_at=datetime.now(UTC),
            source_module=event_input.source_module,
            action=event_input.action,
            resource_type=event_input.resource_type,
            resource_id=event_input.resource_id,
            outcome=event_input.outcome,
            correlation=context,
            metadata=dict(event_input.metadata),
            integrity_hash_sha256="0" * 64,
        )


@pytest.fixture
def db_session() -> Generator[Session, None, None]:
    """Isolated SQLite DB enforcing composite FKs and PostgreSQL string CHECK UDFs."""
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


def _seed_snapshot(
    db: Session,
    *,
    tenant_id: str = "tenant-alpha",
    target_name: str = "edge-tls",
    tls_payload: dict[str, Any] | None = None,
) -> tuple[UUID, UUID, list[UUID]]:
    discovery = DiscoveryService(db)
    target = discovery.register_target(
        tenant_id=tenant_id,
        target_in=DiscoveryTargetCreate(
            name=target_name,
            target_type=DiscoveryTargetType.TLS_CONFIG,
            target_identifier=f"{target_name}.example.internal",
            is_authorized=True,
        ),
        actor_id="seed-actor",
        session=db,
    )
    payload = tls_payload or {
        "format": "nginx",
        "server_name": "edge.example.internal",
        "protocols": ["TLSv1.3"],
        "curves": ["X25519"],
        "ciphers": ["TLS_AES_256_GCM_SHA384"],
    }
    result = discovery.discover_offline(
        tenant_id=tenant_id,
        target_id=target.target_id,
        source_kind=DiscoveryTargetType.TLS_CONFIG,
        payload=json.dumps(payload),
        source_location=f"{target_name}/nginx.conf",
        actor_id="seed-actor",
        session=db,
    )
    assets = discovery.list_assets(
        tenant_id=tenant_id,
        snapshot_id=result.snapshot.snapshot_id,
        limit=200,
        offset=0,
        session=db,
    )
    asset_ids = [asset.asset_id for asset in assets]
    return target.target_id, result.snapshot.snapshot_id, asset_ids


def test_alembic_migration_20261216_0006_head_and_chain() -> None:
    backend_dir = Path(__file__).resolve().parents[2]
    cfg = Config(str(backend_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend_dir / "migrations"))
    script = ScriptDirectory.from_config(cfg)
    heads = script.get_heads()
    assert len(heads) == 1
    revisions = {rev.revision for rev in script.walk_revisions()}
    assert "20261216_0006" in revisions
    rev6 = script.get_revision("20261216_0006")
    assert rev6 is not None
    assert rev6.down_revision == "20261216_0005"
    rev5 = script.get_revision("20261216_0005")
    assert rev5 is not None
    assert rev5.down_revision == "20261216_0004"


def test_policy_partial_unique_index_and_version_history(db_session: Session) -> None:
    service = HndlRiskService(db_session)
    v1_cfg = DEFAULT_HNDL_BASELINE_POLICY.model_copy(update={"policy_version": "1.0.0"})
    v2_cfg = DEFAULT_HNDL_BASELINE_POLICY.model_copy(
        update={
            "policy_version": "2.0.0",
            "thresholds": SeverityThresholds(
                critical_min=75.0, high_min=55.0, medium_min=30.0, low_min=10.0
            ),
        }
    )

    p1 = service.create_policy_version(tenant_id="tenant-alpha", policy=v1_cfg, actor_id="admin-1")
    p2 = service.create_policy_version(tenant_id="tenant-alpha", policy=v2_cfg, actor_id="admin-1")

    refreshed_p1 = service.get_policy(policy_id=p1.policy_id, tenant_id="tenant-alpha")
    refreshed_p2 = service.get_policy(policy_id=p2.policy_id, tenant_id="tenant-alpha")
    assert refreshed_p1.is_active is False
    assert refreshed_p2.is_active is True

    # Direct DB insert violating partial unique index must fail and rollback cleanly
    dup_active = HndlRiskPolicyModel(
        tenant_id="tenant-alpha",
        policy_name=p2.policy_name,
        policy_version="2.0.1",
        methodology_version=p2.methodology_version,
        is_active=True,
        policy_config=v2_cfg.model_dump(mode="json"),
    )
    db_session.add(dup_active)
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()

    # Duplicate version fails with ConflictError inside repository without deactivating p2
    with pytest.raises(ConflictError):
        service.create_policy_version(tenant_id="tenant-alpha", policy=v2_cfg, actor_id="admin-1")
    assert service.get_policy(policy_id=p2.policy_id, tenant_id="tenant-alpha").is_active is True

    # Historical inactive version remains queryable and tenant-isolated
    assert service.count_policies(tenant_id="tenant-alpha") == 2
    assert service.count_policies(tenant_id="tenant-beta") == 0
    with pytest.raises(NotFoundError):
        service.get_policy(policy_id=p1.policy_id, tenant_id="tenant-beta")


def test_database_composite_foreign_keys_and_score_bounds(db_session: Session) -> None:
    _, alpha_snap, alpha_assets = _seed_snapshot(db_session, tenant_id="tenant-alpha")
    _, beta_snap, _ = _seed_snapshot(db_session, tenant_id="tenant-beta", target_name="beta-tls")

    repo = HndlRiskPolicyRepository(db_session)
    beta_policy = repo.create_policy_version(
        tenant_id="tenant-beta",
        policy_name="beta-policy",
        policy_version="1.0.0",
        methodology_version="hndl-risk-v1.0.0",
        policy_config=DEFAULT_HNDL_BASELINE_POLICY.model_dump(mode="json"),
    )
    db_session.commit()

    # Cross-tenant policy FK violation rejected at DB level
    bad_policy_assess = HndlRiskAssessmentModel(
        tenant_id="tenant-alpha",
        snapshot_id=alpha_snap,
        target_asset_id=None,
        assessment_scope="snapshot",
        policy_id=beta_policy.id,
        policy_name="beta-policy",
        policy_version="1.0.0",
        methodology_version="hndl-risk-v1.0.0",
        policy_snapshot=DEFAULT_HNDL_BASELINE_POLICY.model_dump(mode="json"),
        status="completed",
        request_id="req-bad-policy-fk",
        total_assets_in_scope=1,
        assessed_asset_count=1,
        failed_asset_count=0,
        summary_dimensions={},
        risk_summary={},
        methodology_metadata={},
        standards_references=[],
    )
    db_session.add(bad_policy_assess)
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()

    # Cross-tenant snapshot FK violation rejected at DB level
    bad_snap_assess = HndlRiskAssessmentModel(
        tenant_id="tenant-alpha",
        snapshot_id=beta_snap,
        target_asset_id=None,
        assessment_scope="snapshot",
        policy_id=None,
        policy_name="default",
        policy_version="1.0.0",
        methodology_version="hndl-risk-v1.0.0",
        policy_snapshot=DEFAULT_HNDL_BASELINE_POLICY.model_dump(mode="json"),
        status="completed",
        request_id="req-bad-snap-fk",
        total_assets_in_scope=1,
        assessed_asset_count=1,
        failed_asset_count=0,
        summary_dimensions={},
        risk_summary={},
        methodology_metadata={},
        standards_references=[],
    )
    db_session.add(bad_snap_assess)
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()

    # Valid parent assessment + out-of-range CHECK violation on finding rejected at DB level
    valid_assess = HndlRiskAssessmentModel(
        tenant_id="tenant-alpha",
        snapshot_id=alpha_snap,
        target_asset_id=None,
        assessment_scope="snapshot",
        policy_id=None,
        policy_name="default",
        policy_version="1.0.0",
        methodology_version="hndl-risk-v1.0.0",
        policy_snapshot=DEFAULT_HNDL_BASELINE_POLICY.model_dump(mode="json"),
        status="completed",
        request_id="req-valid-check",
        total_assets_in_scope=1,
        assessed_asset_count=1,
        failed_asset_count=0,
        summary_dimensions={},
        risk_summary={},
        methodology_metadata={},
        standards_references=[],
    )
    db_session.add(valid_assess)
    db_session.flush()

    invalid_score_finding = HndlAssetRiskFindingModel(
        tenant_id="tenant-alpha",
        assessment_id=valid_assess.id,
        snapshot_id=alpha_snap,
        asset_id=alpha_assets[0],
        source_type="tls_config",
        source_location="edge/tls.conf",
        exposure_category="key_establishment_confidentiality",
        normalized_algorithm="X25519",
        primitive_role="key_agreement",
        cryptographic_mode="classical",
        readiness="quantum_vulnerable",
        overall_severity="high",
        confidence_level="high",
        quantum_vulnerability_score=105.0,
        hndl_data_exposure_score=50.0,
        business_impact_score=50.0,
        migration_urgency_score=50.0,
        confidence_score=90.0,
        dimension_scores={},
        confidentiality_evaluation={},
        factors=[],
        recommendations=[],
        missing_evidence=[],
        conflicting_evidence=[],
        assumptions=[],
        evidence_refs=[],
        standards_references=[],
        evidence_metadata={},
    )
    db_session.add(invalid_score_finding)
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()


def test_service_snapshot_pagination_beyond_200_assets_and_asset_cap(db_session: Session) -> None:
    target_id, snap_id, initial_assets = _seed_snapshot(db_session, tenant_id="tenant-alpha")
    extra_needed = 215 - len(initial_assets)
    now = datetime.now(UTC)
    for idx in range(extra_needed):
        db_session.add(
            CryptoAssetModel(
                tenant_id="tenant-alpha",
                snapshot_id=snap_id,
                asset_type=CryptoAssetType.ALGORITHM.value,
                source_type="tls_config",
                source_location=f"svc-{idx}.internal/tls.conf",
                observed_at=now,
                is_inferred=False,
                inference_basis=None,
                raw_algorithm_name="X25519",
                oid_or_iana_id="0x001D",
                normalized_algorithm="X25519",
                algorithm_family="ECDH",
                primitive_role=PrimitiveRole.KEY_AGREEMENT.value,
                cryptographic_mode=CryptographicMode.CLASSICAL.value,
                parameter_set="X25519",
                readiness=QuantumReadinessStatus.QUANTUM_VULNERABLE.value,
                severity=RiskSeverity.HIGH.value,
                rationale="Bulk inventory asset.",
                evidence_metadata={},
            )
        )
    db_session.commit()

    service = HndlRiskService(db_session)
    assessment = service.create_assessment(
        tenant_id="tenant-alpha",
        request=HndlRiskAssessmentRequest(
            snapshot_id=snap_id,
            default_context=AssetBusinessContextInput(
                data_sensitivity=DataSensitivityTier.CONFIDENTIAL,
                confidentiality_lifetime_years=10.0,
                asset_criticality=AssetCriticalityTier.HIGH,
                external_exposure=ExternalExposureLevel.PUBLIC_INTERNET,
            ),
            request_id="req-bulk-215",
        ),
        actor_id="analyst-1",
    )
    assert target_id is not None
    assert assessment.status == HndlAssessmentStatus.COMPLETED
    assert assessment.total_assets_in_scope == 215
    assert assessment.assessed_asset_count == 215
    assert (
        service.count_findings(assessment_id=assessment.assessment_id, tenant_id="tenant-alpha")
        == 215
    )

    # Snapshot cap guard rejects snapshots exceeding configured bound cleanly
    capped_service = HndlRiskService(db_session, max_snapshot_assets=50)
    with pytest.raises(ValidationDomainError, match=r"maximum HNDL assessment limit \(50\)"):
        capped_service.create_assessment(
            tenant_id="tenant-alpha",
            request=HndlRiskAssessmentRequest(snapshot_id=snap_id, request_id="req-over-cap"),
        )


def test_service_idempotency_partial_failure_reassessment_and_comparison(
    db_session: Session,
) -> None:
    spy_audit = _SpyAuditPort()
    _, snap_1, assets_1 = _seed_snapshot(
        db_session,
        tenant_id="tenant-alpha",
        target_name="gateway-v1",
        tls_payload={
            "format": "nginx",
            "server_name": "gw.internal",
            "protocols": ["TLSv1.3"],
            "curves": ["X25519"],
            "ciphers": ["TLS_AES_256_GCM_SHA384"],
        },
    )
    _, snap_2, _ = _seed_snapshot(
        db_session,
        tenant_id="tenant-alpha",
        target_name="gateway-v2",
        tls_payload={
            "format": "nginx",
            "server_name": "gw.internal",
            "protocols": ["TLSv1.3"],
            "curves": ["X25519MLKEM768"],
            "ciphers": ["TLS_AES_256_GCM_SHA384"],
        },
    )

    service = HndlRiskService(db_session, audit_port=spy_audit)
    first = service.create_assessment(
        tenant_id="tenant-alpha",
        request=HndlRiskAssessmentRequest(
            snapshot_id=snap_1,
            default_context=AssetBusinessContextInput(
                data_sensitivity=DataSensitivityTier.CRITICAL_REGULATED,
                confidentiality_lifetime_years=15.0,
                asset_criticality=AssetCriticalityTier.CRITICAL,
                external_exposure=ExternalExposureLevel.PUBLIC_INTERNET,
            ),
            request_id="req-idem-1",
        ),
        actor_id="sec-eng",
    )
    assert first.status == HndlAssessmentStatus.COMPLETED

    # Duplicate request_id rejected with ConflictError
    with pytest.raises(ConflictError):
        service.create_assessment(
            tenant_id="tenant-alpha",
            request=HndlRiskAssessmentRequest(snapshot_id=snap_1, request_id="req-idem-1"),
        )

    # Historical policy snapshot preserved even after newer stricter policy becomes active
    stricter = DEFAULT_HNDL_BASELINE_POLICY.model_copy(
        update={
            "policy_version": "2.0.0",
            "thresholds": SeverityThresholds(
                critical_min=70.0, high_min=50.0, medium_min=25.0, low_min=10.0
            ),
        }
    )
    p2 = service.create_policy_version(tenant_id="tenant-alpha", policy=stricter, actor_id="admin")
    assert (
        service.get_assessment(
            assessment_id=first.assessment_id, tenant_id="tenant-alpha"
        ).policy_version
        == "1.0.0"
    )

    # Reassess under stricter policy + lower lifetime -> parent lineage & audit event emitted
    reassessed = service.reassess(
        tenant_id="tenant-alpha",
        source_assessment_id=first.assessment_id,
        request=HndlReassessmentRequest(
            policy_id=p2.policy_id,
            default_context=AssetBusinessContextInput(
                data_sensitivity=DataSensitivityTier.INTERNAL,
                confidentiality_lifetime_years=1.0,
                asset_criticality=AssetCriticalityTier.LOW,
                external_exposure=ExternalExposureLevel.INTERNAL_ISOLATED,
            ),
            reason="post_retention_review",
            request_id="req-reassess-1",
        ),
        actor_id="sec-eng",
    )
    assert reassessed.parent_assessment_id == first.assessment_id
    assert reassessed.reassessment_reason == "post_retention_review"
    actions = [evt.action for evt, _ in spy_audit.events]
    assert "hndl_assessment_completed" in actions
    assert "hndl_assessment_reassessed" in actions
    assert "hndl_risk_status_changed" in actions

    # Historical comparison between first (snap_1) and second (snap_2 hybrid) assessments
    second = service.create_assessment(
        tenant_id="tenant-alpha",
        request=HndlRiskAssessmentRequest(
            snapshot_id=snap_2,
            default_context=AssetBusinessContextInput(
                data_sensitivity=DataSensitivityTier.CRITICAL_REGULATED,
                confidentiality_lifetime_years=15.0,
                asset_criticality=AssetCriticalityTier.CRITICAL,
                external_exposure=ExternalExposureLevel.PUBLIC_INTERNET,
            ),
            request_id="req-snap-2",
        ),
    )
    diff = service.compare_assessments(
        tenant_id="tenant-alpha",
        baseline_assessment_id=first.assessment_id,
        target_assessment_id=second.assessment_id,
    )
    assert diff.policy_changed is True
    assert diff.baseline_assessment_id == first.assessment_id
    assert diff.target_assessment_id == second.assessment_id
    assert HndlDimensionName_keys_present(diff.dimension_deltas)

    # Partial failure hook: fail one specific asset cleanly without corrupting others
    fail_id = assets_1[0]

    def _flaky_hook(asset: Any, policy: Any, ctx: Any) -> Any:
        if asset.asset_id == fail_id:
            raise RuntimeError("Injected single-asset evaluation fault")
        return service._engine.assess_asset(asset, policy=policy, context=ctx)

    flaky_service = HndlRiskService(db_session, asset_evaluator_hook=_flaky_hook)
    partial = flaky_service.create_assessment(
        tenant_id="tenant-alpha",
        request=HndlRiskAssessmentRequest(snapshot_id=snap_1, request_id="req-partial-fail"),
    )
    assert partial.status == HndlAssessmentStatus.PARTIAL_FAILURE
    assert partial.failed_asset_count == 1
    assert partial.assessed_asset_count == len(assets_1) - 1
    assert partial.error_summary is not None

    # HndlRiskPort boundary summary + tenant isolation
    summary = service.get_assessment_summary(
        first.assessment_id,
        tenant_id="tenant-alpha",
        context=CorrelationContext(request_id="corr-1", actor_id="port-caller"),
    )
    assert summary is not None
    assert summary.assessment_id == first.assessment_id
    assert (
        service.get_assessment_summary(
            first.assessment_id,
            tenant_id="tenant-beta",
            context=CorrelationContext(request_id="corr-2"),
        )
        is None
    )

    # Cross-tenant assessment request against tenant-alpha snapshot returns NotFoundError
    with pytest.raises(NotFoundError):
        service.create_assessment(
            tenant_id="tenant-beta",
            request=HndlRiskAssessmentRequest(snapshot_id=snap_1, request_id="req-cross-tenant"),
        )

    # Verify DB assessment rows remain strictly scoped
    alpha_rows = list(
        db_session.scalars(
            select(HndlRiskAssessmentModel).where(
                HndlRiskAssessmentModel.tenant_id == "tenant-alpha"
            )
        ).all()
    )
    assert len(alpha_rows) >= 4
    assert ModuleName.RISK_ENGINE.value in {evt.source_module.value for evt, _ in spy_audit.events}


def test_m1_no_n_plus_one_select_queries_and_bounded_response_payload(
    db_session: Session,
) -> None:
    """Verify M1: 250-asset assessment executes O(1) SELECTs and compact bounded summary."""
    _, snap_id, initial_assets = _seed_snapshot(db_session, tenant_id="tenant-alpha")
    now = datetime.now(UTC)
    for idx in range(250 - len(initial_assets)):
        db_session.add(
            CryptoAssetModel(
                tenant_id="tenant-alpha",
                snapshot_id=snap_id,
                asset_type=CryptoAssetType.ALGORITHM.value,
                source_type="tls_config",
                source_location=f"bulk-{idx}.internal/nginx.conf",
                observed_at=now,
                is_inferred=False,
                raw_algorithm_name="X25519",
                normalized_algorithm="X25519",
                primitive_role=PrimitiveRole.KEY_AGREEMENT.value,
                cryptographic_mode=CryptographicMode.CLASSICAL.value,
                parameter_set="X25519",
                readiness=QuantumReadinessStatus.QUANTUM_VULNERABLE.value,
                severity=RiskSeverity.HIGH.value,
                rationale="Bulk query check asset.",
                evidence_metadata={},
            )
        )
    db_session.commit()

    select_statements: list[str] = []
    sa_engine = db_session.get_bind()

    def _track_selects(
        _conn: Any, _cursor: Any, statement: str, *_args: Any, **_kwargs: Any
    ) -> None:
        if statement.lstrip().upper().startswith("SELECT"):
            select_statements.append(statement)

    event.listen(sa_engine, "before_cursor_execute", _track_selects)
    try:
        service = HndlRiskService(db_session)
        created = service.create_assessment(
            tenant_id="tenant-alpha",
            request=HndlRiskAssessmentRequest(snapshot_id=snap_id, request_id="req-m1-250"),
        )
    finally:
        event.remove(sa_engine, "before_cursor_execute", _track_selects)

    assert created.assessed_asset_count == 250
    assert created.findings == ()
    assert len(created.model_dump_json().encode("utf-8")) < 32_768
    # Bounded O(1) SELECTs regardless of 250 finding rows (zero per-row db.refresh SELECTs).
    assert len(select_statements) <= 12

    # Explicitly requesting inline findings > 200 fails safely directing to paginated API.
    with pytest.raises(ValidationDomainError, match="inline"):
        service.get_assessment(
            assessment_id=created.assessment_id,
            tenant_id="tenant-alpha",
            include_findings=True,
        )
    page1 = service.list_findings(
        assessment_id=created.assessment_id,
        tenant_id="tenant-alpha",
        limit=100,
        offset=0,
    )
    assert len(page1) == 100


def test_m2_cross_snapshot_comparison_and_duplicate_logical_identities(
    db_session: Session,
) -> None:
    """Verify M2: cross-snapshot compare matches equivalent, changed, new, and duplicate items."""
    _, snap_1, _ = _seed_snapshot(db_session, tenant_id="tenant-alpha", target_name="edge-cmp-1")
    _, snap_2, _ = _seed_snapshot(db_session, tenant_id="tenant-alpha", target_name="edge-cmp-2")

    # Align source_locations between snap_1 and snap_2 to simulate successive scans of 1 target.
    now = datetime.now(UTC)
    for snap in (snap_1, snap_2):
        existing = list(
            db_session.scalars(
                select(CryptoAssetModel).where(CryptoAssetModel.snapshot_id == snap)
            ).all()
        )
        for row in existing:
            db_session.delete(row)
        db_session.flush()

    # Snap 1: X25519 (kept unchanged), RSA-2048 (removed), and duplicate logical RSA-3072 x2
    snap1_specs: tuple[
        tuple[str, str, PrimitiveRole, CryptographicMode, QuantumReadinessStatus, str], ...
    ] = (
        (
            "X25519",
            "X25519",
            PrimitiveRole.KEY_AGREEMENT,
            CryptographicMode.CLASSICAL,
            QuantumReadinessStatus.QUANTUM_VULNERABLE,
            "gw/nginx.conf",
        ),
        (
            "RSA",
            "RSA-2048",
            PrimitiveRole.KEY_TRANSPORT,
            CryptographicMode.CLASSICAL,
            QuantumReadinessStatus.QUANTUM_VULNERABLE,
            "legacy/tls.conf",
        ),
        (
            "RSA",
            "RSA-3072",
            PrimitiveRole.KEY_TRANSPORT,
            CryptographicMode.CLASSICAL,
            QuantumReadinessStatus.QUANTUM_VULNERABLE,
            "dup/tls.conf",
        ),
        (
            "RSA",
            "RSA-3072",
            PrimitiveRole.KEY_TRANSPORT,
            CryptographicMode.CLASSICAL,
            QuantumReadinessStatus.QUANTUM_VULNERABLE,
            "dup/tls.conf",
        ),
    )
    for alg, param, role, mode, read, loc in snap1_specs:
        db_session.add(
            CryptoAssetModel(
                tenant_id="tenant-alpha",
                snapshot_id=snap_1,
                asset_type=CryptoAssetType.ALGORITHM.value,
                source_type="tls_config",
                source_location=loc,
                observed_at=now,
                is_inferred=False,
                raw_algorithm_name=alg,
                normalized_algorithm=alg,
                primitive_role=role.value,
                cryptographic_mode=mode.value,
                parameter_set=param,
                readiness=read.value,
                severity=RiskSeverity.HIGH.value,
                rationale="snap1",
                evidence_metadata={},
            )
        )

    # Snap 2: identical X25519 (new UUID), new ML-KEM-768, and only 1 RSA-3072 (ambiguous dup)
    snap2_specs: tuple[
        tuple[str, str, PrimitiveRole, CryptographicMode, QuantumReadinessStatus, str], ...
    ] = (
        (
            "X25519",
            "X25519",
            PrimitiveRole.KEY_AGREEMENT,
            CryptographicMode.CLASSICAL,
            QuantumReadinessStatus.QUANTUM_VULNERABLE,
            "gw/nginx.conf",
        ),
        (
            "ML-KEM-768",
            "ML-KEM-768",
            PrimitiveRole.KEM,
            CryptographicMode.POST_QUANTUM,
            QuantumReadinessStatus.QUANTUM_SAFE,
            "gw/nginx.conf",
        ),
        (
            "RSA",
            "RSA-3072",
            PrimitiveRole.KEY_TRANSPORT,
            CryptographicMode.CLASSICAL,
            QuantumReadinessStatus.QUANTUM_VULNERABLE,
            "dup/tls.conf",
        ),
    )
    for alg, param, role, mode, read, loc in snap2_specs:
        db_session.add(
            CryptoAssetModel(
                tenant_id="tenant-alpha",
                snapshot_id=snap_2,
                asset_type=CryptoAssetType.ALGORITHM.value,
                source_type="tls_config",
                source_location=loc,
                observed_at=now,
                is_inferred=False,
                raw_algorithm_name=alg,
                normalized_algorithm=alg,
                primitive_role=role.value,
                cryptographic_mode=mode.value,
                parameter_set=param,
                readiness=read.value,
                severity=RiskSeverity.HIGH.value,
                rationale="snap2",
                evidence_metadata={},
            )
        )
    db_session.commit()

    service = HndlRiskService(db_session)
    ctx = AssetBusinessContextInput(
        data_sensitivity=DataSensitivityTier.CONFIDENTIAL,
        confidentiality_lifetime_years=10.0,
        asset_criticality=AssetCriticalityTier.HIGH,
        external_exposure=ExternalExposureLevel.PUBLIC_INTERNET,
    )
    a1 = service.create_assessment(
        tenant_id="tenant-alpha",
        request=HndlRiskAssessmentRequest(snapshot_id=snap_1, default_context=ctx, request_id="c1"),
    )
    a2 = service.create_assessment(
        tenant_id="tenant-alpha",
        request=HndlRiskAssessmentRequest(snapshot_id=snap_2, default_context=ctx, request_id="c2"),
    )
    diff = service.compare_assessments(
        tenant_id="tenant-alpha",
        baseline_assessment_id=a1.assessment_id,
        target_assessment_id=a2.assessment_id,
    )
    assert diff.unchanged_count == 1
    assert any(d.normalized_algorithm == "ML-KEM-768" for d in diff.newly_discovered_risks)
    assert any(
        d.normalized_algorithm == "RSA" and d.source_location == "legacy/tls.conf"
        for d in diff.resolved_risks
    )
    # Ambiguous duplicate count across snapshots is flagged safely, not silently guessed
    assert any("Ambiguous duplicate" in d.explanation for d in diff.resolved_risks)


def test_l1_single_asset_loads_sibling_kem_and_m3_summary_count(db_session: Session) -> None:
    """Verify L1 single-asset sibling KEM lookup and M3 signature exclusion in summary counts."""
    _, snap_id, _ = _seed_snapshot(db_session, tenant_id="tenant-alpha", target_name="kem-pair")
    now = datetime.now(UTC)
    x25519 = CryptoAssetModel(
        tenant_id="tenant-alpha",
        snapshot_id=snap_id,
        asset_type=CryptoAssetType.ALGORITHM.value,
        source_type="tls_config",
        source_location="payments/nginx.conf",
        observed_at=now,
        is_inferred=False,
        raw_algorithm_name="X25519",
        normalized_algorithm="X25519",
        primitive_role=PrimitiveRole.KEY_AGREEMENT.value,
        cryptographic_mode=CryptographicMode.CLASSICAL.value,
        parameter_set="X25519",
        readiness=QuantumReadinessStatus.QUANTUM_VULNERABLE.value,
        severity=RiskSeverity.HIGH.value,
        rationale="x25519",
        evidence_metadata={},
    )
    aes = CryptoAssetModel(
        tenant_id="tenant-alpha",
        snapshot_id=snap_id,
        asset_type=CryptoAssetType.ALGORITHM.value,
        source_type="tls_config",
        source_location="payments/nginx.conf",
        observed_at=now,
        is_inferred=False,
        raw_algorithm_name="AES-256-GCM",
        normalized_algorithm="AES-256-GCM",
        key_size_bits=256,
        primitive_role=PrimitiveRole.SYMMETRIC_AEAD.value,
        cryptographic_mode=CryptographicMode.CLASSICAL.value,
        parameter_set="AES-256-GCM",
        readiness=QuantumReadinessStatus.UNKNOWN.value,
        severity=RiskSeverity.MEDIUM.value,
        rationale="aes",
        evidence_metadata={},
    )
    ecdsa_cert = CryptoAssetModel(
        tenant_id="tenant-alpha",
        snapshot_id=snap_id,
        asset_type=CryptoAssetType.CERTIFICATE.value,
        source_type="x509_certificate",
        source_location="payments/cert.pem",
        observed_at=now,
        is_inferred=False,
        raw_algorithm_name="ECDSA",
        normalized_algorithm="ECDSA",
        curve_name="P-256",
        signature_scheme="ecdsa-with-SHA256",
        primitive_role=PrimitiveRole.DIGITAL_SIGNATURE.value,
        cryptographic_mode=CryptographicMode.CLASSICAL.value,
        readiness=QuantumReadinessStatus.QUANTUM_VULNERABLE.value,
        severity=RiskSeverity.HIGH.value,
        rationale="ecdsa",
        evidence_metadata={},
    )
    db_session.add_all([x25519, aes, ecdsa_cert])
    db_session.commit()

    service = HndlRiskService(db_session)
    ctx = AssetBusinessContextInput(
        data_sensitivity=DataSensitivityTier.RESTRICTED,
        confidentiality_lifetime_years=12.0,
        expected_migration_years=2.0,
        asset_criticality=AssetCriticalityTier.HIGH,
        external_exposure=ExternalExposureLevel.PUBLIC_INTERNET,
    )
    single_aes = service.create_assessment(
        tenant_id="tenant-alpha",
        request=HndlRiskAssessmentRequest(
            asset_id=aes.id, default_context=ctx, request_id="single-aes-kem"
        ),
        include_findings=True,
    )
    assert single_aes.findings[0].confidentiality_evaluation.status == "exposed"
    assert (
        single_aes.findings[
            0
        ].confidentiality_evaluation.protection_relies_on_quantum_vulnerable_pkc
        is True
    )

    # M3 summary check: ECDSA cert must NOT increment long_lived_exposed_count
    cert_only = service.create_assessment(
        tenant_id="tenant-alpha",
        request=HndlRiskAssessmentRequest(
            asset_id=ecdsa_cert.id, default_context=ctx, request_id="cert-only-m3"
        ),
    )
    assert cert_only.risk_summary["long_lived_exposed_count"] == 0


def test_l2_l3_reassess_preserves_asset_contexts_validates_membership_and_atomic_audit(
    db_session: Session,
) -> None:
    """Verify L2/L3: context membership, 5000 cap, override retention, and atomic audit rollback."""
    spy_audit = _SpyAuditPort()
    _, snap_alpha, assets_alpha = _seed_snapshot(
        db_session, tenant_id="tenant-alpha", target_name="ctx-alpha"
    )
    _, snap_beta, assets_beta = _seed_snapshot(
        db_session, tenant_id="tenant-beta", target_name="ctx-beta"
    )
    assert snap_beta is not None
    assert MAX_HNDL_ASSET_CONTEXTS == MAX_HNDL_SNAPSHOT_ASSETS == 5_000

    # Verify capacity bounds: 5000 valid items succeed, 5001 rejected
    valid_bulk_ctx = [
        AssetBusinessContextInput(asset_id=uuid4(), data_sensitivity=DataSensitivityTier.INTERNAL)
        for _ in range(MAX_HNDL_ASSET_CONTEXTS)
    ]
    req_5000 = HndlRiskAssessmentRequest(
        snapshot_id=snap_alpha, asset_contexts=tuple(valid_bulk_ctx)
    )
    assert len(req_5000.asset_contexts) == 5_000
    with pytest.raises(ValidationError):
        HndlRiskAssessmentRequest(
            snapshot_id=snap_alpha,
            asset_contexts=tuple([*valid_bulk_ctx, AssetBusinessContextInput(asset_id=uuid4())]),
        )

    service = HndlRiskService(db_session, audit_port=spy_audit)
    # Cross-tenant or unknown asset_id inside asset_contexts rejected safely before persistence
    with pytest.raises(ValidationDomainError, match="outside the target assessment scope"):
        service.create_assessment(
            tenant_id="tenant-alpha",
            request=HndlRiskAssessmentRequest(
                snapshot_id=snap_alpha,
                asset_contexts=(AssetBusinessContextInput(asset_id=assets_beta[0]),),
                request_id="bad-cross-ctx",
            ),
        )

    # Create assessment with specific override for assets_alpha[0]
    target_aid = assets_alpha[0]
    other_aid = assets_alpha[1]
    initial = service.create_assessment(
        tenant_id="tenant-alpha",
        request=HndlRiskAssessmentRequest(
            snapshot_id=snap_alpha,
            default_context=AssetBusinessContextInput(
                data_sensitivity=DataSensitivityTier.PUBLIC,
                confidentiality_lifetime_years=0.5,
            ),
            asset_contexts=(
                AssetBusinessContextInput(
                    asset_id=target_aid,
                    data_sensitivity=DataSensitivityTier.CRITICAL_REGULATED,
                    confidentiality_lifetime_years=20.0,
                    asset_criticality=AssetCriticalityTier.CRITICAL,
                    external_exposure=ExternalExposureLevel.PUBLIC_INTERNET,
                ),
            ),
            request_id="ctx-preserve-1",
        ),
    )

    # Reassess WITHOUT specifying asset_contexts -> original per-asset override MUST be retained
    reassessed = service.reassess(
        tenant_id="tenant-alpha",
        source_assessment_id=initial.assessment_id,
        request=HndlReassessmentRequest(reason="preserve_override_check", request_id="ctx-r1"),
        include_findings=True,
    )
    by_id = {f.asset_id: f for f in reassessed.findings}
    assert by_id[target_aid].evidence_metadata["data_sensitivity"] == "critical_regulated"
    assert by_id[target_aid].business_impact_score == 100.0
    assert by_id[other_aid].evidence_metadata["data_sensitivity"] == "public"

    # Reassess updating ONLY target_aid
    reassessed_2 = service.reassess(
        tenant_id="tenant-alpha",
        source_assessment_id=reassessed.assessment_id,
        request=HndlReassessmentRequest(
            asset_contexts=(
                AssetBusinessContextInput(
                    asset_id=target_aid,
                    data_sensitivity=DataSensitivityTier.INTERNAL,
                    confidentiality_lifetime_years=2.0,
                ),
            ),
            reason="override_update_check",
            request_id="ctx-r2",
        ),
        include_findings=True,
    )
    by_id_2 = {f.asset_id: f for f in reassessed_2.findings}
    assert by_id_2[target_aid].evidence_metadata["data_sensitivity"] == "internal"
    assert by_id_2[other_aid].evidence_metadata["data_sensitivity"] == "public"

    # Rollback test: invalid request/commit conflict must NOT emit 'hndl_assessment_completed'
    count_before = len(spy_audit.events)
    with pytest.raises(ConflictError):
        service.reassess(
            tenant_id="tenant-alpha",
            source_assessment_id=reassessed.assessment_id,
            request=HndlReassessmentRequest(request_id="ctx-r2"),
        )
    assert len(spy_audit.events) == count_before


def test_i1_db_scope_consistency_and_enum_check_constraints(db_session: Session) -> None:
    """Verify I1: scope_targets_consistent and enum CHECK constraints enforce DB integrity."""
    _, snap_id, assets = _seed_snapshot(db_session, tenant_id="tenant-alpha", target_name="chk-1")

    # asset scope without target_asset_id violates scope_targets_consistent
    bad_scope = HndlRiskAssessmentModel(
        tenant_id="tenant-alpha",
        snapshot_id=snap_id,
        target_asset_id=None,
        assessment_scope="asset",
        policy_name="default",
        policy_version="1.0.0",
        methodology_version="hndl-risk-v1.0.0",
        policy_snapshot=DEFAULT_HNDL_BASELINE_POLICY.model_dump(mode="json"),
        status="completed",
        request_id="bad-scope-chk",
        total_assets_in_scope=1,
        assessed_asset_count=1,
        failed_asset_count=0,
        summary_dimensions={},
        risk_summary={},
        methodology_metadata={},
        standards_references=[],
    )
    db_session.add(bad_scope)
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()

    valid_parent = HndlRiskAssessmentModel(
        tenant_id="tenant-alpha",
        snapshot_id=snap_id,
        target_asset_id=None,
        assessment_scope="snapshot",
        policy_name="default",
        policy_version="1.0.0",
        methodology_version="hndl-risk-v1.0.0",
        policy_snapshot=DEFAULT_HNDL_BASELINE_POLICY.model_dump(mode="json"),
        status="completed",
        request_id="ok-scope-chk",
        total_assets_in_scope=1,
        assessed_asset_count=1,
        failed_asset_count=0,
        summary_dimensions={},
        risk_summary={},
        methodology_metadata={},
        standards_references=[],
    )
    db_session.add(valid_parent)
    db_session.flush()

    bad_enum_finding = HndlAssetRiskFindingModel(
        tenant_id="tenant-alpha",
        assessment_id=valid_parent.id,
        snapshot_id=snap_id,
        asset_id=assets[0],
        source_type="tls_config",
        source_location="gw/nginx.conf",
        exposure_category="key_establishment_confidentiality",
        normalized_algorithm="X25519",
        primitive_role="key_agreement",
        cryptographic_mode="classical",
        readiness="fabricated_status",
        overall_severity="high",
        confidence_level="high",
        quantum_vulnerability_score=90.0,
        hndl_data_exposure_score=50.0,
        business_impact_score=50.0,
        migration_urgency_score=65.0,
        confidence_score=90.0,
        dimension_scores={},
        confidentiality_evaluation={},
        factors=[],
        recommendations=[],
        missing_evidence=[],
        conflicting_evidence=[],
        assumptions=[],
        evidence_refs=[],
        standards_references=[],
        evidence_metadata={},
    )
    db_session.add(bad_enum_finding)
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()


def HndlDimensionName_keys_present(deltas: dict[str, float]) -> bool:
    return {
        "cryptographic_quantum_vulnerability",
        "hndl_data_exposure",
        "business_impact",
        "migration_urgency",
        "assessment_confidence",
    }.issubset(set(deltas.keys()))
