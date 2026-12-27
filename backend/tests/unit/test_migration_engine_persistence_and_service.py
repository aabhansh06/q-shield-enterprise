"""Unit tests for PQC Migration persistence constraints, versioning, staleness, and diffs."""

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
from app.modules.migration_engine import (
    DEFAULT_CRYPTO_AGILITY_PROFILE,
    DEFAULT_MIGRATION_POLICY,
    CreateMigrationPlanRequest,
    MigrationAssessmentRequest,
    MigrationPlanningService,
    MigrationPlanStatus,
    MigrationStage,
    ProviderCapabilityDeclaration,
    RefreshMigrationPlanRequest,
    TransitionMigrationPlanRequest,
)
from app.modules.migration_engine.models import (
    MigrationDecisionModel,
    MigrationPlanModel,
    MigrationPolicyModel,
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
            outcome=event_input.outcome,
            integrity_hash_sha256="0" * 64,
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


def _seed_target_snapshot_and_risk(
    db: Session,
    *,
    tenant_id: str = "tenant-alpha",
    target_name: str = "edge-gw",
    curves: list[str] | None = None,
) -> tuple[UUID, UUID, UUID]:
    discovery = DiscoveryService(db)
    target = discovery.register_target(
        tenant_id=tenant_id,
        target_in=DiscoveryTargetCreate(
            name=target_name,
            target_type=DiscoveryTargetType.TLS_CONFIG,
            target_identifier=f"{target_name}.internal",
            is_authorized=True,
        ),
        actor_id="seed",
        session=db,
    )
    payload = {
        "format": "nginx",
        "server_name": f"{target_name}.internal",
        "protocols": ["TLSv1.3"],
        "curves": curves or ["X25519"],
        "ciphers": ["TLS_AES_256_GCM_SHA384"],
    }
    res = discovery.discover_offline(
        tenant_id=tenant_id,
        target_id=target.target_id,
        source_kind=DiscoveryTargetType.TLS_CONFIG,
        payload=json.dumps(payload),
        source_location=f"{target_name}/nginx.conf",
        actor_id="seed",
        session=db,
    )
    risk = HndlRiskService(db).create_assessment(
        tenant_id=tenant_id,
        request=HndlRiskAssessmentRequest(
            snapshot_id=res.snapshot.snapshot_id,
            default_context=AssetBusinessContextInput(
                data_sensitivity=DataSensitivityTier.CRITICAL_REGULATED,
                confidentiality_lifetime_years=15.0,
                asset_criticality=AssetCriticalityTier.CRITICAL,
                external_exposure=ExternalExposureLevel.PUBLIC_INTERNET,
            ),
            request_id=f"seed-risk-{uuid4()}",
        ),
        actor_id="seed",
    )
    return target.target_id, res.snapshot.snapshot_id, risk.assessment_id


def test_alembic_migration_20261217_0007_head_and_chain() -> None:
    backend_dir = Path(__file__).resolve().parents[2]
    cfg = Config(str(backend_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend_dir / "migrations"))
    script = ScriptDirectory.from_config(cfg)
    heads = script.get_heads()
    assert len(heads) == 1
    revisions = {rev.revision for rev in script.walk_revisions()}
    assert "20261217_0008" in revisions
    rev8 = script.get_revision("20261217_0008")
    assert rev8 is not None
    assert rev8.down_revision == "20261217_0007"
    rev7 = script.get_revision("20261217_0007")
    assert rev7 is not None
    assert rev7.down_revision == "20261216_0006"


def test_policy_agility_versioning_partial_unique_and_cross_tenant_fk_isolation(
    db_session: Session,
) -> None:
    _, snap_alpha, risk_alpha = _seed_target_snapshot_and_risk(
        db_session, tenant_id="tenant-alpha", target_name="alpha-edge"
    )
    _, snap_beta, risk_beta = _seed_target_snapshot_and_risk(
        db_session, tenant_id="tenant-beta", target_name="beta-edge"
    )

    service = MigrationPlanningService(db_session)
    p1 = service.create_policy_version(
        tenant_id="tenant-alpha",
        policy=DEFAULT_MIGRATION_POLICY.model_copy(update={"policy_version": "1.0.0"}),
        actor_id="admin-alpha",
    )
    p2 = service.create_policy_version(
        tenant_id="tenant-alpha",
        policy=DEFAULT_MIGRATION_POLICY.model_copy(update={"policy_version": "2.0.0"}),
        actor_id="admin-alpha",
    )
    assert service.get_policy(policy_id=p1.policy_id, tenant_id="tenant-alpha").is_active is False
    assert service.get_policy(policy_id=p2.policy_id, tenant_id="tenant-alpha").is_active is True

    # Direct DB insert violating partial unique index fails cleanly
    db_session.add(
        MigrationPolicyModel(
            tenant_id="tenant-alpha",
            policy_name=p2.policy_name,
            policy_version="2.0.1",
            methodology_version=p2.methodology_version,
            is_active=True,
            policy_config=DEFAULT_MIGRATION_POLICY.model_dump(mode="json"),
        )
    )
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()

    # Cross-tenant snapshot/risk assessment FK rejected at SQL boundary
    bad_plan = MigrationPlanModel(
        tenant_id="tenant-alpha",
        plan_name="cross-tenant-attempt",
        snapshot_id=snap_beta,
        risk_assessment_id=risk_alpha,
        current_version=1,
        current_version_id=uuid4(),
        current_stage=MigrationStage.DISCOVERY_VALIDATION.value,
        status=MigrationPlanStatus.DRAFT.value,
        reassessment_required=False,
        total_assets_in_scope=1,
        blocker_count=0,
        decision_counts={},
        roadmap_summary={},
        standards_references=[],
        request_id="bad-fk-plan",
    )
    db_session.add(bad_plan)
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()

    # Risk assessment referencing a different snapshot fails domain validation
    _, snap_alpha_other, _ = _seed_target_snapshot_and_risk(
        db_session, tenant_id="tenant-alpha", target_name="alpha-other"
    )
    with pytest.raises(ValidationDomainError, match="does not match"):
        service.create_plan(
            tenant_id="tenant-alpha",
            request=CreateMigrationPlanRequest(
                plan_name="wrong-snap-plan",
                snapshot_id=snap_alpha_other,
                risk_assessment_id=risk_alpha,
                policy_id=p2.policy_id,
                request_id="ok-first",
            ),
        )
    # Cross-tenant policy or risk assessment returns NotFoundError
    with pytest.raises(NotFoundError):
        service.create_plan(
            tenant_id="tenant-alpha",
            request=CreateMigrationPlanRequest(
                plan_name="beta-risk",
                snapshot_id=snap_alpha,
                risk_assessment_id=risk_beta,
                request_id="bad-beta-risk",
            ),
        )
    assert risk_beta != risk_alpha


def test_plan_lifecycle_version_immutability_staleness_and_comparison(
    db_session: Session,
) -> None:
    spy_audit = _SpyAuditPort()
    target_id, snap_1, risk_1 = _seed_target_snapshot_and_risk(
        db_session, tenant_id="tenant-alpha", target_name="core-gw"
    )
    now = datetime.now(UTC)
    db_session.add(
        CryptoAssetModel(
            tenant_id="tenant-alpha",
            snapshot_id=snap_1,
            asset_type=CryptoAssetType.ALGORITHM.value,
            source_type="tls_config",
            source_location="core-gw/nginx.conf",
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
            evidence_metadata={},
        )
    )
    db_session.commit()

    service = MigrationPlanningService(db_session, audit_port=spy_audit)
    pol_v1 = service.create_policy_version(
        tenant_id="tenant-alpha",
        policy=DEFAULT_MIGRATION_POLICY.model_copy(update={"policy_version": "1.0.0"}),
        actor_id="sec-arch",
    )
    prof_v1 = service.create_agility_profile(
        tenant_id="tenant-alpha",
        profile=DEFAULT_CRYPTO_AGILITY_PROFILE.model_copy(
            update={
                "profile_version": "1.0.0",
                "provider_capabilities": (
                    ProviderCapabilityDeclaration(
                        provider_name="OpenSSL",
                        provider_version_prefix="3.5",
                        supported_algorithms=("ML-KEM-768", "ML-DSA-65"),
                        supported_tls_named_groups=("X25519MLKEM768",),
                        pqc_support_verified=True,
                        evidence_source="lab-verified-3.5",
                    ),
                ),
            }
        ),
        actor_id="sec-arch",
    )

    plan = service.create_plan(
        tenant_id="tenant-alpha",
        request=CreateMigrationPlanRequest(
            plan_name="Core Gateway PQC Plan",
            snapshot_id=snap_1,
            risk_assessment_id=risk_1,
            policy_id=pol_v1.policy_id,
            agility_profile_id=prof_v1.profile_id,
            request_id="plan-req-1",
        ),
        actor_id="sec-arch",
    )
    assert plan.current_version == 1
    assert plan.status == MigrationPlanStatus.DRAFT

    # Idempotency check
    with pytest.raises(ConflictError):
        service.create_plan(
            tenant_id="tenant-alpha",
            request=CreateMigrationPlanRequest(
                plan_name="Dup Plan",
                snapshot_id=snap_1,
                request_id="plan-req-1",
            ),
        )

    # Illegal transition rejected (DRAFT -> COMPLETED, and COMPLETED with unresolved high blockers)
    with pytest.raises(ConflictError):
        service.transition_plan_status(
            tenant_id="tenant-alpha",
            plan_id=plan.plan_id,
            request=TransitionMigrationPlanRequest(
                target_status=MigrationPlanStatus.COMPLETED,
                reason="skip_review",
            ),
        )

    # Valid transition DRAFT -> IN_REVIEW -> APPROVED
    in_review = service.transition_plan_status(
        tenant_id="tenant-alpha",
        plan_id=plan.plan_id,
        request=TransitionMigrationPlanRequest(
            target_status=MigrationPlanStatus.IN_REVIEW,
            reason="submit_for_cab",
        ),
        actor_id="sec-arch",
    )
    assert in_review.status == MigrationPlanStatus.IN_REVIEW

    # Newer Discovery snapshot on same target triggers staleness detection
    discovery = DiscoveryService(db_session)
    snap_2_res = discovery.discover_offline(
        tenant_id="tenant-alpha",
        target_id=target_id,
        source_kind=DiscoveryTargetType.TLS_CONFIG,
        payload=json.dumps(
            {
                "format": "nginx",
                "server_name": "core-gw.internal",
                "protocols": ["TLSv1.3"],
                "ciphers": ["TLS_AES_256_GCM_SHA384"],
            }
        ),
        source_location="core-gw/nginx.conf",
        actor_id="sec-arch",
        session=db_session,
    )
    db_session.commit()
    stale_plan = service.check_plan_staleness(
        tenant_id="tenant-alpha",
        plan_id=plan.plan_id,
        actor_id="watchdog",
    )
    assert stale_plan.reassessment_required is True
    assert stale_plan.status == MigrationPlanStatus.REASSESSMENT_REQUIRED

    # Cannot approve a stale plan without refreshing
    with pytest.raises(ConflictError, match="requires reassessment"):
        service.transition_plan_status(
            tenant_id="tenant-alpha",
            plan_id=plan.plan_id,
            request=TransitionMigrationPlanRequest(
                target_status=MigrationPlanStatus.APPROVED,
                reason="ignore_staleness",
            ),
        )

    # Refresh to v2 against snap_2 under new policy; v1 remains immutable in DB
    pol_v2 = service.create_policy_version(
        tenant_id="tenant-alpha",
        policy=DEFAULT_MIGRATION_POLICY.model_copy(
            update={"policy_version": "2.0.0", "prefer_hybrid_for_tls_key_exchange": False}
        ),
        actor_id="sec-arch",
    )
    refreshed = service.refresh_plan(
        tenant_id="tenant-alpha",
        plan_id=plan.plan_id,
        request=RefreshMigrationPlanRequest(
            snapshot_id=snap_2_res.snapshot.snapshot_id,
            policy_id=pol_v2.policy_id,
            change_summary="Refreshed against snapshot v2 and policy 2.0.0.",
            request_id="refresh-v2",
        ),
        actor_id="sec-arch",
    )
    assert refreshed.current_version == 2
    assert refreshed.reassessment_required is False
    assert refreshed.status == MigrationPlanStatus.IN_REVIEW

    # Historical comparison v1 vs v2
    diff = service.compare_plan_versions(
        tenant_id="tenant-alpha",
        baseline_plan_id=plan.plan_id,
        target_plan_id=plan.plan_id,
        baseline_version=1,
        target_version=2,
    )
    assert diff.policy_changed is True
    assert diff.baseline_version == 1
    assert diff.target_version == 2
    assert any(d.change_type == "removed" for d in diff.decision_deltas)

    # Cross-tenant reads rejected cleanly
    with pytest.raises(NotFoundError):
        service.get_plan(plan_id=plan.plan_id, tenant_id="tenant-beta")
    assert (
        service.get_plan_summary(
            plan.plan_id,
            tenant_id="tenant-beta",
            context=CorrelationContext(request_id="corr-x"),
        )
        is None
    )

    # Verify DB CHECK bounds on MigrationDecisionModel
    bad_dec = MigrationDecisionModel(
        tenant_id="tenant-alpha",
        plan_id=plan.plan_id,
        plan_version_id=refreshed.current_version_id,
        snapshot_id=snap_2_res.snapshot.snapshot_id,
        asset_id=UUID(
            str(
                db_session.scalar(
                    select(CryptoAssetModel.id).where(
                        CryptoAssetModel.snapshot_id == snap_2_res.snapshot.snapshot_id
                    )
                )
            )
        ),
        source_type="tls_config",
        source_location="core-gw/nginx.conf",
        normalized_algorithm="AES-256-GCM",
        primitive_role="symmetric_aead",
        cryptographic_mode="classical",
        readiness="unknown",
        lifecycle_state="approved",
        hndl_severity="medium",
        priority_rank=1,
        priority_score=150.0,
        decision="manual_review",
        target_stage="discovery_validation",
        rationale="bad score",
        details_payload={},
        standards_references=[],
        evidence_metadata={},
    )
    db_session.add(bad_dec)
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()

    actions = {evt.action for evt, _ in spy_audit.events}
    assert {
        "migration_policy_version_created",
        "crypto_agility_profile_created",
        "migration_plan_created",
        "migration_plan_status_transitioned",
        "migration_plan_marked_stale",
        "migration_plan_refreshed",
    }.issubset(actions)


def test_m1_refresh_invalidates_approval_and_transition_checks_live_staleness(
    db_session: Session,
) -> None:
    target_id, snap_1, risk_1 = _seed_target_snapshot_and_risk(
        db_session, tenant_id="tenant-alpha", target_name="gov-gw"
    )
    spy_audit = _SpyAuditPort()
    service = MigrationPlanningService(db_session, audit_port=spy_audit)
    plan = service.create_plan(
        tenant_id="tenant-alpha",
        request=CreateMigrationPlanRequest(
            plan_name="Governance Plan",
            snapshot_id=snap_1,
            risk_assessment_id=risk_1,
            request_id="gov-plan-1",
        ),
        actor_id="sec-arch",
    )
    service.transition_plan_status(
        tenant_id="tenant-alpha",
        plan_id=plan.plan_id,
        request=TransitionMigrationPlanRequest(
            target_status=MigrationPlanStatus.IN_REVIEW,
            reason="submit",
        ),
    )
    approved = service.transition_plan_status(
        tenant_id="tenant-alpha",
        plan_id=plan.plan_id,
        request=TransitionMigrationPlanRequest(
            target_status=MigrationPlanStatus.APPROVED,
            reason="cab_signoff",
        ),
    )
    assert approved.status == MigrationPlanStatus.APPROVED

    # Ingest newer snapshot without check_plan_staleness(); live check still blocks transitions!
    discovery = DiscoveryService(db_session)
    snap_2 = discovery.discover_offline(
        tenant_id="tenant-alpha",
        target_id=target_id,
        source_kind=DiscoveryTargetType.TLS_CONFIG,
        payload=json.dumps(
            {
                "format": "nginx",
                "server_name": "gov-gw.internal",
                "protocols": ["TLSv1.3"],
                "curves": ["X25519"],
                "ciphers": ["TLS_AES_256_GCM_SHA384"],
            }
        ),
        source_location="gov-gw/nginx.conf",
        actor_id="sec-arch",
        session=db_session,
    )
    db_session.commit()

    with pytest.raises(ConflictError, match="requires reassessment"):
        service.transition_plan_status(
            tenant_id="tenant-alpha",
            plan_id=plan.plan_id,
            request=TransitionMigrationPlanRequest(
                target_status=MigrationPlanStatus.EXECUTING,
                reason="bypass_check",
            ),
        )

    # Refreshing an APPROVED plan against a new snapshot resets status to IN_REVIEW
    refreshed = service.refresh_plan(
        tenant_id="tenant-alpha",
        plan_id=plan.plan_id,
        request=RefreshMigrationPlanRequest(
            snapshot_id=snap_2.snapshot.snapshot_id,
            change_summary="New snapshot v2",
            request_id="gov-refresh-2",
        ),
    )
    assert refreshed.current_version == 2
    assert refreshed.status == MigrationPlanStatus.IN_REVIEW

    # Marking stale blocks direct transition back to IN_REVIEW without refresh
    snap_3 = discovery.discover_offline(
        tenant_id="tenant-alpha",
        target_id=target_id,
        source_kind=DiscoveryTargetType.TLS_CONFIG,
        payload=json.dumps(
            {
                "format": "nginx",
                "server_name": "gov-gw.internal",
                "protocols": ["TLSv1.3"],
                "ciphers": ["TLS_AES_256_GCM_SHA384"],
            }
        ),
        source_location="gov-gw/nginx.conf",
        actor_id="sec-arch",
        session=db_session,
    )
    assert snap_3 is not None
    db_session.commit()
    stale = service.check_plan_staleness(tenant_id="tenant-alpha", plan_id=plan.plan_id)
    assert stale.status == MigrationPlanStatus.REASSESSMENT_REQUIRED
    with pytest.raises(ConflictError, match="Illegal migration plan transition"):
        service.transition_plan_status(
            tenant_id="tenant-alpha",
            plan_id=plan.plan_id,
            request=TransitionMigrationPlanRequest(
                target_status=MigrationPlanStatus.IN_REVIEW,
                reason="skip_refresh",
            ),
        )


def test_l1_l2_l3_duplicates_constraints_and_blocker_resolution(db_session: Session) -> None:
    from app.modules.migration_engine import (
        BlockerCategory,
        ResolveMigrationBlockerRequest,
    )
    from app.modules.migration_engine.models import (
        MigrationBlockerModel,
        MigrationDependencyModel,
        MigrationPlanVersionModel,
    )

    _, snap_1, risk_1 = _seed_target_snapshot_and_risk(
        db_session, tenant_id="tenant-alpha", target_name="blk-gw"
    )
    _, snap_beta, _ = _seed_target_snapshot_and_risk(
        db_session, tenant_id="tenant-beta", target_name="blk-beta"
    )
    assert snap_beta is not None
    now = datetime.now(UTC)
    # Seed duplicate X25519 entries sharing logical key + external migration constraint
    for i in range(2):
        db_session.add(
            CryptoAssetModel(
                tenant_id="tenant-alpha",
                snapshot_id=snap_1,
                asset_type=CryptoAssetType.ALGORITHM.value,
                source_type="tls_config",
                source_location="blk-gw/nginx.conf",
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
                provider_name="OldHSM",
                evidence_metadata={"migration_constraints": [f"hsm-fw-{i}"]},
            )
        )
    db_session.commit()

    spy_audit = _SpyAuditPort()
    service = MigrationPlanningService(db_session, audit_port=spy_audit)
    beta_pol = service.create_policy_version(
        tenant_id="tenant-beta",
        policy=DEFAULT_MIGRATION_POLICY.model_copy(update={"policy_version": "9.0.0"}),
    )
    plan = service.create_plan(
        tenant_id="tenant-alpha",
        request=CreateMigrationPlanRequest(
            plan_name="Blocker & Diff Plan",
            snapshot_id=snap_1,
            risk_assessment_id=risk_1,
            request_id="blk-plan-1",
        ),
        actor_id="sec-arch",
    )

    # Refresh v2 under updated policy and verify duplicate buckets are preserved in comparison
    pol_v2 = service.create_policy_version(
        tenant_id="tenant-alpha",
        policy=DEFAULT_MIGRATION_POLICY.model_copy(
            update={"policy_version": "2.1.0", "prefer_slh_dsa_for_root_anchors": False}
        ),
    )
    plan_v2 = service.refresh_plan(
        tenant_id="tenant-alpha",
        plan_id=plan.plan_id,
        request=RefreshMigrationPlanRequest(policy_id=pol_v2.policy_id, request_id="blk-ref-2"),
        actor_id="sec-arch",
    )
    diff = service.compare_plan_versions(
        tenant_id="tenant-alpha",
        baseline_plan_id=plan.plan_id,
        target_plan_id=plan.plan_id,
        baseline_version=1,
        target_version=2,
    )
    assert any(d.change_type == "ambiguous_duplicate" for d in diff.decision_deltas)
    assert diff.policy_changed is True

    # L3: Non-waivable cryptographic blocker cannot be resolved manually
    blockers = service.list_blockers(plan_id=plan.plan_id, tenant_id="tenant-alpha")
    sym_blk = next(b for b in blockers if b.category == BlockerCategory.SYMMETRIC_KEM_CHAIN_MISSING)
    with pytest.raises(ConflictError, match="cannot be waived manually"):
        service.resolve_blocker(
            tenant_id="tenant-alpha",
            plan_id=plan.plan_id,
            blocker_id=sym_blk.blocker_id or uuid4(),
            request=ResolveMigrationBlockerRequest(
                resolution_rationale="Trying to waive AEAD KEM gap",
                resolution_evidence_refs=("ticket://SEC-1",),
            ),
        )

    # L3: Eligible blocker resolves with evidence + audit + historical-version guard
    ext_blk = next(
        b for b in blockers if b.category == BlockerCategory.EXTERNAL_MIGRATION_CONSTRAINT
    )
    resolved = service.resolve_blocker(
        tenant_id="tenant-alpha",
        plan_id=plan.plan_id,
        blocker_id=ext_blk.blocker_id or uuid4(),
        request=ResolveMigrationBlockerRequest(
            resolution_rationale="HSM firmware v4.2 deployed and vendor constraint signed off.",
            resolution_evidence_refs=("cab://ticket-402",),
            request_id="res-blk-1",
        ),
        actor_id="pki-lead",
    )
    assert resolved.is_resolved is True
    assert resolved.resolved_by_actor_id == "pki-lead"
    assert any("cab://ticket-402" in ref for ref in resolved.evidence_refs)

    # Historical version blocker (v1) cannot be mutated once plan is on v2
    v1_blockers = service.list_blockers(
        plan_id=plan.plan_id, tenant_id="tenant-alpha", version_number=1
    )
    v1_ext = next(
        b for b in v1_blockers if b.category == BlockerCategory.EXTERNAL_MIGRATION_CONSTRAINT
    )
    with pytest.raises(ConflictError, match="immutable"):
        service.resolve_blocker(
            tenant_id="tenant-alpha",
            plan_id=plan.plan_id,
            blocker_id=v1_ext.blocker_id or uuid4(),
            request=ResolveMigrationBlockerRequest(
                resolution_rationale="Mutating historical v1 blocker",
                resolution_evidence_refs=("cab://old",),
            ),
        )

    # L2: Composite tenant FK on migration_plan_versions.policy_id & edge uniqueness / CHECKs
    bad_ver = MigrationPlanVersionModel(
        tenant_id="tenant-alpha",
        plan_id=plan.plan_id,
        version_number=99,
        snapshot_id=snap_1,
        policy_id=beta_pol.policy_id,
        policy_name="cross",
        policy_version="1",
        policy_snapshot={},
        agility_profile_name="default",
        agility_profile_version="1",
        agility_profile_snapshot={},
        methodology_version="pqc-migration-v1.0.0",
        status_at_version="draft",
        stage_at_version="discovery_validation",
        change_summary="cross-tenant policy FK",
        roadmap_summary={},
        dependency_summary={},
        standards_references=[],
        request_id="bad-ver-fk",
    )
    db_session.add(bad_ver)
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()

    for dup_idx in range(2):
        db_session.add(
            MigrationDependencyModel(
                tenant_id="tenant-alpha",
                plan_id=plan.plan_id,
                plan_version_id=plan_v2.current_version_id,
                source_node_id="dup-a",
                target_node_id="dup-b",
                edge_type="cbom_dependency",
                is_ambiguous=False,
                evidence_basis=f"dup-{dup_idx}",
                edge_metadata={},
            )
        )
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()

    db_session.add(
        MigrationBlockerModel(
            tenant_id="tenant-alpha",
            plan_id=plan.plan_id,
            plan_version_id=plan_v2.current_version_id,
            blocker_key="bad-resolved-consistency",
            category="external_migration_constraint",
            severity="medium",
            title="Bad resolution",
            description="Missing notes/resolved_at",
            resolution_criteria="Fix",
            is_resolved=True,
            resolved_at=None,
            resolution_notes=None,
            evidence_refs=[],
        )
    )
    with pytest.raises(IntegrityError):
        db_session.flush()
    db_session.rollback()
    assert all(evt.source_module == ModuleName.MIGRATION_ENGINE for evt, _ in spy_audit.events)


def test_m3_l4_bounded_queries_and_x509_basic_constraints_ca(db_session: Session) -> None:
    from datetime import timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.x509.oid import NameOID

    now = datetime.now(UTC)
    ca_key = ed25519.Ed25519PrivateKey.generate()
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "QShield Test Root")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, None)
    )
    leaf_key = ed25519.Ed25519PrivateKey.generate()
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "api.qshield.internal")])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_key, None)
    )
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    leaf_pem = leaf_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")

    discovery = DiscoveryService(db_session)
    pki_target = discovery.register_target(
        tenant_id="tenant-alpha",
        target_in=DiscoveryTargetCreate(
            name="pki-certs",
            target_type=DiscoveryTargetType.X509_ARTIFACT,
            target_identifier="pki-certs.internal",
            is_authorized=True,
        ),
        actor_id="seed",
        session=db_session,
    )
    root_snap = discovery.discover_offline(
        tenant_id="tenant-alpha",
        target_id=pki_target.target_id,
        source_kind=DiscoveryTargetType.X509_ARTIFACT,
        payload=ca_pem,
        source_location="pki/anchor.pem",
        actor_id="seed",
        session=db_session,
    )
    leaf_snap = discovery.discover_offline(
        tenant_id="tenant-alpha",
        target_id=pki_target.target_id,
        source_kind=DiscoveryTargetType.X509_ARTIFACT,
        payload=leaf_pem,
        source_location="/root/app/leaf.pem",
        actor_id="seed",
        session=db_session,
    )
    root_detail = discovery.get_snapshot_detail(
        root_snap.snapshot.snapshot_id, tenant_id="tenant-alpha", session=db_session
    )
    leaf_detail = discovery.get_snapshot_detail(
        leaf_snap.snapshot.snapshot_id, tenant_id="tenant-alpha", session=db_session
    )
    assert root_detail is not None
    assert leaf_detail is not None
    assert any(a.evidence_metadata.get("basic_constraints_ca") is True for a in root_detail.assets)
    assert any(a.evidence_metadata.get("basic_constraints_ca") is False for a in leaf_detail.assets)

    # Seed 250 assets onto leaf_snap and verify O(1) bounded SELECTs + bounded HTTP payloads
    for idx in range(250):
        db_session.add(
            CryptoAssetModel(
                tenant_id="tenant-alpha",
                snapshot_id=leaf_snap.snapshot.snapshot_id,
                asset_type=CryptoAssetType.ALGORITHM.value,
                source_type="tls_config",
                source_location=f"edge-{idx}/nginx.conf",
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
                evidence_metadata={},
            )
        )
    db_session.commit()

    sa_engine = db_session.get_bind()
    service = MigrationPlanningService(db_session)
    bounded_preview = service.assess_snapshot_migration(
        tenant_id="tenant-alpha",
        request=MigrationAssessmentRequest(snapshot_id=leaf_snap.snapshot.snapshot_id),
        max_inline_items=50,
    )

    selects: list[str] = []

    def _track(
        _conn: Any,
        _cursor: Any,
        statement: str,
        _params: Any,
        _ctx: Any,
        _executemany: bool,
    ) -> None:
        if statement.lstrip().upper().startswith("SELECT"):
            selects.append(statement)

    event.listen(sa_engine, "before_cursor_execute", _track)
    try:
        plan = service.create_plan(
            tenant_id="tenant-alpha",
            request=CreateMigrationPlanRequest(
                plan_name="Scale Query Plan",
                snapshot_id=leaf_snap.snapshot.snapshot_id,
                request_id="scale-plan-250",
            ),
            actor_id="sec-arch",
        )
        create_selects = len(selects)
        decs = service.list_decisions(
            plan_id=plan.plan_id,
            tenant_id="tenant-alpha",
            limit=50,
            offset=0,
        )
        graph = service.get_dependency_graph(
            plan_id=plan.plan_id,
            tenant_id="tenant-alpha",
            edge_limit=50,
            edge_offset=0,
        )
    finally:
        event.remove(sa_engine, "before_cursor_execute", _track)

    # O(1) bounded SELECTs for 252 assets (zero per-row db.refresh() N+1 queries)
    assert create_selects <= 12
    assert len(selects) <= 20
    assert bounded_preview.decisions_truncated is True
    assert len(bounded_preview.decisions) == 50
    assert len(decs) == 50
    assert graph.edges_truncated is True
    assert len(graph.edges) == 50

    all_decs = service.list_decisions(
        plan_id=plan.plan_id, tenant_id="tenant-alpha", limit=200, offset=0
    ) + service.list_decisions(
        plan_id=plan.plan_id, tenant_id="tenant-alpha", limit=200, offset=200
    )
    cert_dec = next(
        d
        for d in all_decs
        if d.source_location.startswith("/root/app/leaf.pem")
        and d.evidence_metadata.get("asset_type") == "certificate"
    )
    assert cert_dec.recommended_target_algorithm == "ML-DSA-65"

    root_preview = service.assess_snapshot_migration(
        tenant_id="tenant-alpha",
        request=MigrationAssessmentRequest(snapshot_id=root_snap.snapshot.snapshot_id),
    )
    root_cert_dec = next(
        d
        for d in root_preview.decisions
        if d.recommended_target_algorithm in {"SLH-DSA-SHA2-128s", "ML-DSA-65"}
        and d.source_type == "x509_pem"
        and d.evidence_metadata.get("asset_type") == "certificate"
    )
    assert root_cert_dec.recommended_target_algorithm == "SLH-DSA-SHA2-128s"
