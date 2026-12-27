"""Service orchestration for tenant-scoped PQC Migration Planning & Crypto Agility."""

from __future__ import annotations

import logging
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import ConflictError, NotFoundError, ValidationDomainError
from app.core.logging import request_id_var
from app.core.sanitization import (
    validate_identifier,
    validate_optional_identifier,
    validate_pagination,
    validate_tenant_id,
)
from app.domain.ports import TenantGovernancePort
from app.domain.types import (
    CorrelationContext,
    CryptographicMode,
    ModuleName,
    PrimitiveRole,
    QuantumReadinessStatus,
    RiskSeverity,
)
from app.modules.audit.contracts import AuditEventInput, AuditPort
from app.modules.crypto_engine import CryptoEnginePort
from app.modules.discovery import DiscoveredAsset, DiscoveryService
from app.modules.migration_engine.agility import (
    DEFAULT_CRYPTO_AGILITY_PROFILE,
    DEFAULT_MIGRATION_POLICY,
    CryptoAgilityProfileConfig,
    MigrationPolicyConfig,
)
from app.modules.migration_engine.contracts import (
    MAX_MIGRATION_INLINE_ITEMS,
    MAX_MIGRATION_SNAPSHOT_ASSETS,
    VALID_PLAN_TRANSITIONS,
    AlgorithmLifecycleState,
    BlockerCategory,
    CreateMigrationPlanRequest,
    DependencyEdgeType,
    MigrationAssessmentPreview,
    MigrationAssessmentRequest,
    MigrationAssetDecision,
    MigrationBlockerRecord,
    MigrationDecisionDelta,
    MigrationDecisionType,
    MigrationDependencyEdge,
    MigrationDependencyGraph,
    MigrationDependencyNode,
    MigrationPlanComparison,
    MigrationPlanRecord,
    MigrationPlanStatus,
    MigrationPlanVersionSummary,
    MigrationRoadmapStageSummary,
    MigrationStage,
    PersistedCryptoAgilityProfile,
    PersistedMigrationPolicy,
    RefreshMigrationPlanRequest,
    ResolveMigrationBlockerRequest,
    TransitionMigrationPlanRequest,
)
from app.modules.migration_engine.engine import PqcMigrationEngine
from app.modules.migration_engine.models import (
    CryptoAgilityProfileModel,
    MigrationBlockerModel,
    MigrationDecisionModel,
    MigrationDependencyModel,
    MigrationPlanModel,
    MigrationPlanVersionModel,
    MigrationPolicyModel,
)
from app.modules.migration_engine.repository import (
    CryptoAgilityProfileRepository,
    MigrationPlanRepository,
    MigrationPolicyRepository,
)
from app.modules.risk_engine import HndlAssetFinding, HndlRiskService, StandardsReference

logger = logging.getLogger(__name__)
_INTERNAL_PAGE_SIZE = 200
_NON_WAIVABLE_BLOCKER_CATEGORIES: frozenset[BlockerCategory] = frozenset(
    {
        BlockerCategory.UNKNOWN_OR_CONFLICTING_EVIDENCE,
        BlockerCategory.SYMMETRIC_KEM_CHAIN_MISSING,
        BlockerCategory.PROHIBITED_OR_DEPRECATED_PRIMITIVE,
        BlockerCategory.STALE_SOURCE_EVIDENCE,
    }
)


class MigrationPlanningService:
    """Orchestrates crypto-agility policies, dependency graphs, and versioned migration plans."""

    def __init__(
        self,
        session: Session | None = None,
        *,
        discovery_service: DiscoveryService | None = None,
        risk_service: HndlRiskService | None = None,
        crypto_engine: CryptoEnginePort | None = None,
        engine: PqcMigrationEngine | None = None,
        audit_port: AuditPort | None = None,
        governance_port: TenantGovernancePort | None = None,
        max_snapshot_assets: int = MAX_MIGRATION_SNAPSHOT_ASSETS,
    ) -> None:
        self._session = session
        self._discovery = discovery_service if discovery_service is not None else DiscoveryService()
        self._risk_service = (
            risk_service
            if risk_service is not None
            else HndlRiskService(discovery_service=self._discovery, crypto_engine=crypto_engine)
        )
        self._engine = (
            engine if engine is not None else PqcMigrationEngine(crypto_engine=crypto_engine)
        )
        self._audit_port = audit_port
        self._governance_port = governance_port
        self._max_snapshot_assets = max_snapshot_assets

    def _require_session(self, session: Session | None) -> Session:
        resolved = session if session is not None else self._session
        if resolved is None:
            raise ValidationDomainError(
                "MigrationPlanningService requires an active SQLAlchemy Session."
            )
        return resolved

    def _emit_audit_event(
        self,
        *,
        action: str,
        resource_type: str,
        resource_id: str,
        outcome: str,
        tenant_id: str,
        actor_id: str | None,
        request_id: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        safe_meta = dict(metadata or {})
        safe_meta["tenant_id"] = tenant_id
        logger.info(
            action,
            extra={
                "extra_fields": {
                    "event": action,
                    "source_module": ModuleName.MIGRATION_ENGINE.value,
                    "tenant_id": tenant_id,
                    "actor_id": actor_id,
                    "resource_type": resource_type,
                    "resource_id": resource_id,
                    "outcome": outcome,
                    "request_id": request_id,
                    **safe_meta,
                }
            },
        )
        if self._audit_port is not None:
            self._audit_port.record_event(
                AuditEventInput(
                    source_module=ModuleName.MIGRATION_ENGINE,
                    action=action,
                    resource_type=resource_type,
                    resource_id=resource_id[:128],
                    outcome=outcome,
                    metadata=safe_meta,
                ),
                context=CorrelationContext(request_id=request_id, actor_id=actor_id),
            )

    def _resolve_req_id(self, explicit: str | None) -> str:
        raw_ctx = request_id_var.get("-")
        candidate = explicit or (raw_ctx if raw_ctx != "-" else str(uuid.uuid4()))
        return validate_identifier(candidate, field_name="request_id", max_length=64)

    # ------------------------------------------------------------------
    # Policies & Crypto Agility Profiles
    # ------------------------------------------------------------------

    def create_policy_version(
        self,
        *,
        tenant_id: str,
        policy: MigrationPolicyConfig,
        is_active: bool = True,
        actor_id: str | None = None,
        request_id: str | None = None,
        session: Session | None = None,
    ) -> PersistedMigrationPolicy:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_optional_identifier(actor_id, field_name="actor_id", max_length=128)
        corr_req = self._resolve_req_id(request_id)
        repo = MigrationPolicyRepository(db)
        try:
            row = repo.create_policy_version(
                tenant_id=scoped_tenant,
                policy_name=policy.policy_name,
                policy_version=policy.policy_version,
                methodology_version=policy.methodology_version,
                policy_config=policy.model_dump(mode="json"),
                is_active=is_active,
                created_by_actor_id=clean_actor,
            )
            self._emit_audit_event(
                action="migration_policy_version_created",
                resource_type="migration_policy",
                resource_id=str(row.id),
                outcome="success",
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                request_id=corr_req,
                metadata={
                    "policy_name": row.policy_name,
                    "policy_version": row.policy_version,
                    "is_active": row.is_active,
                },
            )
            db.commit()
            db.refresh(row)
        except Exception:
            db.rollback()
            raise
        return self._to_policy_dto(row)

    def get_policy(
        self, *, policy_id: UUID, tenant_id: str, session: Session | None = None
    ) -> PersistedMigrationPolicy:
        db = self._require_session(session)
        row = MigrationPolicyRepository(db).get_by_id(policy_id, tenant_id=tenant_id)
        if row is None:
            raise NotFoundError(f"Migration policy '{policy_id}' was not found.")
        return self._to_policy_dto(row)

    def list_policies(
        self,
        *,
        tenant_id: str,
        policy_name: str | None = None,
        is_active: bool | None = None,
        limit: int = 50,
        offset: int = 0,
        session: Session | None = None,
    ) -> list[PersistedMigrationPolicy]:
        db = self._require_session(session)
        rows = MigrationPolicyRepository(db).list_policies(
            tenant_id=tenant_id,
            policy_name=policy_name,
            is_active=is_active,
            limit=limit,
            offset=offset,
        )
        return [self._to_policy_dto(r) for r in rows]

    def count_policies(
        self,
        *,
        tenant_id: str,
        policy_name: str | None = None,
        is_active: bool | None = None,
        session: Session | None = None,
    ) -> int:
        db = self._require_session(session)
        return MigrationPolicyRepository(db).count_policies(
            tenant_id=tenant_id, policy_name=policy_name, is_active=is_active
        )

    def create_agility_profile(
        self,
        *,
        tenant_id: str,
        profile: CryptoAgilityProfileConfig,
        is_active: bool = True,
        actor_id: str | None = None,
        request_id: str | None = None,
        session: Session | None = None,
    ) -> PersistedCryptoAgilityProfile:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_optional_identifier(actor_id, field_name="actor_id", max_length=128)
        corr_req = self._resolve_req_id(request_id)
        repo = CryptoAgilityProfileRepository(db)
        try:
            row = repo.create_profile_version(
                tenant_id=scoped_tenant,
                profile_name=profile.profile_name,
                profile_version=profile.profile_version,
                profile_config=profile.model_dump(mode="json"),
                is_active=is_active,
                created_by_actor_id=clean_actor,
            )
            self._emit_audit_event(
                action="crypto_agility_profile_created",
                resource_type="crypto_agility_profile",
                resource_id=str(row.id),
                outcome="success",
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                request_id=corr_req,
                metadata={
                    "profile_name": row.profile_name,
                    "profile_version": row.profile_version,
                    "is_active": row.is_active,
                },
            )
            db.commit()
            db.refresh(row)
        except Exception:
            db.rollback()
            raise
        return self._to_profile_dto(row)

    def get_agility_profile(
        self, *, profile_id: UUID, tenant_id: str, session: Session | None = None
    ) -> PersistedCryptoAgilityProfile:
        db = self._require_session(session)
        row = CryptoAgilityProfileRepository(db).get_by_id(profile_id, tenant_id=tenant_id)
        if row is None:
            raise NotFoundError(f"Crypto agility profile '{profile_id}' was not found.")
        return self._to_profile_dto(row)

    def list_agility_profiles(
        self,
        *,
        tenant_id: str,
        profile_name: str | None = None,
        is_active: bool | None = None,
        limit: int = 50,
        offset: int = 0,
        session: Session | None = None,
    ) -> list[PersistedCryptoAgilityProfile]:
        db = self._require_session(session)
        rows = CryptoAgilityProfileRepository(db).list_profiles(
            tenant_id=tenant_id,
            profile_name=profile_name,
            is_active=is_active,
            limit=limit,
            offset=offset,
        )
        return [self._to_profile_dto(r) for r in rows]

    def count_agility_profiles(
        self,
        *,
        tenant_id: str,
        profile_name: str | None = None,
        is_active: bool | None = None,
        session: Session | None = None,
    ) -> int:
        db = self._require_session(session)
        return CryptoAgilityProfileRepository(db).count_profiles(
            tenant_id=tenant_id, profile_name=profile_name, is_active=is_active
        )

    # ------------------------------------------------------------------
    # Assessment & Plan Creation
    # ------------------------------------------------------------------

    def assess_snapshot_migration(
        self,
        *,
        tenant_id: str,
        request: MigrationAssessmentRequest,
        include_details: bool = True,
        max_inline_items: int | None = None,
        session: Session | None = None,
    ) -> MigrationAssessmentPreview:
        """Compute a policy-driven migration preview without persisting a plan."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        if max_inline_items is not None and (
            max_inline_items < 0 or max_inline_items > MAX_MIGRATION_INLINE_ITEMS
        ):
            raise ValidationDomainError(
                f"max_inline_items must be between 0 and {MAX_MIGRATION_INLINE_ITEMS}."
            )
        resolved_pol_id, policy = self._resolve_policy(
            db=db, tenant_id=scoped_tenant, policy_id=request.policy_id
        )
        resolved_prof_id, agility_profile = self._resolve_agility_profile(
            db=db, tenant_id=scoped_tenant, profile_id=request.agility_profile_id
        )
        preview = self._build_preview(
            db=db,
            tenant_id=scoped_tenant,
            snapshot_id=request.snapshot_id,
            risk_assessment_id=request.risk_assessment_id,
            policy_id=resolved_pol_id,
            policy=policy,
            agility_profile_id=resolved_prof_id,
            agility_profile=agility_profile,
        )
        if not include_details:
            return self._bound_preview(preview, max_items=0)
        if max_inline_items is not None:
            return self._bound_preview(preview, max_items=max_inline_items)
        return preview

    def create_plan(
        self,
        *,
        tenant_id: str,
        request: CreateMigrationPlanRequest,
        actor_id: str | None = None,
        session: Session | None = None,
    ) -> MigrationPlanRecord:
        """Create and persist a versioned PQC migration plan atomically."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_optional_identifier(actor_id, field_name="actor_id", max_length=128)
        corr_req = self._resolve_req_id(request.request_id)
        plan_repo = MigrationPlanRepository(db)

        if request.request_id is not None and (
            plan_repo.get_by_request_id(corr_req, tenant_id=scoped_tenant) is not None
        ):
            raise ConflictError(
                f"Migration plan with request_id '{corr_req}' already exists for tenant."
            )

        if self._governance_port is not None:
            gov = self._governance_port.get_tenant_governance(tenant_id=scoped_tenant, session=db)
            if gov is not None and gov.tenant_status != "active":
                raise ConflictError(
                    f"Migration plan creation rejected because tenant status is "
                    f"'{gov.tenant_status}'."
                )

        resolved_pol_id, policy = self._resolve_policy(
            db=db, tenant_id=scoped_tenant, policy_id=request.policy_id
        )
        resolved_prof_id, agility_profile = self._resolve_agility_profile(
            db=db, tenant_id=scoped_tenant, profile_id=request.agility_profile_id
        )
        preview = self._build_preview(
            db=db,
            tenant_id=scoped_tenant,
            snapshot_id=request.snapshot_id,
            risk_assessment_id=request.risk_assessment_id,
            policy_id=resolved_pol_id,
            policy=policy,
            agility_profile_id=resolved_prof_id,
            agility_profile=agility_profile,
        )
        initial_stage = self._select_initial_stage(preview=preview, policy=policy)
        roadmap_dict = {
            "stages": [s.model_dump(mode="json") for s in preview.roadmap_stages],
            "methodology_notes": list(preview.methodology_notes),
        }
        dep_summary = {
            "nodes": [n.model_dump(mode="json") for n in preview.dependency_graph.nodes],
            "shared_node_ids": list(preview.dependency_graph.shared_node_ids),
            "recommended_sequence": list(preview.dependency_graph.recommended_sequence),
            "cycle_detected": preview.dependency_graph.cycle_detected,
            "ambiguities": list(preview.dependency_graph.ambiguities),
        }
        std_dicts = [r.model_dump(mode="json") for r in preview.standards_references]

        plan_id = uuid.uuid4()
        version_id = uuid.uuid4()
        plan_model = MigrationPlanModel(
            id=plan_id,
            tenant_id=scoped_tenant,
            plan_name=request.plan_name,
            snapshot_id=preview.snapshot_id,
            risk_assessment_id=preview.risk_assessment_id,
            policy_id=resolved_pol_id,
            agility_profile_id=resolved_prof_id,
            current_version=1,
            current_version_id=version_id,
            current_stage=initial_stage.value,
            status=MigrationPlanStatus.DRAFT.value,
            reassessment_required=False,
            reassessment_reason=None,
            total_assets_in_scope=preview.total_assets_evaluated,
            blocker_count=len(preview.blockers),
            decision_counts=preview.decision_counts,
            roadmap_summary=roadmap_dict,
            standards_references=std_dicts,
            request_id=corr_req,
            created_by_actor_id=clean_actor,
            updated_by_actor_id=clean_actor,
        )
        ver_model = MigrationPlanVersionModel(
            id=version_id,
            tenant_id=scoped_tenant,
            plan_id=plan_id,
            version_number=1,
            snapshot_id=preview.snapshot_id,
            risk_assessment_id=preview.risk_assessment_id,
            policy_id=resolved_pol_id,
            policy_name=policy.policy_name,
            policy_version=policy.policy_version,
            policy_snapshot=policy.model_dump(mode="json"),
            agility_profile_id=resolved_prof_id,
            agility_profile_name=agility_profile.profile_name,
            agility_profile_version=agility_profile.profile_version,
            agility_profile_snapshot=agility_profile.model_dump(mode="json"),
            methodology_version=policy.methodology_version,
            status_at_version=MigrationPlanStatus.DRAFT.value,
            stage_at_version=initial_stage.value,
            change_summary=request.change_summary,
            roadmap_summary=roadmap_dict,
            dependency_summary=dep_summary,
            standards_references=std_dicts,
            request_id=corr_req,
            created_by_actor_id=clean_actor,
        )
        dec_models = [
            self._to_decision_model(
                d, tenant_id=scoped_tenant, plan_id=plan_id, version_id=version_id
            )
            for d in preview.decisions
        ]
        edge_models = [
            self._to_edge_model(e, tenant_id=scoped_tenant, plan_id=plan_id, version_id=version_id)
            for e in preview.dependency_graph.edges
        ]
        blk_models = [
            self._to_blocker_model(
                b, tenant_id=scoped_tenant, plan_id=plan_id, version_id=version_id
            )
            for b in preview.blockers
        ]

        try:
            persisted_plan, _ = plan_repo.create_plan_with_version(
                plan=plan_model,
                version=ver_model,
                decisions=dec_models,
                dependencies=edge_models,
                blockers=blk_models,
            )
            self._emit_audit_event(
                action="migration_plan_created",
                resource_type="migration_plan",
                resource_id=str(persisted_plan.id),
                outcome="success",
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                request_id=corr_req,
                metadata={
                    "plan_name": persisted_plan.plan_name,
                    "snapshot_id": str(persisted_plan.snapshot_id),
                    "total_assets_in_scope": persisted_plan.total_assets_in_scope,
                    "blocker_count": persisted_plan.blocker_count,
                },
            )
            db.commit()
            db.refresh(persisted_plan)
        except IntegrityError as exc:
            db.rollback()
            raise ConflictError(
                "Migration plan persistence conflicted with existing tenant constraints."
            ) from exc
        except Exception:
            db.rollback()
            raise
        return self._to_plan_dto(persisted_plan)

    # ------------------------------------------------------------------
    # Plan Lifecycle Transitions, Refresh & Staleness Detection
    # ------------------------------------------------------------------

    def transition_plan_status(
        self,
        *,
        tenant_id: str,
        plan_id: UUID,
        request: TransitionMigrationPlanRequest,
        actor_id: str | None = None,
        request_id: str | None = None,
        session: Session | None = None,
    ) -> MigrationPlanRecord:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_optional_identifier(actor_id, field_name="actor_id", max_length=128)
        corr_req = self._resolve_req_id(request_id)
        repo = MigrationPlanRepository(db)

        try:
            if self._governance_port is not None:
                gov = self._governance_port.get_tenant_governance(
                    tenant_id=scoped_tenant, session=db
                )
                if gov is not None and gov.tenant_status != "active":
                    raise ConflictError(
                        f"Migration operation rejected because tenant status is "
                        f"'{gov.tenant_status}'."
                    )
            plan = repo.get_by_id_for_update(plan_id, tenant_id=scoped_tenant)
            if plan is None:
                raise NotFoundError(f"Migration plan '{plan_id}' was not found.")
            current_status = MigrationPlanStatus(plan.status)
            if plan.reassessment_required and request.target_status in {
                MigrationPlanStatus.APPROVED,
                MigrationPlanStatus.EXECUTING,
                MigrationPlanStatus.COMPLETED,
            }:
                raise ConflictError(
                    "Migration plan requires reassessment before approval, execution, or "
                    "completion."
                )
            if request.target_status not in VALID_PLAN_TRANSITIONS[current_status]:
                raise ConflictError(
                    f"Illegal migration plan transition from '{current_status.value}' to "
                    f"'{request.target_status.value}'."
                )
            if request.target_status in {
                MigrationPlanStatus.APPROVED,
                MigrationPlanStatus.EXECUTING,
                MigrationPlanStatus.COMPLETED,
            }:
                live_reasons = self._detect_staleness_reasons(
                    db=db, tenant_id=scoped_tenant, plan=plan
                )
                if live_reasons:
                    raise ConflictError(
                        "Migration plan requires reassessment before approval, execution, or "
                        f"completion: {'; '.join(live_reasons)}"
                    )
            if request.target_status == MigrationPlanStatus.COMPLETED:
                unresolved_critical = repo.count_blockers(
                    tenant_id=scoped_tenant,
                    plan_version_id=plan.current_version_id,
                    severity=RiskSeverity.CRITICAL,
                    is_resolved=False,
                )
                unresolved_high = repo.count_blockers(
                    tenant_id=scoped_tenant,
                    plan_version_id=plan.current_version_id,
                    severity=RiskSeverity.HIGH,
                    is_resolved=False,
                )
                if unresolved_critical + unresolved_high > 0:
                    raise ConflictError(
                        "Cannot complete migration plan while critical or high blockers remain "
                        "unresolved."
                    )

            prior_status = current_status.value
            plan.status = request.target_status.value
            if request.target_stage is not None:
                plan.current_stage = request.target_stage.value
            elif request.target_status == MigrationPlanStatus.COMPLETED:
                plan.current_stage = MigrationStage.COMPLETED.value
            if request.target_status == MigrationPlanStatus.REASSESSMENT_REQUIRED:
                plan.reassessment_required = True
                plan.reassessment_reason = request.reason
            plan.updated_by_actor_id = clean_actor
            db.flush()

            self._emit_audit_event(
                action="migration_plan_status_transitioned",
                resource_type="migration_plan",
                resource_id=str(plan.id),
                outcome="success",
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                request_id=corr_req,
                metadata={
                    "from_status": prior_status,
                    "to_status": plan.status,
                    "stage": plan.current_stage,
                    "reason": request.reason,
                },
            )
            db.commit()
            db.refresh(plan)
        except Exception:
            db.rollback()
            raise
        return self._to_plan_dto(plan)

    def refresh_plan(
        self,
        *,
        tenant_id: str,
        plan_id: UUID,
        request: RefreshMigrationPlanRequest,
        actor_id: str | None = None,
        session: Session | None = None,
    ) -> MigrationPlanRecord:
        """Create immutable plan version v+1 from updated Discovery, Risk, or Policy."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_optional_identifier(actor_id, field_name="actor_id", max_length=128)
        corr_req = self._resolve_req_id(request.request_id)
        repo = MigrationPlanRepository(db)

        if request.request_id is not None and (
            repo.get_version_by_request_id(corr_req, tenant_id=scoped_tenant) is not None
        ):
            raise ConflictError(
                f"Migration plan version with request_id '{corr_req}' already exists for tenant."
            )

        try:
            if self._governance_port is not None:
                gov = self._governance_port.get_tenant_governance(
                    tenant_id=scoped_tenant, session=db
                )
                if gov is not None and gov.tenant_status != "active":
                    raise ConflictError(
                        f"Migration operation rejected because tenant status is "
                        f"'{gov.tenant_status}'."
                    )
            plan = repo.get_by_id_for_update(plan_id, tenant_id=scoped_tenant)
            if plan is None:
                raise NotFoundError(f"Migration plan '{plan_id}' was not found.")
            if MigrationPlanStatus(plan.status) in {
                MigrationPlanStatus.SUPERSEDED,
                MigrationPlanStatus.ARCHIVED,
            }:
                raise ConflictError(
                    f"Cannot refresh migration plan in terminal status '{plan.status}'."
                )

            target_snapshot = request.snapshot_id or plan.snapshot_id
            target_risk_id = (
                request.risk_assessment_id
                if request.risk_assessment_id is not None
                else (plan.risk_assessment_id if request.snapshot_id is None else None)
            )
            target_pol_id = request.policy_id if request.policy_id is not None else plan.policy_id
            target_prof_id = (
                request.agility_profile_id
                if request.agility_profile_id is not None
                else plan.agility_profile_id
            )
            resolved_pol_id, policy = self._resolve_policy(
                db=db, tenant_id=scoped_tenant, policy_id=target_pol_id
            )
            resolved_prof_id, agility_profile = self._resolve_agility_profile(
                db=db, tenant_id=scoped_tenant, profile_id=target_prof_id
            )
            preview = self._build_preview(
                db=db,
                tenant_id=scoped_tenant,
                snapshot_id=target_snapshot,
                risk_assessment_id=target_risk_id,
                policy_id=resolved_pol_id,
                policy=policy,
                agility_profile_id=resolved_prof_id,
                agility_profile=agility_profile,
            )

            prior_ver = repo.get_version(
                plan_id=plan.id,
                tenant_id=scoped_tenant,
                version_number=plan.current_version,
            )
            next_ver_num = plan.current_version + 1
            next_ver_id = uuid.uuid4()
            next_stage = self._select_initial_stage(preview=preview, policy=policy)
            prior_status = MigrationPlanStatus(plan.status)
            material_change = (
                preview.snapshot_id != plan.snapshot_id
                or preview.risk_assessment_id != plan.risk_assessment_id
                or resolved_pol_id != plan.policy_id
                or resolved_prof_id != plan.agility_profile_id
                or preview.decision_counts != plan.decision_counts
                or len(preview.blockers) != plan.blocker_count
                or preview.total_assets_evaluated != plan.total_assets_in_scope
                or (
                    prior_ver is not None
                    and (
                        prior_ver.policy_snapshot != policy.model_dump(mode="json")
                        or prior_ver.agility_profile_snapshot
                        != agility_profile.model_dump(mode="json")
                    )
                )
            )
            if prior_status == MigrationPlanStatus.REASSESSMENT_REQUIRED:
                next_status = MigrationPlanStatus.IN_REVIEW.value
            elif (
                prior_status
                in {
                    MigrationPlanStatus.APPROVED,
                    MigrationPlanStatus.EXECUTING,
                    MigrationPlanStatus.COMPLETED,
                }
                and material_change
            ):
                # Material snapshot, risk, policy, or decision changes invalidate prior sign-off.
                next_status = MigrationPlanStatus.IN_REVIEW.value
            else:
                next_status = plan.status
            roadmap_dict = {
                "stages": [s.model_dump(mode="json") for s in preview.roadmap_stages],
                "methodology_notes": list(preview.methodology_notes),
            }
            dep_summary = {
                "nodes": [n.model_dump(mode="json") for n in preview.dependency_graph.nodes],
                "shared_node_ids": list(preview.dependency_graph.shared_node_ids),
                "recommended_sequence": list(preview.dependency_graph.recommended_sequence),
                "cycle_detected": preview.dependency_graph.cycle_detected,
                "ambiguities": list(preview.dependency_graph.ambiguities),
            }
            std_dicts = [r.model_dump(mode="json") for r in preview.standards_references]

            ver_model = MigrationPlanVersionModel(
                id=next_ver_id,
                tenant_id=scoped_tenant,
                plan_id=plan.id,
                version_number=next_ver_num,
                snapshot_id=preview.snapshot_id,
                risk_assessment_id=preview.risk_assessment_id,
                policy_id=resolved_pol_id,
                policy_name=policy.policy_name,
                policy_version=policy.policy_version,
                policy_snapshot=policy.model_dump(mode="json"),
                agility_profile_id=resolved_prof_id,
                agility_profile_name=agility_profile.profile_name,
                agility_profile_version=agility_profile.profile_version,
                agility_profile_snapshot=agility_profile.model_dump(mode="json"),
                methodology_version=policy.methodology_version,
                status_at_version=next_status,
                stage_at_version=next_stage.value,
                change_summary=request.change_summary,
                roadmap_summary=roadmap_dict,
                dependency_summary=dep_summary,
                standards_references=std_dicts,
                request_id=corr_req,
                created_by_actor_id=clean_actor,
            )
            dec_models = [
                self._to_decision_model(
                    d, tenant_id=scoped_tenant, plan_id=plan.id, version_id=next_ver_id
                )
                for d in preview.decisions
            ]
            edge_models = [
                self._to_edge_model(
                    e, tenant_id=scoped_tenant, plan_id=plan.id, version_id=next_ver_id
                )
                for e in preview.dependency_graph.edges
            ]
            blk_models = [
                self._to_blocker_model(
                    b, tenant_id=scoped_tenant, plan_id=plan.id, version_id=next_ver_id
                )
                for b in preview.blockers
            ]

            repo.append_plan_version(
                plan=plan,
                version=ver_model,
                decisions=dec_models,
                dependencies=edge_models,
                blockers=blk_models,
            )
            plan.snapshot_id = preview.snapshot_id
            plan.risk_assessment_id = preview.risk_assessment_id
            plan.policy_id = resolved_pol_id
            plan.agility_profile_id = resolved_prof_id
            plan.current_version = next_ver_num
            plan.current_version_id = next_ver_id
            plan.current_stage = next_stage.value
            plan.status = next_status
            plan.reassessment_required = False
            plan.reassessment_reason = None
            plan.total_assets_in_scope = preview.total_assets_evaluated
            plan.blocker_count = len(preview.blockers)
            plan.decision_counts = preview.decision_counts
            plan.roadmap_summary = roadmap_dict
            plan.standards_references = std_dicts
            plan.updated_by_actor_id = clean_actor
            db.flush()

            self._emit_audit_event(
                action="migration_plan_refreshed",
                resource_type="migration_plan",
                resource_id=str(plan.id),
                outcome="success",
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                request_id=corr_req,
                metadata={
                    "version_number": next_ver_num,
                    "snapshot_id": str(plan.snapshot_id),
                    "change_summary": request.change_summary,
                },
            )
            db.commit()
            db.refresh(plan)
        except IntegrityError as exc:
            db.rollback()
            raise ConflictError(
                "Migration plan refresh conflicted with version constraints."
            ) from exc
        except Exception:
            db.rollback()
            raise
        return self._to_plan_dto(plan)

    def check_plan_staleness(
        self,
        *,
        tenant_id: str,
        plan_id: UUID,
        actor_id: str | None = None,
        request_id: str | None = None,
        session: Session | None = None,
    ) -> MigrationPlanRecord:
        """Detect newer CBOM snapshots or HNDL reassessments and flag plan stale if outdated."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_optional_identifier(actor_id, field_name="actor_id", max_length=128)
        corr_req = self._resolve_req_id(request_id)
        repo = MigrationPlanRepository(db)

        try:
            if self._governance_port is not None:
                gov = self._governance_port.get_tenant_governance(
                    tenant_id=scoped_tenant, session=db
                )
                if gov is not None and gov.tenant_status != "active":
                    raise ConflictError(
                        f"Migration operation rejected because tenant status is "
                        f"'{gov.tenant_status}'."
                    )
            plan = repo.get_by_id_for_update(plan_id, tenant_id=scoped_tenant)
            if plan is None:
                raise NotFoundError(f"Migration plan '{plan_id}' was not found.")

            reasons = self._detect_staleness_reasons(db=db, tenant_id=scoped_tenant, plan=plan)

            if reasons and MigrationPlanStatus(plan.status) not in {
                MigrationPlanStatus.SUPERSEDED,
                MigrationPlanStatus.ARCHIVED,
            }:
                plan.reassessment_required = True
                plan.reassessment_reason = "; ".join(reasons)[:256]
                plan.status = MigrationPlanStatus.REASSESSMENT_REQUIRED.value
                plan.updated_by_actor_id = clean_actor
                db.flush()
                self._emit_audit_event(
                    action="migration_plan_marked_stale",
                    resource_type="migration_plan",
                    resource_id=str(plan.id),
                    outcome="stale_detected",
                    tenant_id=scoped_tenant,
                    actor_id=clean_actor,
                    request_id=corr_req,
                    metadata={"reason": plan.reassessment_reason},
                )
            db.commit()
            db.refresh(plan)
        except Exception:
            db.rollback()
            raise
        return self._to_plan_dto(plan)

    def resolve_blocker(
        self,
        *,
        tenant_id: str,
        plan_id: UUID,
        blocker_id: UUID,
        request: ResolveMigrationBlockerRequest,
        actor_id: str | None = None,
        session: Session | None = None,
    ) -> MigrationBlockerRecord:
        """Resolve an eligible non-algorithmic blocker on the current plan version."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_optional_identifier(actor_id, field_name="actor_id", max_length=128)
        corr_req = self._resolve_req_id(request.request_id)
        repo = MigrationPlanRepository(db)

        try:
            if self._governance_port is not None:
                gov = self._governance_port.get_tenant_governance(
                    tenant_id=scoped_tenant, session=db
                )
                if gov is not None and gov.tenant_status != "active":
                    raise ConflictError(
                        f"Migration operation rejected because tenant status is "
                        f"'{gov.tenant_status}'."
                    )
            plan = repo.get_by_id_for_update(plan_id, tenant_id=scoped_tenant)
            if plan is None:
                raise NotFoundError(f"Migration plan '{plan_id}' was not found.")
            if MigrationPlanStatus(plan.status) in {
                MigrationPlanStatus.SUPERSEDED,
                MigrationPlanStatus.ARCHIVED,
            }:
                raise ConflictError(
                    f"Cannot resolve blockers on migration plan in status '{plan.status}'."
                )

            blk = repo.get_blocker_by_id_for_update(
                blocker_id, tenant_id=scoped_tenant, plan_id=plan.id
            )
            if blk is None:
                raise NotFoundError(f"Migration blocker '{blocker_id}' was not found.")
            if blk.plan_version_id != plan.current_version_id:
                raise ConflictError("Blockers on historical migration plan versions are immutable.")
            if blk.is_resolved:
                raise ConflictError(f"Migration blocker '{blocker_id}' is already resolved.")

            category = BlockerCategory(blk.category)
            if category in _NON_WAIVABLE_BLOCKER_CATEGORIES:
                raise ConflictError(
                    f"Blocker category '{category.value}' reflects cryptographic evidence or "
                    "policy compliance and cannot be waived manually; update source evidence or "
                    "policy and refresh the plan."
                )

            now = datetime.now(UTC)
            merged_refs = list(
                dict.fromkeys(
                    [
                        *(blk.evidence_refs or []),
                        *[f"resolution_evidence:{ref}" for ref in request.resolution_evidence_refs],
                    ]
                )
            )[:64]
            blk.is_resolved = True
            blk.resolved_at = now
            blk.resolved_by_actor_id = clean_actor
            blk.resolution_notes = request.resolution_rationale
            blk.evidence_refs = merged_refs
            plan.updated_by_actor_id = clean_actor
            db.flush()

            self._emit_audit_event(
                action="migration_blocker_resolved",
                resource_type="migration_blocker",
                resource_id=str(blk.id),
                outcome="success",
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                request_id=corr_req,
                metadata={
                    "plan_id": str(plan.id),
                    "plan_version_id": str(plan.current_version_id),
                    "category": blk.category,
                    "severity": blk.severity,
                    "evidence_ref_count": len(request.resolution_evidence_refs),
                },
            )
            db.commit()
            db.refresh(blk)
        except Exception:
            db.rollback()
            raise
        return self._to_blocker_dto(blk)

    def _detect_staleness_reasons(
        self, *, db: Session, tenant_id: str, plan: MigrationPlanModel
    ) -> list[str]:
        reasons: list[str] = []
        snap_meta = self._discovery.get_snapshot_metadata(
            snapshot_id=plan.snapshot_id, tenant_id=tenant_id, session=db
        )
        latest_snaps = self._discovery.list_snapshots(
            tenant_id=tenant_id,
            target_id=snap_meta.target_id,
            limit=20,
            offset=0,
            session=db,
        )
        max_ver = max(
            (s.snapshot_version for s in latest_snaps), default=snap_meta.snapshot_version
        )
        if max_ver > snap_meta.snapshot_version:
            reasons.append(
                f"Newer CBOM snapshot version {max_ver} detected "
                f"(plan based on v{snap_meta.snapshot_version})."
            )

        snapshot_risks = self._risk_service.list_assessments(
            tenant_id=tenant_id,
            snapshot_id=plan.snapshot_id,
            limit=20,
            offset=0,
            session=db,
        )
        if plan.risk_assessment_id is None and snapshot_risks:
            reasons.append("New HNDL risk assessment is now available for the source snapshot.")
        elif plan.risk_assessment_id is not None:
            linked_risk = self._risk_service.get_assessment(
                assessment_id=plan.risk_assessment_id,
                tenant_id=tenant_id,
                include_findings=False,
                session=db,
            )
            for candidate in snapshot_risks:
                if candidate.created_at > linked_risk.created_at:
                    reasons.append(
                        f"Newer HNDL risk assessment '{candidate.assessment_id}' supersedes "
                        f"linked assessment '{linked_risk.assessment_id}'."
                    )
                    break
        return reasons

    # ------------------------------------------------------------------
    # Retrieval & Historical Comparison
    # ------------------------------------------------------------------

    def get_plan(
        self, *, plan_id: UUID, tenant_id: str, session: Session | None = None
    ) -> MigrationPlanRecord:
        db = self._require_session(session)
        row = MigrationPlanRepository(db).get_by_id(plan_id, tenant_id=tenant_id)
        if row is None:
            raise NotFoundError(f"Migration plan '{plan_id}' was not found.")
        return self._to_plan_dto(row)

    def get_plan_summary(
        self,
        plan_id: UUID,
        *,
        tenant_id: str,
        context: CorrelationContext,
        session: Session | None = None,
    ) -> MigrationPlanRecord | None:
        del context
        db = self._require_session(session)
        row = MigrationPlanRepository(db).get_by_id(plan_id, tenant_id=tenant_id)
        return self._to_plan_dto(row) if row is not None else None

    def list_plans(
        self,
        *,
        tenant_id: str,
        snapshot_id: UUID | None = None,
        status: MigrationPlanStatus | None = None,
        reassessment_required: bool | None = None,
        limit: int = 50,
        offset: int = 0,
        session: Session | None = None,
    ) -> list[MigrationPlanRecord]:
        db = self._require_session(session)
        rows = MigrationPlanRepository(db).list_plans(
            tenant_id=tenant_id,
            snapshot_id=snapshot_id,
            status=status,
            reassessment_required=reassessment_required,
            limit=limit,
            offset=offset,
        )
        return [self._to_plan_dto(r) for r in rows]

    def count_plans(
        self,
        *,
        tenant_id: str,
        snapshot_id: UUID | None = None,
        status: MigrationPlanStatus | None = None,
        reassessment_required: bool | None = None,
        session: Session | None = None,
    ) -> int:
        db = self._require_session(session)
        return MigrationPlanRepository(db).count_plans(
            tenant_id=tenant_id,
            snapshot_id=snapshot_id,
            status=status,
            reassessment_required=reassessment_required,
        )

    def list_plan_versions(
        self,
        *,
        plan_id: UUID,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
        session: Session | None = None,
    ) -> list[MigrationPlanVersionSummary]:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        repo = MigrationPlanRepository(db)
        if repo.get_by_id(plan_id, tenant_id=scoped_tenant) is None:
            raise NotFoundError(f"Migration plan '{plan_id}' was not found.")
        rows = repo.list_versions(
            plan_id=plan_id, tenant_id=scoped_tenant, limit=limit, offset=offset
        )
        return [self._to_version_dto(r) for r in rows]

    def count_plan_versions(
        self, *, plan_id: UUID, tenant_id: str, session: Session | None = None
    ) -> int:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        repo = MigrationPlanRepository(db)
        if repo.get_by_id(plan_id, tenant_id=scoped_tenant) is None:
            raise NotFoundError(f"Migration plan '{plan_id}' was not found.")
        return repo.count_versions(plan_id=plan_id, tenant_id=scoped_tenant)

    def list_decisions(
        self,
        *,
        plan_id: UUID,
        tenant_id: str,
        version_number: int | None = None,
        decision: MigrationDecisionType | None = None,
        stage: MigrationStage | None = None,
        limit: int = 50,
        offset: int = 0,
        session: Session | None = None,
    ) -> list[MigrationAssetDecision]:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        ver_row = self._resolve_plan_version(
            db=db, plan_id=plan_id, tenant_id=scoped_tenant, version_number=version_number
        )
        rows = MigrationPlanRepository(db).list_decisions(
            tenant_id=scoped_tenant,
            plan_version_id=ver_row.id,
            decision=decision,
            stage=stage,
            limit=limit,
            offset=offset,
        )
        return [self._to_decision_dto(r) for r in rows]

    def count_decisions(
        self,
        *,
        plan_id: UUID,
        tenant_id: str,
        version_number: int | None = None,
        decision: MigrationDecisionType | None = None,
        stage: MigrationStage | None = None,
        session: Session | None = None,
    ) -> int:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        ver_row = self._resolve_plan_version(
            db=db, plan_id=plan_id, tenant_id=scoped_tenant, version_number=version_number
        )
        return MigrationPlanRepository(db).count_decisions(
            tenant_id=scoped_tenant,
            plan_version_id=ver_row.id,
            decision=decision,
            stage=stage,
        )

    def get_dependency_graph(
        self,
        *,
        plan_id: UUID,
        tenant_id: str,
        version_number: int | None = None,
        edge_limit: int = MAX_MIGRATION_INLINE_ITEMS,
        edge_offset: int = 0,
        session: Session | None = None,
    ) -> MigrationDependencyGraph:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=edge_limit, offset=edge_offset)
        ver_row = self._resolve_plan_version(
            db=db, plan_id=plan_id, tenant_id=scoped_tenant, version_number=version_number
        )
        repo = MigrationPlanRepository(db)
        edge_rows = repo.list_dependencies(
            tenant_id=scoped_tenant,
            plan_version_id=ver_row.id,
            limit=edge_limit,
            offset=edge_offset,
        )
        total_edges = repo.count_dependencies(
            tenant_id=scoped_tenant,
            plan_version_id=ver_row.id,
        )
        dep_summary = ver_row.dependency_summary or {}
        raw_nodes = list(dep_summary.get("nodes", []))
        nodes = tuple(
            MigrationDependencyNode.model_validate(n)
            for n in raw_nodes[:MAX_MIGRATION_INLINE_ITEMS]
        )
        edges = tuple(
            MigrationDependencyEdge(
                source_node_id=r.source_node_id,
                target_node_id=r.target_node_id,
                edge_type=DependencyEdgeType(r.edge_type),
                is_ambiguous=r.is_ambiguous,
                evidence_basis=r.evidence_basis,
                metadata=dict(r.edge_metadata),
            )
            for r in edge_rows
        )
        return MigrationDependencyGraph(
            snapshot_id=ver_row.snapshot_id,
            nodes=nodes,
            edges=edges,
            total_nodes=len(raw_nodes),
            total_edges=total_edges,
            edge_limit=edge_limit,
            edge_offset=edge_offset,
            edges_truncated=(edge_offset + len(edge_rows) < total_edges)
            or (len(raw_nodes) > MAX_MIGRATION_INLINE_ITEMS),
            shared_node_ids=tuple(str(x) for x in dep_summary.get("shared_node_ids", [])),
            recommended_sequence=tuple(str(x) for x in dep_summary.get("recommended_sequence", [])),
            cycle_detected=bool(dep_summary.get("cycle_detected", False)),
            ambiguities=tuple(str(x) for x in dep_summary.get("ambiguities", [])),
        )

    def list_blockers(
        self,
        *,
        plan_id: UUID,
        tenant_id: str,
        version_number: int | None = None,
        severity: RiskSeverity | None = None,
        category: BlockerCategory | None = None,
        is_resolved: bool | None = None,
        limit: int = 50,
        offset: int = 0,
        session: Session | None = None,
    ) -> list[MigrationBlockerRecord]:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        ver_row = self._resolve_plan_version(
            db=db, plan_id=plan_id, tenant_id=scoped_tenant, version_number=version_number
        )
        rows = MigrationPlanRepository(db).list_blockers(
            tenant_id=scoped_tenant,
            plan_version_id=ver_row.id,
            severity=severity,
            category=category,
            is_resolved=is_resolved,
            limit=limit,
            offset=offset,
        )
        return [self._to_blocker_dto(r) for r in rows]

    def count_blockers(
        self,
        *,
        plan_id: UUID,
        tenant_id: str,
        version_number: int | None = None,
        severity: RiskSeverity | None = None,
        category: BlockerCategory | None = None,
        is_resolved: bool | None = None,
        session: Session | None = None,
    ) -> int:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        ver_row = self._resolve_plan_version(
            db=db, plan_id=plan_id, tenant_id=scoped_tenant, version_number=version_number
        )
        return MigrationPlanRepository(db).count_blockers(
            tenant_id=scoped_tenant,
            plan_version_id=ver_row.id,
            severity=severity,
            category=category,
            is_resolved=is_resolved,
        )

    def compare_plan_versions(
        self,
        *,
        tenant_id: str,
        baseline_plan_id: UUID,
        target_plan_id: UUID,
        baseline_version: int | None = None,
        target_version: int | None = None,
        delta_limit: int | None = None,
        delta_offset: int = 0,
        session: Session | None = None,
    ) -> MigrationPlanComparison:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        if delta_limit is not None:
            validate_pagination(limit=delta_limit, offset=delta_offset)
        elif delta_offset < 0:
            raise ValidationDomainError("delta_offset must be >= 0.")

        base_ver = self._resolve_plan_version(
            db=db,
            plan_id=baseline_plan_id,
            tenant_id=scoped_tenant,
            version_number=baseline_version,
        )
        tgt_ver = self._resolve_plan_version(
            db=db,
            plan_id=target_plan_id,
            tenant_id=scoped_tenant,
            version_number=target_version,
        )
        repo = MigrationPlanRepository(db)
        base_decs = repo.list_all_decisions_for_version(
            tenant_id=scoped_tenant,
            plan_version_id=base_ver.id,
            max_items=self._max_snapshot_assets,
        )
        tgt_decs = repo.list_all_decisions_for_version(
            tenant_id=scoped_tenant,
            plan_version_id=tgt_ver.id,
            max_items=self._max_snapshot_assets,
        )
        base_blk_cnt = repo.count_blockers(tenant_id=scoped_tenant, plan_version_id=base_ver.id)
        tgt_blk_cnt = repo.count_blockers(tenant_id=scoped_tenant, plan_version_id=tgt_ver.id)

        base_buckets: dict[str, list[MigrationDecisionModel]] = {}
        tgt_buckets: dict[str, list[MigrationDecisionModel]] = {}
        for r in base_decs:
            base_buckets.setdefault(self._logical_decision_key(r), []).append(r)
        for r in tgt_decs:
            tgt_buckets.setdefault(self._logical_decision_key(r), []).append(r)

        deltas: list[MigrationDecisionDelta] = []
        unchanged = 0
        has_ambiguous_duplicates = False

        for lkey in sorted(set(base_buckets.keys()) | set(tgt_buckets.keys())):
            b_list = sorted(
                base_buckets.get(lkey, ()),
                key=lambda r: (
                    r.decision,
                    r.target_stage,
                    r.recommended_target_algorithm or "",
                    str(r.asset_id),
                ),
            )
            t_list = sorted(
                tgt_buckets.get(lkey, ()),
                key=lambda r: (
                    r.decision,
                    r.target_stage,
                    r.recommended_target_algorithm or "",
                    str(r.asset_id),
                ),
            )
            if len(b_list) == 1 and len(t_list) == 1:
                delta = self._compare_decision_pair(b_list[0], t_list[0], lkey=lkey)
                if delta is None:
                    unchanged += 1
                else:
                    deltas.append(delta)
            elif not b_list:
                for t in t_list:
                    deltas.append(
                        MigrationDecisionDelta(
                            logical_asset_key=lkey,
                            normalized_algorithm=t.normalized_algorithm,
                            source_location=t.source_location,
                            change_type="added",
                            target_decision=MigrationDecisionType(t.decision),
                            target_stage=MigrationStage(t.target_stage),
                            target_algorithm=t.recommended_target_algorithm,
                            explanation="Asset decision added in target migration plan version.",
                        )
                    )
            elif not t_list:
                for b in b_list:
                    deltas.append(
                        MigrationDecisionDelta(
                            logical_asset_key=lkey,
                            normalized_algorithm=b.normalized_algorithm,
                            source_location=b.source_location,
                            change_type="removed",
                            baseline_decision=MigrationDecisionType(b.decision),
                            baseline_stage=MigrationStage(b.target_stage),
                            baseline_target_algorithm=b.recommended_target_algorithm,
                            explanation=(
                                "Asset decision removed from target migration plan version."
                            ),
                        )
                    )
            else:
                has_ambiguous_duplicates = True
                sample = t_list[0]
                deltas.append(
                    MigrationDecisionDelta(
                        logical_asset_key=lkey,
                        normalized_algorithm=sample.normalized_algorithm,
                        source_location=sample.source_location,
                        change_type="ambiguous_duplicate",
                        baseline_decision=MigrationDecisionType(b_list[0].decision),
                        target_decision=MigrationDecisionType(t_list[0].decision),
                        baseline_stage=MigrationStage(b_list[0].target_stage),
                        target_stage=MigrationStage(t_list[0].target_stage),
                        baseline_target_algorithm=b_list[0].recommended_target_algorithm,
                        target_algorithm=t_list[0].recommended_target_algorithm,
                        explanation=(
                            f"Ambiguous duplicate logical identity ({len(b_list)} baseline vs "
                            f"{len(t_list)} target entries) cannot be matched 1:1 without "
                            "unique bom_ref or fingerprint evidence."
                        ),
                    )
                )

        policy_changed = (
            base_ver.policy_name != tgt_ver.policy_name
            or base_ver.policy_version != tgt_ver.policy_version
            or base_ver.policy_snapshot != tgt_ver.policy_snapshot
        )
        agility_changed = (
            base_ver.agility_profile_name != tgt_ver.agility_profile_name
            or base_ver.agility_profile_version != tgt_ver.agility_profile_version
            or base_ver.agility_profile_snapshot != tgt_ver.agility_profile_snapshot
        )
        notes: list[str] = []
        if policy_changed:
            notes.append(
                f"Policy changed: {base_ver.policy_name}@{base_ver.policy_version} -> "
                f"{tgt_ver.policy_name}@{tgt_ver.policy_version}"
            )
        if agility_changed:
            notes.append(
                f"Crypto agility profile changed: "
                f"{base_ver.agility_profile_name}@{base_ver.agility_profile_version} -> "
                f"{tgt_ver.agility_profile_name}@{tgt_ver.agility_profile_version}"
            )
        if has_ambiguous_duplicates:
            notes.append(
                "One or more duplicate logical identities were flagged as ambiguous_duplicate "
                "instead of overwriting entries."
            )

        total_deltas = len(deltas)
        if delta_limit is not None:
            paged = tuple(deltas[delta_offset : delta_offset + delta_limit])
            truncated = delta_offset + len(paged) < total_deltas
        else:
            paged = tuple(deltas[delta_offset:])
            truncated = False

        return MigrationPlanComparison(
            tenant_id=scoped_tenant,
            baseline_plan_id=base_ver.plan_id,
            baseline_version=base_ver.version_number,
            target_plan_id=tgt_ver.plan_id,
            target_version=tgt_ver.version_number,
            policy_changed=policy_changed,
            agility_profile_changed=agility_changed,
            decision_deltas=paged,
            total_deltas=total_deltas,
            delta_limit=delta_limit,
            delta_offset=delta_offset,
            deltas_truncated=truncated,
            unchanged_count=unchanged,
            blocker_count_delta=tgt_blk_cnt - base_blk_cnt,
            methodology_notes=tuple(notes),
        )

    # ------------------------------------------------------------------
    # Internal Helpers & Mappers
    # ------------------------------------------------------------------

    def _resolve_policy(
        self, *, db: Session, tenant_id: str, policy_id: UUID | None
    ) -> tuple[UUID | None, MigrationPolicyConfig]:
        repo = MigrationPolicyRepository(db)
        if policy_id is not None:
            row = repo.get_by_id(policy_id, tenant_id=tenant_id)
            if row is None:
                raise NotFoundError(f"Migration policy '{policy_id}' was not found.")
            return row.id, MigrationPolicyConfig.model_validate(row.policy_config)
        active = repo.get_active_policy(tenant_id=tenant_id)
        if active is not None:
            return active.id, MigrationPolicyConfig.model_validate(active.policy_config)
        return None, DEFAULT_MIGRATION_POLICY

    def _resolve_agility_profile(
        self, *, db: Session, tenant_id: str, profile_id: UUID | None
    ) -> tuple[UUID | None, CryptoAgilityProfileConfig]:
        repo = CryptoAgilityProfileRepository(db)
        if profile_id is not None:
            row = repo.get_by_id(profile_id, tenant_id=tenant_id)
            if row is None:
                raise NotFoundError(f"Crypto agility profile '{profile_id}' was not found.")
            return row.id, CryptoAgilityProfileConfig.model_validate(row.profile_config)
        active = repo.get_active_profile(tenant_id=tenant_id)
        if active is not None:
            return active.id, CryptoAgilityProfileConfig.model_validate(active.profile_config)
        return None, DEFAULT_CRYPTO_AGILITY_PROFILE

    def _build_preview(
        self,
        *,
        db: Session,
        tenant_id: str,
        snapshot_id: UUID,
        risk_assessment_id: UUID | None,
        policy_id: UUID | None,
        policy: MigrationPolicyConfig,
        agility_profile_id: UUID | None,
        agility_profile: CryptoAgilityProfileConfig,
    ) -> MigrationAssessmentPreview:
        meta = self._discovery.get_snapshot_metadata(
            snapshot_id=snapshot_id, tenant_id=tenant_id, session=db
        )
        asset_total = self._discovery.count_assets(
            tenant_id=tenant_id, snapshot_id=meta.snapshot_id, session=db
        )
        if asset_total > self._max_snapshot_assets:
            raise ValidationDomainError(
                f"Snapshot '{snapshot_id}' asset count ({asset_total}) exceeds maximum migration "
                f"planning limit ({self._max_snapshot_assets})."
            )

        snapshot_detail = self._discovery.get_snapshot_detail(
            meta.snapshot_id, tenant_id=tenant_id, session=db
        )
        assets: Sequence[DiscoveredAsset] = (
            snapshot_detail.assets if snapshot_detail is not None else ()
        )
        cbom_doc = snapshot_detail.cbom_document if snapshot_detail is not None else None

        if policy.require_hndl_assessment and risk_assessment_id is None:
            raise ValidationDomainError(
                "Active migration policy requires a linked HNDL risk_assessment_id."
            )

        hndl_findings: list[HndlAssetFinding] = []
        if risk_assessment_id is not None:
            risk_assess = self._risk_service.get_assessment(
                assessment_id=risk_assessment_id,
                tenant_id=tenant_id,
                include_findings=False,
                session=db,
            )
            if risk_assess.snapshot_id != meta.snapshot_id:
                raise ValidationDomainError(
                    f"HNDL risk assessment '{risk_assessment_id}' does not match CBOM snapshot "
                    f"'{snapshot_id}'."
                )
            hndl_findings = self._load_hndl_findings_bounded(
                db=db, tenant_id=tenant_id, assessment_id=risk_assess.assessment_id
            )

        return self._engine.assess_snapshot(
            tenant_id=tenant_id,
            snapshot_id=meta.snapshot_id,
            assets=assets,
            cbom_document=cbom_doc,
            hndl_findings=hndl_findings,
            risk_assessment_id=risk_assessment_id,
            policy_id=policy_id,
            agility_profile_id=agility_profile_id,
            policy=policy,
            agility_profile=agility_profile,
        )

    def _load_hndl_findings_bounded(
        self, *, db: Session, tenant_id: str, assessment_id: UUID
    ) -> list[HndlAssetFinding]:
        total = self._risk_service.count_findings(
            assessment_id=assessment_id, tenant_id=tenant_id, session=db
        )
        if total > self._max_snapshot_assets:
            raise ValidationDomainError(
                f"HNDL findings count ({total}) exceeds migration planning limit "
                f"({self._max_snapshot_assets})."
            )
        collected: list[HndlAssetFinding] = []
        offset = 0
        while len(collected) < total:
            page = self._risk_service.list_findings(
                assessment_id=assessment_id,
                tenant_id=tenant_id,
                limit=_INTERNAL_PAGE_SIZE,
                offset=offset,
                session=db,
            )
            if not page:
                break
            collected.extend(page)
            if len(page) < _INTERNAL_PAGE_SIZE:
                break
            offset += _INTERNAL_PAGE_SIZE
        return collected

    def _resolve_plan_version(
        self,
        *,
        db: Session,
        plan_id: UUID,
        tenant_id: str,
        version_number: int | None,
    ) -> MigrationPlanVersionModel:
        repo = MigrationPlanRepository(db)
        plan = repo.get_by_id(plan_id, tenant_id=tenant_id)
        if plan is None:
            raise NotFoundError(f"Migration plan '{plan_id}' was not found.")
        target_ver = version_number if version_number is not None else plan.current_version
        ver = repo.get_version(plan_id=plan.id, tenant_id=tenant_id, version_number=target_ver)
        if ver is None:
            raise NotFoundError(f"Migration plan '{plan_id}' version {target_ver} was not found.")
        return ver

    @staticmethod
    def _select_initial_stage(
        *, preview: MigrationAssessmentPreview, policy: MigrationPolicyConfig
    ) -> MigrationStage:
        active_stages = {d.target_stage for d in preview.decisions}
        for stage in policy.stage_sequence:
            if stage in active_stages:
                return stage
        return policy.stage_sequence[0]

    @staticmethod
    def _bound_preview(
        preview: MigrationAssessmentPreview, *, max_items: int
    ) -> MigrationAssessmentPreview:
        decs = preview.decisions[:max_items]
        blks = preview.blockers[:max_items]
        nodes = preview.dependency_graph.nodes[:max_items]
        edges = preview.dependency_graph.edges[:max_items]
        total_nodes = preview.dependency_graph.total_nodes or len(preview.dependency_graph.nodes)
        total_edges = preview.dependency_graph.total_edges or len(preview.dependency_graph.edges)
        edges_truncated = len(edges) < total_edges or len(nodes) < total_nodes
        bounded_graph = preview.dependency_graph.model_copy(
            update={
                "nodes": nodes,
                "edges": edges,
                "total_nodes": total_nodes,
                "total_edges": total_edges,
                "edge_limit": max_items if max_items > 0 else None,
                "edge_offset": 0,
                "edges_truncated": edges_truncated,
                "shared_node_ids": preview.dependency_graph.shared_node_ids[:max_items],
                "recommended_sequence": preview.dependency_graph.recommended_sequence[:max_items],
            }
        )
        return preview.model_copy(
            update={
                "total_blockers": len(preview.blockers),
                "decisions": decs,
                "blockers": blks,
                "decisions_truncated": len(decs) < len(preview.decisions),
                "blockers_truncated": len(blks) < len(preview.blockers),
                "dependency_graph": bounded_graph,
            }
        )

    @staticmethod
    def _compare_decision_pair(
        b: MigrationDecisionModel,
        t: MigrationDecisionModel,
        *,
        lkey: str,
    ) -> MigrationDecisionDelta | None:
        if b.decision != t.decision:
            return MigrationDecisionDelta(
                logical_asset_key=lkey,
                normalized_algorithm=t.normalized_algorithm,
                source_location=t.source_location,
                change_type="decision_changed",
                baseline_decision=MigrationDecisionType(b.decision),
                target_decision=MigrationDecisionType(t.decision),
                baseline_stage=MigrationStage(b.target_stage),
                target_stage=MigrationStage(t.target_stage),
                baseline_target_algorithm=b.recommended_target_algorithm,
                target_algorithm=t.recommended_target_algorithm,
                explanation=f"Decision changed from '{b.decision}' to '{t.decision}'.",
            )
        if (
            b.target_stage != t.target_stage
            or b.recommended_target_algorithm != t.recommended_target_algorithm
        ):
            return MigrationDecisionDelta(
                logical_asset_key=lkey,
                normalized_algorithm=t.normalized_algorithm,
                source_location=t.source_location,
                change_type="stage_or_target_changed",
                baseline_decision=MigrationDecisionType(b.decision),
                target_decision=MigrationDecisionType(t.decision),
                baseline_stage=MigrationStage(b.target_stage),
                target_stage=MigrationStage(t.target_stage),
                baseline_target_algorithm=b.recommended_target_algorithm,
                target_algorithm=t.recommended_target_algorithm,
                explanation=(
                    f"Target stage/algorithm changed ({b.target_stage} -> {t.target_stage})."
                ),
            )
        return None

    @staticmethod
    def _logical_decision_key(row: MigrationDecisionModel) -> str:
        meta = row.evidence_metadata or {}
        asset_type = str(meta.get("asset_type") or "")
        stable_ref = (
            str(meta.get("bom_ref") or "")
            or str(meta.get("cert_sha256_fingerprint") or "")
            or str(meta.get("oid_or_iana_id") or "")
        )
        return "|".join(
            (
                row.source_type,
                row.source_location,
                asset_type,
                row.normalized_algorithm,
                row.primitive_role,
                stable_ref,
            )
        )

    @staticmethod
    def _to_policy_dto(row: MigrationPolicyModel) -> PersistedMigrationPolicy:
        return PersistedMigrationPolicy(
            policy_id=row.id,
            tenant_id=row.tenant_id,
            policy_name=row.policy_name,
            policy_version=row.policy_version,
            methodology_version=row.methodology_version,
            is_active=row.is_active,
            policy_config=dict(row.policy_config),
            created_by_actor_id=row.created_by_actor_id,
            created_at=row.created_at,
            updated_at=row.updated_at,
        )

    @staticmethod
    def _to_profile_dto(row: CryptoAgilityProfileModel) -> PersistedCryptoAgilityProfile:
        return PersistedCryptoAgilityProfile(
            profile_id=row.id,
            tenant_id=row.tenant_id,
            profile_name=row.profile_name,
            profile_version=row.profile_version,
            is_active=row.is_active,
            profile_config=dict(row.profile_config),
            created_by_actor_id=row.created_by_actor_id,
            created_at=row.created_at,
            updated_at=row.updated_at,
        )

    @staticmethod
    def _to_plan_dto(row: MigrationPlanModel) -> MigrationPlanRecord:
        roadmap_raw = row.roadmap_summary or {}
        stages = tuple(
            MigrationRoadmapStageSummary.model_validate(s) for s in roadmap_raw.get("stages", [])
        )
        return MigrationPlanRecord(
            plan_id=row.id,
            tenant_id=row.tenant_id,
            plan_name=row.plan_name,
            snapshot_id=row.snapshot_id,
            risk_assessment_id=row.risk_assessment_id,
            policy_id=row.policy_id,
            agility_profile_id=row.agility_profile_id,
            current_version=row.current_version,
            current_version_id=row.current_version_id,
            current_stage=MigrationStage(row.current_stage),
            status=MigrationPlanStatus(row.status),
            reassessment_required=row.reassessment_required,
            reassessment_reason=row.reassessment_reason,
            total_assets_in_scope=row.total_assets_in_scope,
            blocker_count=row.blocker_count,
            decision_counts=dict(row.decision_counts),
            roadmap_stages=stages,
            standards_references=tuple(
                StandardsReference.model_validate(s) for s in row.standards_references
            ),
            request_id=row.request_id,
            created_by_actor_id=row.created_by_actor_id,
            updated_by_actor_id=row.updated_by_actor_id,
            created_at=row.created_at,
            updated_at=row.updated_at,
        )

    @staticmethod
    def _to_version_dto(row: MigrationPlanVersionModel) -> MigrationPlanVersionSummary:
        return MigrationPlanVersionSummary(
            plan_version_id=row.id,
            plan_id=row.plan_id,
            tenant_id=row.tenant_id,
            version_number=row.version_number,
            snapshot_id=row.snapshot_id,
            risk_assessment_id=row.risk_assessment_id,
            policy_id=row.policy_id,
            policy_name=row.policy_name,
            policy_version=row.policy_version,
            agility_profile_id=row.agility_profile_id,
            agility_profile_name=row.agility_profile_name,
            agility_profile_version=row.agility_profile_version,
            methodology_version=row.methodology_version,
            status_at_version=MigrationPlanStatus(row.status_at_version),
            stage_at_version=MigrationStage(row.stage_at_version),
            change_summary=row.change_summary,
            roadmap_summary=dict(row.roadmap_summary),
            dependency_summary=dict(row.dependency_summary),
            standards_references=tuple(
                StandardsReference.model_validate(s) for s in row.standards_references
            ),
            created_by_actor_id=row.created_by_actor_id,
            created_at=row.created_at,
        )

    @staticmethod
    def _to_decision_model(
        dto: MigrationAssetDecision,
        *,
        tenant_id: str,
        plan_id: UUID,
        version_id: UUID,
    ) -> MigrationDecisionModel:
        return MigrationDecisionModel(
            tenant_id=tenant_id,
            plan_id=plan_id,
            plan_version_id=version_id,
            snapshot_id=dto.snapshot_id,
            asset_id=dto.asset_id,
            source_type=dto.source_type,
            source_location=dto.source_location,
            normalized_algorithm=dto.normalized_algorithm,
            parameter_set=dto.parameter_set,
            primitive_role=dto.primitive_role.value,
            cryptographic_mode=dto.cryptographic_mode.value,
            readiness=dto.readiness.value,
            lifecycle_state=dto.lifecycle_state.value,
            hndl_severity=dto.hndl_severity.value,
            priority_rank=dto.priority_rank,
            priority_score=dto.priority_score,
            decision=dto.decision.value,
            target_stage=dto.target_stage.value,
            recommended_target_algorithm=dto.recommended_target_algorithm,
            recommended_target_parameter_set=dto.recommended_target_parameter_set,
            target_primitive_role=(
                dto.target_primitive_role.value if dto.target_primitive_role is not None else None
            ),
            provider_capability_verified=dto.provider_capability_verified,
            rationale=dto.rationale,
            details_payload={
                "prerequisites": list(dto.prerequisites),
                "validation_requirements": list(dto.validation_requirements),
                "rollback_requirements": list(dto.rollback_requirements),
                "blocker_keys": list(dto.blocker_keys),
                "dependency_node_ids": list(dto.dependency_node_ids),
                "assumptions": list(dto.assumptions),
                "confidence_note": dto.confidence_note,
                "evidence_refs": list(dto.evidence_refs),
            },
            standards_references=[r.model_dump(mode="json") for r in dto.standards_references],
            evidence_metadata=dict(dto.evidence_metadata),
        )

    @staticmethod
    def _to_decision_dto(row: MigrationDecisionModel) -> MigrationAssetDecision:
        details = row.details_payload or {}
        return MigrationAssetDecision(
            decision_id=row.id,
            plan_id=row.plan_id,
            plan_version_id=row.plan_version_id,
            tenant_id=row.tenant_id,
            snapshot_id=row.snapshot_id,
            asset_id=row.asset_id,
            source_type=row.source_type,
            source_location=row.source_location,
            normalized_algorithm=row.normalized_algorithm,
            parameter_set=row.parameter_set,
            primitive_role=PrimitiveRole(row.primitive_role),
            cryptographic_mode=CryptographicMode(row.cryptographic_mode),
            readiness=QuantumReadinessStatus(row.readiness),
            lifecycle_state=AlgorithmLifecycleState(row.lifecycle_state),
            hndl_severity=RiskSeverity(row.hndl_severity),
            priority_rank=row.priority_rank,
            priority_score=row.priority_score,
            decision=MigrationDecisionType(row.decision),
            target_stage=MigrationStage(row.target_stage),
            recommended_target_algorithm=row.recommended_target_algorithm,
            recommended_target_parameter_set=row.recommended_target_parameter_set,
            target_primitive_role=(
                PrimitiveRole(row.target_primitive_role)
                if row.target_primitive_role is not None
                else None
            ),
            provider_capability_verified=row.provider_capability_verified,
            rationale=row.rationale,
            prerequisites=tuple(str(x) for x in details.get("prerequisites", [])),
            validation_requirements=tuple(
                str(x) for x in details.get("validation_requirements", [])
            ),
            rollback_requirements=tuple(str(x) for x in details.get("rollback_requirements", [])),
            blocker_keys=tuple(str(x) for x in details.get("blocker_keys", [])),
            dependency_node_ids=tuple(str(x) for x in details.get("dependency_node_ids", [])),
            assumptions=tuple(str(x) for x in details.get("assumptions", [])),
            confidence_note=str(details.get("confidence_note") or "Evaluated."),
            evidence_refs=tuple(str(x) for x in details.get("evidence_refs", [])),
            standards_references=tuple(
                StandardsReference.model_validate(s) for s in row.standards_references
            ),
            evidence_metadata=dict(row.evidence_metadata),
        )

    @staticmethod
    def _to_edge_model(
        dto: MigrationDependencyEdge,
        *,
        tenant_id: str,
        plan_id: UUID,
        version_id: UUID,
    ) -> MigrationDependencyModel:
        return MigrationDependencyModel(
            tenant_id=tenant_id,
            plan_id=plan_id,
            plan_version_id=version_id,
            source_node_id=dto.source_node_id,
            target_node_id=dto.target_node_id,
            edge_type=dto.edge_type.value,
            is_ambiguous=dto.is_ambiguous,
            evidence_basis=dto.evidence_basis,
            edge_metadata=dict(dto.metadata),
        )

    @staticmethod
    def _to_blocker_model(
        dto: MigrationBlockerRecord,
        *,
        tenant_id: str,
        plan_id: UUID,
        version_id: UUID,
    ) -> MigrationBlockerModel:
        return MigrationBlockerModel(
            tenant_id=tenant_id,
            plan_id=plan_id,
            plan_version_id=version_id,
            asset_id=dto.asset_id,
            blocker_key=dto.blocker_key,
            category=dto.category.value,
            severity=dto.severity.value,
            title=dto.title,
            description=dto.description,
            resolution_criteria=dto.resolution_criteria,
            is_resolved=dto.is_resolved,
            resolved_at=dto.resolved_at,
            evidence_refs=list(dto.evidence_refs),
        )

    @staticmethod
    def _to_blocker_dto(row: MigrationBlockerModel) -> MigrationBlockerRecord:
        return MigrationBlockerRecord(
            blocker_id=row.id,
            blocker_key=row.blocker_key,
            category=BlockerCategory(row.category),
            severity=RiskSeverity(row.severity),
            asset_id=row.asset_id,
            title=row.title,
            description=row.description,
            resolution_criteria=row.resolution_criteria,
            is_resolved=row.is_resolved,
            resolved_at=row.resolved_at,
            resolved_by_actor_id=row.resolved_by_actor_id,
            resolution_notes=row.resolution_notes,
            evidence_refs=tuple(row.evidence_refs),
        )
