"""Service orchestration for tenant-isolated HNDL risk assessment, policy, and history."""

from __future__ import annotations

import logging
import uuid
from collections.abc import Callable
from typing import Any, Literal
from uuid import UUID

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import ConflictError, NotFoundError, ValidationDomainError
from app.core.logging import request_id_var
from app.core.sanitization import (
    validate_identifier,
    validate_optional_identifier,
    validate_tenant_id,
)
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
from app.modules.discovery import DiscoveryService
from app.modules.discovery.contracts import DiscoveredAsset
from app.modules.risk_engine.contracts import (
    MAX_HNDL_INLINE_FINDINGS,
    MAX_HNDL_SNAPSHOT_ASSETS,
    AssetBusinessContextInput,
    ConfidenceLevel,
    HndlAssessmentComparison,
    HndlAssessmentStatus,
    HndlAssetFinding,
    HndlAssetRiskDelta,
    HndlConfidentialityEvaluation,
    HndlDimensionName,
    HndlDimensionScore,
    HndlExposureCategory,
    HndlReassessmentRequest,
    HndlRecommendation,
    HndlRiskAssessment,
    HndlRiskAssessmentRequest,
    HndlRiskAssessmentSummary,
    HndlRiskFactor,
    PersistedHndlPolicy,
)
from app.modules.risk_engine.engine import HndlAssessmentEngine
from app.modules.risk_engine.models import (
    HndlAssetRiskFindingModel,
    HndlRiskAssessmentModel,
    HndlRiskPolicyModel,
)
from app.modules.risk_engine.policy import (
    DEFAULT_HNDL_BASELINE_POLICY,
    HndlRiskPolicyConfig,
)
from app.modules.risk_engine.repository import (
    HndlAssetFindingRepository,
    HndlRiskAssessmentRepository,
    HndlRiskPolicyRepository,
)
from app.modules.risk_engine.standards import StandardsReference

logger = logging.getLogger(__name__)

_FINDINGS_PAGE_SIZE = 200
_SEVERITY_RANK: dict[RiskSeverity, int] = {
    RiskSeverity.INFO: 0,
    RiskSeverity.LOW: 1,
    RiskSeverity.MEDIUM: 2,
    RiskSeverity.HIGH: 3,
    RiskSeverity.CRITICAL: 4,
}


class HndlRiskService:
    """Orchestrates versioned policies, evidence-backed HNDL assessments, and history diffs."""

    def __init__(
        self,
        session: Session | None = None,
        *,
        discovery_service: DiscoveryService | None = None,
        crypto_engine: CryptoEnginePort | None = None,
        engine: HndlAssessmentEngine | None = None,
        audit_port: AuditPort | None = None,
        max_snapshot_assets: int = MAX_HNDL_SNAPSHOT_ASSETS,
        asset_evaluator_hook: Callable[
            [DiscoveredAsset, HndlRiskPolicyConfig, AssetBusinessContextInput], HndlAssetFinding
        ]
        | None = None,
    ) -> None:
        self._session = session
        self._discovery = discovery_service if discovery_service is not None else DiscoveryService()
        self._engine = (
            engine if engine is not None else HndlAssessmentEngine(crypto_engine=crypto_engine)
        )
        self._audit_port = audit_port
        self._max_snapshot_assets = max_snapshot_assets
        self._asset_evaluator_hook = asset_evaluator_hook

    def _require_session(self, session: Session | None) -> Session:
        resolved = session if session is not None else self._session
        if resolved is None:
            raise ValidationDomainError(
                "HndlRiskService requires an active SQLAlchemy Session for persistence."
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
                    "source_module": ModuleName.RISK_ENGINE.value,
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
                    source_module=ModuleName.RISK_ENGINE,
                    action=action,
                    resource_type=resource_type,
                    resource_id=resource_id[:128],
                    outcome=outcome,
                    metadata=safe_meta,
                ),
                context=CorrelationContext(request_id=request_id, actor_id=actor_id),
            )

    # ------------------------------------------------------------------
    # Policy management (Workstream D)
    # ------------------------------------------------------------------

    def create_policy_version(
        self,
        *,
        tenant_id: str,
        policy: HndlRiskPolicyConfig,
        is_active: bool = True,
        actor_id: str | None = None,
        request_id: str | None = None,
        session: Session | None = None,
    ) -> PersistedHndlPolicy:
        """Persist a new immutable HNDL risk policy version for the tenant."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_optional_identifier(actor_id, field_name="actor_id", max_length=128)
        raw_ctx_req = request_id_var.get("-")
        corr_req = validate_identifier(
            request_id or (raw_ctx_req if raw_ctx_req != "-" else str(uuid.uuid4())),
            field_name="request_id",
            max_length=64,
        )
        repo = HndlRiskPolicyRepository(db)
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
            db.commit()
            db.refresh(row)
        except Exception:
            db.rollback()
            raise

        dto = self._to_policy_dto(row)
        self._emit_audit_event(
            action="hndl_policy_version_created",
            resource_type="hndl_risk_policy",
            resource_id=str(dto.policy_id),
            outcome="success",
            tenant_id=scoped_tenant,
            actor_id=clean_actor,
            request_id=corr_req,
            metadata={
                "policy_name": dto.policy_name,
                "policy_version": dto.policy_version,
                "methodology_version": dto.methodology_version,
                "is_active": dto.is_active,
            },
        )
        return dto

    def get_policy(
        self,
        *,
        policy_id: UUID,
        tenant_id: str,
        session: Session | None = None,
    ) -> PersistedHndlPolicy:
        """Fetch one HNDL risk policy version strictly scoped to tenant_id."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        row = HndlRiskPolicyRepository(db).get_by_id(policy_id, tenant_id=scoped_tenant)
        if row is None:
            raise NotFoundError(f"HNDL risk policy '{policy_id}' was not found.")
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
    ) -> list[PersistedHndlPolicy]:
        """List paginated HNDL policy versions strictly scoped to tenant_id."""
        db = self._require_session(session)
        rows = HndlRiskPolicyRepository(db).list_policies(
            tenant_id=tenant_id,
            policy_name=policy_name,
            is_active=is_active,
            limit=limit,
            offset=offset,
        )
        return [self._to_policy_dto(row) for row in rows]

    def count_policies(
        self,
        *,
        tenant_id: str,
        policy_name: str | None = None,
        is_active: bool | None = None,
        session: Session | None = None,
    ) -> int:
        """Count HNDL policy versions strictly scoped to tenant_id."""
        db = self._require_session(session)
        return HndlRiskPolicyRepository(db).count_policies(
            tenant_id=tenant_id,
            policy_name=policy_name,
            is_active=is_active,
        )

    def _resolve_policy(
        self,
        *,
        db: Session,
        tenant_id: str,
        policy_id: UUID | None,
    ) -> tuple[UUID | None, HndlRiskPolicyConfig]:
        repo = HndlRiskPolicyRepository(db)
        if policy_id is not None:
            row = repo.get_by_id(policy_id, tenant_id=tenant_id)
            if row is None:
                raise NotFoundError(f"HNDL risk policy '{policy_id}' was not found.")
            return row.id, HndlRiskPolicyConfig.model_validate(row.policy_config)
        active = repo.get_active_policy(tenant_id=tenant_id)
        if active is not None:
            return active.id, HndlRiskPolicyConfig.model_validate(active.policy_config)
        return None, DEFAULT_HNDL_BASELINE_POLICY

    # ------------------------------------------------------------------
    # Assessment orchestration (Workstream F)
    # ------------------------------------------------------------------

    def create_assessment(
        self,
        *,
        tenant_id: str,
        request: HndlRiskAssessmentRequest,
        actor_id: str | None = None,
        include_findings: bool = False,
        session: Session | None = None,
    ) -> HndlRiskAssessment:
        """Execute and persist a deterministic HNDL risk assessment for a snapshot or asset."""
        return self._run_assessment(
            tenant_id=tenant_id,
            snapshot_id=request.snapshot_id,
            asset_id=request.asset_id,
            policy_id=request.policy_id,
            default_context=request.default_context,
            asset_contexts=request.asset_contexts,
            request_id=request.request_id,
            actor_id=actor_id,
            parent_assessment_id=None,
            reassessment_reason=None,
            prior_severity_counts=None,
            include_findings=include_findings,
            session=session,
        )

    def reassess(
        self,
        *,
        tenant_id: str,
        source_assessment_id: UUID,
        request: HndlReassessmentRequest,
        actor_id: str | None = None,
        include_findings: bool = False,
        session: Session | None = None,
    ) -> HndlRiskAssessment:
        """Reassess a snapshot or asset from updated policy and/or fresh Discovery evidence."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        prior = HndlRiskAssessmentRepository(db).get_by_id(
            source_assessment_id, tenant_id=scoped_tenant
        )
        if prior is None:
            raise NotFoundError(f"HNDL risk assessment '{source_assessment_id}' was not found.")

        prior_default_raw = prior.methodology_metadata.get("default_context")
        if request.default_context is not None:
            resolved_default = request.default_context
        elif isinstance(prior_default_raw, dict):
            resolved_default = AssetBusinessContextInput.model_validate(prior_default_raw)
        else:
            resolved_default = AssetBusinessContextInput()

        # Preserve prior per-asset overrides unless superseded by explicit overrides in request.
        merged_contexts_by_id: dict[UUID, AssetBusinessContextInput] = {}
        prior_contexts_raw = prior.methodology_metadata.get("asset_contexts")
        if isinstance(prior_contexts_raw, list):
            for entry in prior_contexts_raw:
                if isinstance(entry, dict):
                    parsed_ctx = AssetBusinessContextInput.model_validate(entry)
                    if parsed_ctx.asset_id is not None:
                        merged_contexts_by_id[parsed_ctx.asset_id] = parsed_ctx
        for override in request.asset_contexts:
            if override.asset_id is not None:
                merged_contexts_by_id[override.asset_id] = override

        return self._run_assessment(
            tenant_id=scoped_tenant,
            snapshot_id=prior.snapshot_id if prior.assessment_scope == "snapshot" else None,
            asset_id=prior.target_asset_id if prior.assessment_scope == "asset" else None,
            policy_id=request.policy_id,
            default_context=resolved_default,
            asset_contexts=tuple(merged_contexts_by_id.values()),
            request_id=request.request_id,
            actor_id=actor_id,
            parent_assessment_id=prior.id,
            reassessment_reason=request.reason,
            prior_severity_counts=prior.risk_summary.get("severity_counts"),
            include_findings=include_findings,
            session=db,
        )

    def _run_assessment(
        self,
        *,
        tenant_id: str,
        snapshot_id: UUID | None,
        asset_id: UUID | None,
        policy_id: UUID | None,
        default_context: AssetBusinessContextInput,
        asset_contexts: tuple[AssetBusinessContextInput, ...],
        request_id: str | None,
        actor_id: str | None,
        parent_assessment_id: UUID | None,
        reassessment_reason: str | None,
        prior_severity_counts: dict[str, Any] | None,
        include_findings: bool,
        session: Session | None,
    ) -> HndlRiskAssessment:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_optional_identifier(actor_id, field_name="actor_id", max_length=128)
        clean_req_id = validate_identifier(
            request_id or str(uuid.uuid4()),
            field_name="request_id",
            max_length=64,
        )

        assessment_repo = HndlRiskAssessmentRepository(db)
        finding_repo = HndlAssetFindingRepository(db)

        if request_id is not None and (
            assessment_repo.get_by_request_id(clean_req_id, tenant_id=scoped_tenant) is not None
        ):
            raise ConflictError(
                f"HNDL risk assessment with request_id '{clean_req_id}' already exists for tenant."
            )

        resolved_policy_id, policy = self._resolve_policy(
            db=db, tenant_id=scoped_tenant, policy_id=policy_id
        )

        # Load scoped Discovery assets (enforcing tenant isolation via DiscoveryService)
        scope_kind: Literal["snapshot", "asset"]
        resolved_snapshot_id: UUID | None
        target_asset_id: UUID | None
        assets: list[DiscoveredAsset]
        workload_assets: list[DiscoveredAsset]

        if snapshot_id is not None:
            scope_kind = "snapshot"
            meta = self._discovery.get_snapshot_metadata(
                snapshot_id=snapshot_id,
                tenant_id=scoped_tenant,
                session=db,
            )
            resolved_snapshot_id = meta.snapshot_id
            target_asset_id = None
            assets = self._load_snapshot_assets_bounded(
                db=db,
                tenant_id=scoped_tenant,
                snapshot_id=meta.snapshot_id,
            )
            workload_assets = assets
        elif asset_id is not None:
            scope_kind = "asset"
            single_asset = self._discovery.get_asset(
                asset_id=asset_id,
                tenant_id=scoped_tenant,
                session=db,
            )
            resolved_snapshot_id = single_asset.snapshot_id
            target_asset_id = single_asset.asset_id
            assets = [single_asset]
            # Load same-snapshot siblings strictly within tenant scope for KEM chain context.
            workload_assets = self._load_snapshot_assets_bounded(
                db=db,
                tenant_id=scoped_tenant,
                snapshot_id=single_asset.snapshot_id,
            )
        else:
            raise ValidationDomainError("Either snapshot_id or asset_id must be specified.")

        if include_findings and len(assets) > MAX_HNDL_INLINE_FINDINGS:
            raise ValidationDomainError(
                f"Assessment includes {len(assets)} findings which exceeds the inline cap "
                f"({MAX_HNDL_INLINE_FINDINGS}); retrieve paginated findings via the findings API."
            )

        in_scope_ids = {item.asset_id for item in assets}
        for ctx in asset_contexts:
            if ctx.asset_id is not None and ctx.asset_id not in in_scope_ids:
                raise ValidationDomainError(
                    f"asset_contexts references asset '{ctx.asset_id}' which is outside the "
                    "target assessment scope."
                )

        ctx_by_asset = {ctx.asset_id: ctx for ctx in asset_contexts if ctx.asset_id is not None}
        workload_kem_map = self._engine.build_workload_kem_map(workload_assets)

        findings: list[HndlAssetFinding] = []
        failed_notes: list[str] = []

        for item in assets:
            eff_ctx = ctx_by_asset.get(item.asset_id, default_context)
            try:
                if self._asset_evaluator_hook is not None:
                    finding = self._asset_evaluator_hook(item, policy, eff_ctx)
                else:
                    finding = self._engine.assess_asset(
                        item,
                        policy=policy,
                        context=eff_ctx,
                        workload_kem_context=workload_kem_map,
                    )
                findings.append(finding)
            except Exception as exc:
                failed_notes.append(f"asset:{item.asset_id}:{type(exc).__name__}")

        failed_count = len(failed_notes)
        assessed_count = len(findings)
        if failed_count == 0:
            final_status = HndlAssessmentStatus.COMPLETED
        elif assessed_count > 0:
            final_status = HndlAssessmentStatus.PARTIAL_FAILURE
        else:
            final_status = HndlAssessmentStatus.FAILED

        error_summary = (
            f"{failed_count} asset(s) failed HNDL evaluation ({', '.join(failed_notes[:5])})."[:512]
            if failed_notes
            else None
        )

        summary_dims, risk_summary, combined_std_refs = self._aggregate_findings(
            findings=findings,
            policy=policy,
        )
        methodology_meta: dict[str, Any] = {
            "policy_name": policy.policy_name,
            "policy_version": policy.policy_version,
            "methodology_version": policy.methodology_version,
            "baseline_disclaimer": policy.baseline_disclaimer,
            "default_context": default_context.model_dump(mode="json"),
            "asset_contexts": [
                ctx_by_asset[aid].model_dump(mode="json") for aid in sorted(ctx_by_asset, key=str)
            ],
            "override_context_count": len(ctx_by_asset),
        }

        assessment_model = HndlRiskAssessmentModel(
            tenant_id=scoped_tenant,
            snapshot_id=resolved_snapshot_id,
            target_asset_id=target_asset_id,
            assessment_scope=scope_kind,
            policy_id=resolved_policy_id,
            policy_name=policy.policy_name,
            policy_version=policy.policy_version,
            methodology_version=policy.methodology_version,
            policy_snapshot=policy.model_dump(mode="json"),
            status=final_status.value,
            request_id=clean_req_id,
            actor_id=clean_actor,
            parent_assessment_id=parent_assessment_id,
            reassessment_reason=reassessment_reason,
            total_assets_in_scope=len(assets),
            assessed_asset_count=assessed_count,
            failed_asset_count=failed_count,
            summary_dimensions=summary_dims,
            risk_summary=risk_summary,
            methodology_metadata=methodology_meta,
            standards_references=[ref.model_dump(mode="json") for ref in combined_std_refs],
            error_summary=error_summary,
        )

        try:
            persisted_assessment = assessment_repo.create_assessment(assessment_model)
            finding_models = [
                self._to_finding_model(
                    finding,
                    tenant_id=scoped_tenant,
                    assessment_id=persisted_assessment.id,
                )
                for finding in findings
            ]
            persisted_findings = finding_repo.create_findings(finding_models)

            # Emit lifecycle/reassessment audit events inside the same DB transaction so any
            # shared-session AuditPort writes commit or roll back atomically with the assessment.
            self._emit_audit_event(
                action="hndl_assessment_started",
                resource_type="cbom_snapshot" if scope_kind == "snapshot" else "crypto_asset",
                resource_id=str(
                    resolved_snapshot_id if scope_kind == "snapshot" else target_asset_id
                ),
                outcome="started",
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                request_id=clean_req_id,
                metadata={
                    "policy_name": policy.policy_name,
                    "policy_version": policy.policy_version,
                    "methodology_version": policy.methodology_version,
                    "assets_in_scope": len(assets),
                },
            )
            self._emit_audit_event(
                action="hndl_assessment_completed"
                if final_status == HndlAssessmentStatus.COMPLETED
                else "hndl_assessment_failed",
                resource_type="hndl_risk_assessment",
                resource_id=str(persisted_assessment.id),
                outcome=final_status.value,
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                request_id=clean_req_id,
                metadata={
                    "assessed_asset_count": assessed_count,
                    "failed_asset_count": failed_count,
                    "severity_counts": risk_summary.get("severity_counts", {}),
                },
            )
            if parent_assessment_id is not None:
                self._emit_audit_event(
                    action="hndl_assessment_reassessed",
                    resource_type="hndl_risk_assessment",
                    resource_id=str(persisted_assessment.id),
                    outcome=final_status.value,
                    tenant_id=scoped_tenant,
                    actor_id=clean_actor,
                    request_id=clean_req_id,
                    metadata={
                        "parent_assessment_id": str(parent_assessment_id),
                        "reason": reassessment_reason or "",
                        "policy_version": policy.policy_version,
                        "methodology_version": policy.methodology_version,
                    },
                )
                if prior_severity_counts != risk_summary.get("severity_counts"):
                    self._emit_audit_event(
                        action="hndl_risk_status_changed",
                        resource_type="hndl_risk_assessment",
                        resource_id=str(persisted_assessment.id),
                        outcome="changed",
                        tenant_id=scoped_tenant,
                        actor_id=clean_actor,
                        request_id=clean_req_id,
                        metadata={
                            "parent_assessment_id": str(parent_assessment_id),
                            "prior_severity_counts": prior_severity_counts or {},
                            "new_severity_counts": risk_summary.get("severity_counts", {}),
                        },
                    )

            db.commit()
            db.refresh(persisted_assessment)
        except IntegrityError as exc:
            db.rollback()
            raise ConflictError(
                "HNDL risk assessment persistence conflicted with existing tenant constraints."
            ) from exc
        except Exception as exc:
            db.rollback()
            self._emit_audit_event(
                action="hndl_assessment_failed",
                resource_type="cbom_snapshot" if scope_kind == "snapshot" else "crypto_asset",
                resource_id=str(
                    resolved_snapshot_id if scope_kind == "snapshot" else target_asset_id
                ),
                outcome="failed",
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                request_id=clean_req_id,
                metadata={"error_type": type(exc).__name__},
            )
            raise

        finding_dtos: tuple[HndlAssetFinding, ...] = (
            tuple(self._to_finding_dto(row) for row in persisted_findings)
            if include_findings
            else ()
        )
        return self._to_assessment_dto(persisted_assessment, findings=finding_dtos)

    def _load_snapshot_assets_bounded(
        self,
        *,
        db: Session,
        tenant_id: str,
        snapshot_id: UUID,
    ) -> list[DiscoveredAsset]:
        total = self._discovery.count_assets(
            tenant_id=tenant_id,
            snapshot_id=snapshot_id,
            session=db,
        )
        if total == 0:
            return []
        if total > self._max_snapshot_assets:
            raise ValidationDomainError(
                f"Snapshot '{snapshot_id}' asset count ({total}) exceeds maximum HNDL assessment "
                f"limit ({self._max_snapshot_assets})."
            )
        collected: list[DiscoveredAsset] = []
        seen: set[UUID] = set()
        offset = 0
        while len(collected) < total:
            page = self._discovery.list_assets(
                tenant_id=tenant_id,
                snapshot_id=snapshot_id,
                limit=_FINDINGS_PAGE_SIZE,
                offset=offset,
                session=db,
            )
            if not page:
                break
            for item in page:
                if item.asset_id not in seen:
                    seen.add(item.asset_id)
                    collected.append(item)
            if len(page) < _FINDINGS_PAGE_SIZE:
                break
            offset += _FINDINGS_PAGE_SIZE
        return collected

    def _aggregate_findings(
        self,
        *,
        findings: list[HndlAssetFinding],
        policy: HndlRiskPolicyConfig,
    ) -> tuple[dict[str, Any], dict[str, Any], tuple[StandardsReference, ...]]:
        sev_counts: dict[str, int] = {s.value: 0 for s in RiskSeverity}
        exp_counts: dict[str, int] = {e.value: 0 for e in HndlExposureCategory}
        conf_counts: dict[str, int] = {c.value: 0 for c in ConfidenceLevel}
        unknown_or_insuff = 0
        long_lived_exposed = 0

        dim_keys = [d.value for d in HndlDimensionName]
        sums: dict[str, float] = {k: 0.0 for k in dim_keys}
        maxima: dict[str, float] = {k: 0.0 for k in dim_keys}

        std_map: dict[str, StandardsReference] = {}
        top_recs_by_key: dict[tuple[str, str], HndlRecommendation] = {}

        for finding in findings:
            sev_counts[finding.overall_severity.value] += 1
            exp_counts[finding.exposure_category.value] += 1
            conf_counts[finding.confidence_level.value] += 1
            if (
                finding.readiness == QuantumReadinessStatus.UNKNOWN
                or finding.confidence_level == ConfidenceLevel.INSUFFICIENT_EVIDENCE
            ):
                unknown_or_insuff += 1
            if (
                finding.confidentiality_evaluation.status != "non_confidentiality"
                and finding.confidentiality_evaluation.long_lived_hndl_exposure is True
                and finding.confidentiality_evaluation.protection_relies_on_quantum_vulnerable_pkc
                is True
            ):
                long_lived_exposed += 1

            dim_vals = {
                HndlDimensionName.CRYPTOGRAPHIC_QUANTUM_VULNERABILITY.value: (
                    finding.quantum_vulnerability_score
                ),
                HndlDimensionName.HNDL_DATA_EXPOSURE.value: finding.hndl_data_exposure_score,
                HndlDimensionName.BUSINESS_IMPACT.value: finding.business_impact_score,
                HndlDimensionName.MIGRATION_URGENCY.value: finding.migration_urgency_score,
                HndlDimensionName.ASSESSMENT_CONFIDENCE.value: finding.confidence_score,
            }
            for k, val in dim_vals.items():
                sums[k] += val
                if val > maxima[k]:
                    maxima[k] = val

            for ref in finding.standards_references:
                std_map.setdefault(ref.source_id, ref)
            for rec in finding.recommendations:
                key = (rec.category.value, rec.title)
                existing = top_recs_by_key.get(key)
                if (
                    existing is None
                    or _SEVERITY_RANK[rec.priority] > _SEVERITY_RANK[existing.priority]
                ):
                    top_recs_by_key[key] = rec

        count = len(findings)
        averages = {k: round(sums[k] / count, 2) if count else 0.0 for k in dim_keys}
        sorted_recs = sorted(
            top_recs_by_key.values(),
            key=lambda r: (-_SEVERITY_RANK[r.priority], r.category.value, r.title),
        )[:10]

        summary_dims = {"averages": averages, "maxima": maxima}
        risk_summary: dict[str, Any] = {
            "severity_counts": sev_counts,
            "exposure_category_counts": exp_counts,
            "confidence_counts": conf_counts,
            "unknown_or_insufficient_count": unknown_or_insuff,
            "long_lived_exposed_count": long_lived_exposed,
            "priority_recommendations": [r.model_dump(mode="json") for r in sorted_recs],
            "methodology_notes": [
                policy.baseline_disclaimer,
                (
                    "All five risk dimensions are reported independently without collapsing into "
                    "an opaque single probability."
                ),
            ],
        }
        return summary_dims, risk_summary, tuple(std_map.values())

    # ------------------------------------------------------------------
    # Retrieval & historical comparisons (Workstreams F & G)
    # ------------------------------------------------------------------

    def get_assessment(
        self,
        *,
        assessment_id: UUID,
        tenant_id: str,
        include_findings: bool = False,
        session: Session | None = None,
    ) -> HndlRiskAssessment:
        """Fetch an HNDL assessment strictly scoped to tenant_id."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        row = HndlRiskAssessmentRepository(db).get_by_id(assessment_id, tenant_id=scoped_tenant)
        if row is None:
            raise NotFoundError(f"HNDL risk assessment '{assessment_id}' was not found.")
        findings: tuple[HndlAssetFinding, ...] = ()
        if include_findings:
            if row.assessed_asset_count > MAX_HNDL_INLINE_FINDINGS:
                raise ValidationDomainError(
                    f"Assessment '{assessment_id}' findings count ({row.assessed_asset_count}) "
                    f"exceeds inline response limit ({MAX_HNDL_INLINE_FINDINGS}); use the "
                    "paginated findings endpoint."
                )
            finding_rows = self._load_all_findings_bounded(
                db=db, tenant_id=scoped_tenant, assessment_id=row.id
            )
            findings = tuple(self._to_finding_dto(item) for item in finding_rows)
        return self._to_assessment_dto(row, findings=findings)

    def get_assessment_summary(
        self,
        assessment_id: UUID,
        *,
        tenant_id: str,
        context: CorrelationContext,
        session: Session | None = None,
    ) -> HndlRiskAssessmentSummary | None:
        """Implement HndlRiskPort.get_assessment_summary for cross-module callers."""
        del context
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        row = HndlRiskAssessmentRepository(db).get_by_id(assessment_id, tenant_id=scoped_tenant)
        if row is None:
            return None
        return self._to_summary_dto(row)

    def get_risk_summary(
        self,
        *,
        assessment_id: UUID,
        tenant_id: str,
        session: Session | None = None,
    ) -> HndlRiskAssessmentSummary:
        """Return non-collapsed summary dimensions and recommendations for an assessment."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        row = HndlRiskAssessmentRepository(db).get_by_id(assessment_id, tenant_id=scoped_tenant)
        if row is None:
            raise NotFoundError(f"HNDL risk assessment '{assessment_id}' was not found.")
        return self._to_summary_dto(row)

    def list_assessments(
        self,
        *,
        tenant_id: str,
        snapshot_id: UUID | None = None,
        status: HndlAssessmentStatus | None = None,
        policy_id: UUID | None = None,
        limit: int = 50,
        offset: int = 0,
        session: Session | None = None,
    ) -> list[HndlRiskAssessment]:
        """List paginated tenant-scoped HNDL assessments."""
        db = self._require_session(session)
        rows = HndlRiskAssessmentRepository(db).list_assessments(
            tenant_id=tenant_id,
            snapshot_id=snapshot_id,
            status=status,
            policy_id=policy_id,
            limit=limit,
            offset=offset,
        )
        return [self._to_assessment_dto(row) for row in rows]

    def count_assessments(
        self,
        *,
        tenant_id: str,
        snapshot_id: UUID | None = None,
        status: HndlAssessmentStatus | None = None,
        policy_id: UUID | None = None,
        session: Session | None = None,
    ) -> int:
        """Count tenant-scoped HNDL assessments."""
        db = self._require_session(session)
        return HndlRiskAssessmentRepository(db).count_assessments(
            tenant_id=tenant_id,
            snapshot_id=snapshot_id,
            status=status,
            policy_id=policy_id,
        )

    def list_findings(
        self,
        *,
        assessment_id: UUID,
        tenant_id: str,
        severity: RiskSeverity | None = None,
        exposure_category: HndlExposureCategory | None = None,
        confidence_level: ConfidenceLevel | None = None,
        readiness: QuantumReadinessStatus | None = None,
        limit: int = 50,
        offset: int = 0,
        session: Session | None = None,
    ) -> list[HndlAssetFinding]:
        """List paginated asset-level findings strictly within tenant_id and assessment_id."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        if (
            HndlRiskAssessmentRepository(db).get_by_id(assessment_id, tenant_id=scoped_tenant)
            is None
        ):
            raise NotFoundError(f"HNDL risk assessment '{assessment_id}' was not found.")
        rows = HndlAssetFindingRepository(db).list_findings(
            tenant_id=scoped_tenant,
            assessment_id=assessment_id,
            severity=severity,
            exposure_category=exposure_category,
            confidence_level=confidence_level,
            readiness=readiness,
            limit=limit,
            offset=offset,
        )
        return [self._to_finding_dto(row) for row in rows]

    def count_findings(
        self,
        *,
        assessment_id: UUID,
        tenant_id: str,
        severity: RiskSeverity | None = None,
        exposure_category: HndlExposureCategory | None = None,
        confidence_level: ConfidenceLevel | None = None,
        readiness: QuantumReadinessStatus | None = None,
        session: Session | None = None,
    ) -> int:
        """Count asset-level findings strictly within tenant_id and assessment_id."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        if (
            HndlRiskAssessmentRepository(db).get_by_id(assessment_id, tenant_id=scoped_tenant)
            is None
        ):
            raise NotFoundError(f"HNDL risk assessment '{assessment_id}' was not found.")
        return HndlAssetFindingRepository(db).count_findings(
            tenant_id=scoped_tenant,
            assessment_id=assessment_id,
            severity=severity,
            exposure_category=exposure_category,
            confidence_level=confidence_level,
            readiness=readiness,
        )

    def compare_assessments(
        self,
        *,
        tenant_id: str,
        baseline_assessment_id: UUID,
        target_assessment_id: UUID,
        session: Session | None = None,
    ) -> HndlAssessmentComparison:
        """Compare successive tenant-owned assessments for new, resolved, and shifted risks."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        repo = HndlRiskAssessmentRepository(db)
        baseline = repo.get_by_id(baseline_assessment_id, tenant_id=scoped_tenant)
        if baseline is None:
            raise NotFoundError(
                f"Baseline HNDL assessment '{baseline_assessment_id}' was not found."
            )
        target = repo.get_by_id(target_assessment_id, tenant_id=scoped_tenant)
        if target is None:
            raise NotFoundError(f"Target HNDL assessment '{target_assessment_id}' was not found.")

        base_rows = self._load_all_findings_bounded(
            db=db, tenant_id=scoped_tenant, assessment_id=baseline.id
        )
        target_rows = self._load_all_findings_bounded(
            db=db, tenant_id=scoped_tenant, assessment_id=target.id
        )

        newly_discovered: list[HndlAssetRiskDelta] = []
        resolved: list[HndlAssetRiskDelta] = []
        escalated: list[HndlAssetRiskDelta] = []
        deescalated: list[HndlAssetRiskDelta] = []
        unchanged_count = 0

        same_snapshot = (
            baseline.snapshot_id is not None and baseline.snapshot_id == target.snapshot_id
        )
        if same_snapshot:
            base_map = {row.asset_id: row for row in base_rows}
            target_map = {row.asset_id: row for row in target_rows}
            for aid in sorted(set(base_map.keys()) | set(target_map.keys()), key=str):
                b_row = base_map.get(aid)
                t_row = target_map.get(aid)
                delta_outcome = self._compare_finding_pair(
                    b_row=b_row,
                    t_row=t_row,
                    logical_key=None,
                    note_suffix=None,
                )
                unchanged_count += self._route_delta(
                    delta_outcome=delta_outcome,
                    newly_discovered=newly_discovered,
                    resolved=resolved,
                    escalated=escalated,
                    deescalated=deescalated,
                )
        else:
            base_buckets: dict[str, list[HndlAssetRiskFindingModel]] = {}
            target_buckets: dict[str, list[HndlAssetRiskFindingModel]] = {}
            for row in base_rows:
                lkey = self._logical_identity_key(row)
                base_buckets.setdefault(lkey, []).append(row)
            for row in target_rows:
                lkey = self._logical_identity_key(row)
                target_buckets.setdefault(lkey, []).append(row)

            for lkey in sorted(set(base_buckets.keys()) | set(target_buckets.keys())):
                b_list = sorted(
                    base_buckets.get(lkey, ()),
                    key=lambda r: (r.overall_severity, r.migration_urgency_score, str(r.asset_id)),
                )
                t_list = sorted(
                    target_buckets.get(lkey, ()),
                    key=lambda r: (r.overall_severity, r.migration_urgency_score, str(r.asset_id)),
                )
                if len(b_list) == 1 and len(t_list) == 1:
                    delta_outcome = self._compare_finding_pair(
                        b_row=b_list[0],
                        t_row=t_list[0],
                        logical_key=lkey,
                        note_suffix=None,
                    )
                    unchanged_count += self._route_delta(
                        delta_outcome=delta_outcome,
                        newly_discovered=newly_discovered,
                        resolved=resolved,
                        escalated=escalated,
                        deescalated=deescalated,
                    )
                elif not b_list:
                    for t_row in t_list:
                        newly_discovered.append(
                            HndlAssetRiskDelta(
                                asset_id=t_row.asset_id,
                                target_asset_id=t_row.asset_id,
                                logical_asset_key=lkey,
                                normalized_algorithm=t_row.normalized_algorithm,
                                source_location=t_row.source_location,
                                change_type="new_risk",
                                target_severity=RiskSeverity(t_row.overall_severity),
                                target_urgency_score=t_row.migration_urgency_score,
                                explanation="Asset newly appeared in target assessment scope.",
                            )
                        )
                elif not t_list:
                    for b_row in b_list:
                        resolved.append(
                            HndlAssetRiskDelta(
                                asset_id=b_row.asset_id,
                                baseline_asset_id=b_row.asset_id,
                                logical_asset_key=lkey,
                                normalized_algorithm=b_row.normalized_algorithm,
                                source_location=b_row.source_location,
                                change_type="resolved_risk",
                                baseline_severity=RiskSeverity(b_row.overall_severity),
                                baseline_urgency_score=b_row.migration_urgency_score,
                                explanation=(
                                    "Prior asset finding is no longer present in target assessment."
                                ),
                            )
                        )
                elif (
                    len(b_list) == len(t_list)
                    and len(
                        {
                            (r.overall_severity, r.migration_urgency_score, r.readiness)
                            for r in b_list
                        }
                    )
                    == 1
                    and len(
                        {
                            (r.overall_severity, r.migration_urgency_score, r.readiness)
                            for r in t_list
                        }
                    )
                    == 1
                ):
                    for b_row, t_row in zip(b_list, t_list, strict=True):
                        delta_outcome = self._compare_finding_pair(
                            b_row=b_row,
                            t_row=t_row,
                            logical_key=lkey,
                            note_suffix="(matched uniform duplicate logical identity)",
                        )
                        unchanged_count += self._route_delta(
                            delta_outcome=delta_outcome,
                            newly_discovered=newly_discovered,
                            resolved=resolved,
                            escalated=escalated,
                            deescalated=deescalated,
                        )
                else:
                    # Ambiguous duplicate logical identities across snapshots: avoid guessing.
                    for b_row in b_list:
                        resolved.append(
                            HndlAssetRiskDelta(
                                asset_id=b_row.asset_id,
                                baseline_asset_id=b_row.asset_id,
                                logical_asset_key=lkey,
                                normalized_algorithm=b_row.normalized_algorithm,
                                source_location=b_row.source_location,
                                change_type="resolved_risk",
                                baseline_severity=RiskSeverity(b_row.overall_severity),
                                baseline_urgency_score=b_row.migration_urgency_score,
                                explanation=(
                                    "Ambiguous duplicate logical identity in baseline snapshot "
                                    "could not be paired unambiguously across snapshots."
                                ),
                            )
                        )
                    for t_row in t_list:
                        newly_discovered.append(
                            HndlAssetRiskDelta(
                                asset_id=t_row.asset_id,
                                target_asset_id=t_row.asset_id,
                                logical_asset_key=lkey,
                                normalized_algorithm=t_row.normalized_algorithm,
                                source_location=t_row.source_location,
                                change_type="new_risk",
                                target_severity=RiskSeverity(t_row.overall_severity),
                                target_urgency_score=t_row.migration_urgency_score,
                                explanation=(
                                    "Ambiguous duplicate logical identity in target snapshot "
                                    "could not be paired unambiguously across snapshots."
                                ),
                            )
                        )

        base_avgs = baseline.summary_dimensions.get("averages", {})
        target_avgs = target.summary_dimensions.get("averages", {})
        dim_deltas = {
            k: round(float(target_avgs.get(k, 0.0)) - float(base_avgs.get(k, 0.0)), 2)
            for k in (d.value for d in HndlDimensionName)
        }
        policy_changed = (
            baseline.policy_name != target.policy_name
            or baseline.policy_version != target.policy_version
            or baseline.policy_id != target.policy_id
        )
        method_changed = baseline.methodology_version != target.methodology_version
        notes: list[str] = []
        if policy_changed:
            notes.append(
                f"Policy changed from {baseline.policy_name}@{baseline.policy_version} to "
                f"{target.policy_name}@{target.policy_version}."
            )
        if method_changed:
            notes.append(
                f"Methodology version changed from {baseline.methodology_version} to "
                f"{target.methodology_version}."
            )

        return HndlAssessmentComparison(
            tenant_id=scoped_tenant,
            baseline_assessment_id=baseline.id,
            target_assessment_id=target.id,
            baseline_policy_version=baseline.policy_version,
            target_policy_version=target.policy_version,
            baseline_methodology_version=baseline.methodology_version,
            target_methodology_version=target.methodology_version,
            policy_changed=policy_changed,
            methodology_changed=method_changed,
            newly_discovered_risks=tuple(newly_discovered),
            resolved_risks=tuple(resolved),
            escalated_risks=tuple(escalated),
            deescalated_risks=tuple(deescalated),
            unchanged_count=unchanged_count,
            dimension_deltas=dim_deltas,
            methodology_notes=tuple(notes),
        )

    @staticmethod
    def _logical_identity_key(row: HndlAssetRiskFindingModel) -> str:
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
    def _compare_finding_pair(
        *,
        b_row: HndlAssetRiskFindingModel | None,
        t_row: HndlAssetRiskFindingModel | None,
        logical_key: str | None,
        note_suffix: str | None,
    ) -> HndlAssetRiskDelta | None:
        suffix = f" {note_suffix}" if note_suffix else ""
        if b_row is None and t_row is not None:
            return HndlAssetRiskDelta(
                asset_id=t_row.asset_id,
                target_asset_id=t_row.asset_id,
                logical_asset_key=logical_key,
                normalized_algorithm=t_row.normalized_algorithm,
                source_location=t_row.source_location,
                change_type="new_risk",
                target_severity=RiskSeverity(t_row.overall_severity),
                target_urgency_score=t_row.migration_urgency_score,
                explanation=f"Asset newly appeared in target assessment scope.{suffix}",
            )
        if b_row is not None and t_row is None:
            return HndlAssetRiskDelta(
                asset_id=b_row.asset_id,
                baseline_asset_id=b_row.asset_id,
                logical_asset_key=logical_key,
                normalized_algorithm=b_row.normalized_algorithm,
                source_location=b_row.source_location,
                change_type="resolved_risk",
                baseline_severity=RiskSeverity(b_row.overall_severity),
                baseline_urgency_score=b_row.migration_urgency_score,
                explanation=(
                    f"Prior asset finding is no longer present in target assessment.{suffix}"
                ),
            )
        if b_row is None or t_row is None:
            return None
        b_sev = RiskSeverity(b_row.overall_severity)
        t_sev = RiskSeverity(t_row.overall_severity)
        score_delta = round(t_row.migration_urgency_score - b_row.migration_urgency_score, 2)
        is_resolved_safe = (
            _SEVERITY_RANK[b_sev] >= _SEVERITY_RANK[RiskSeverity.MEDIUM]
            and _SEVERITY_RANK[t_sev] <= _SEVERITY_RANK[RiskSeverity.LOW]
            and t_row.readiness in {"quantum_safe", "hybrid"}
        )
        if is_resolved_safe:
            return HndlAssetRiskDelta(
                asset_id=t_row.asset_id,
                baseline_asset_id=b_row.asset_id,
                target_asset_id=t_row.asset_id,
                logical_asset_key=logical_key,
                normalized_algorithm=t_row.normalized_algorithm,
                source_location=t_row.source_location,
                change_type="resolved_risk",
                baseline_severity=b_sev,
                target_severity=t_sev,
                baseline_urgency_score=b_row.migration_urgency_score,
                target_urgency_score=t_row.migration_urgency_score,
                urgency_score_delta=score_delta,
                explanation=(
                    f"Severity reduced from '{b_sev.value}' to '{t_sev.value}' with "
                    f"readiness '{t_row.readiness}'.{suffix}"
                ),
            )
        if _SEVERITY_RANK[t_sev] > _SEVERITY_RANK[b_sev] or score_delta >= 5.0:
            return HndlAssetRiskDelta(
                asset_id=t_row.asset_id,
                baseline_asset_id=b_row.asset_id,
                target_asset_id=t_row.asset_id,
                logical_asset_key=logical_key,
                normalized_algorithm=t_row.normalized_algorithm,
                source_location=t_row.source_location,
                change_type="escalated",
                baseline_severity=b_sev,
                target_severity=t_sev,
                baseline_urgency_score=b_row.migration_urgency_score,
                target_urgency_score=t_row.migration_urgency_score,
                urgency_score_delta=score_delta,
                explanation=(
                    f"Risk escalated from '{b_sev.value}' ({b_row.migration_urgency_score}) "
                    f"to '{t_sev.value}' ({t_row.migration_urgency_score}).{suffix}"
                ),
            )
        if _SEVERITY_RANK[t_sev] < _SEVERITY_RANK[b_sev] or score_delta <= -5.0:
            return HndlAssetRiskDelta(
                asset_id=t_row.asset_id,
                baseline_asset_id=b_row.asset_id,
                target_asset_id=t_row.asset_id,
                logical_asset_key=logical_key,
                normalized_algorithm=t_row.normalized_algorithm,
                source_location=t_row.source_location,
                change_type="deescalated",
                baseline_severity=b_sev,
                target_severity=t_sev,
                baseline_urgency_score=b_row.migration_urgency_score,
                target_urgency_score=t_row.migration_urgency_score,
                urgency_score_delta=score_delta,
                explanation=(
                    f"Risk reduced from '{b_sev.value}' ({b_row.migration_urgency_score}) "
                    f"to '{t_sev.value}' ({t_row.migration_urgency_score}).{suffix}"
                ),
            )
        return None

    @staticmethod
    def _route_delta(
        *,
        delta_outcome: HndlAssetRiskDelta | None,
        newly_discovered: list[HndlAssetRiskDelta],
        resolved: list[HndlAssetRiskDelta],
        escalated: list[HndlAssetRiskDelta],
        deescalated: list[HndlAssetRiskDelta],
    ) -> int:
        if delta_outcome is None:
            return 1
        if delta_outcome.change_type == "new_risk":
            newly_discovered.append(delta_outcome)
        elif delta_outcome.change_type == "resolved_risk":
            resolved.append(delta_outcome)
        elif delta_outcome.change_type == "escalated":
            escalated.append(delta_outcome)
        elif delta_outcome.change_type == "deescalated":
            deescalated.append(delta_outcome)
        return 0

    def _load_all_findings_bounded(
        self,
        *,
        db: Session,
        tenant_id: str,
        assessment_id: UUID,
    ) -> list[HndlAssetRiskFindingModel]:
        return HndlAssetFindingRepository(db).list_all_for_assessment(
            tenant_id=tenant_id,
            assessment_id=assessment_id,
            max_findings=self._max_snapshot_assets,
        )

    # ------------------------------------------------------------------
    # Model <-> DTO mappers
    # ------------------------------------------------------------------

    @staticmethod
    def _to_policy_dto(row: HndlRiskPolicyModel) -> PersistedHndlPolicy:
        return PersistedHndlPolicy(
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
    def _to_finding_model(
        dto: HndlAssetFinding,
        *,
        tenant_id: str,
        assessment_id: UUID,
    ) -> HndlAssetRiskFindingModel:
        return HndlAssetRiskFindingModel(
            tenant_id=tenant_id,
            assessment_id=assessment_id,
            snapshot_id=dto.snapshot_id,
            asset_id=dto.asset_id,
            source_type=dto.source_type,
            source_location=dto.source_location,
            exposure_category=dto.exposure_category.value,
            normalized_algorithm=dto.normalized_algorithm,
            primitive_role=dto.primitive_role.value,
            cryptographic_mode=dto.cryptographic_mode.value,
            readiness=dto.readiness.value,
            overall_severity=dto.overall_severity.value,
            confidence_level=dto.confidence_level.value,
            quantum_vulnerability_score=dto.quantum_vulnerability_score,
            hndl_data_exposure_score=dto.hndl_data_exposure_score,
            business_impact_score=dto.business_impact_score,
            migration_urgency_score=dto.migration_urgency_score,
            confidence_score=dto.confidence_score,
            dimension_scores={
                k.value: v.model_dump(mode="json") for k, v in dto.dimension_scores.items()
            },
            confidentiality_evaluation=dto.confidentiality_evaluation.model_dump(mode="json"),
            factors=[f.model_dump(mode="json") for f in dto.factors],
            recommendations=[r.model_dump(mode="json") for r in dto.recommendations],
            missing_evidence=list(dto.missing_evidence),
            conflicting_evidence=list(dto.conflicting_evidence),
            assumptions=list(dto.assumptions),
            evidence_refs=list(dto.evidence_refs),
            standards_references=[s.model_dump(mode="json") for s in dto.standards_references],
            evidence_metadata=dict(dto.evidence_metadata),
        )

    @staticmethod
    def _to_finding_dto(row: HndlAssetRiskFindingModel) -> HndlAssetFinding:
        dim_scores = {
            HndlDimensionName(k): HndlDimensionScore.model_validate(v)
            for k, v in row.dimension_scores.items()
        }
        return HndlAssetFinding(
            finding_id=row.id,
            assessment_id=row.assessment_id,
            tenant_id=row.tenant_id,
            snapshot_id=row.snapshot_id,
            asset_id=row.asset_id,
            source_type=row.source_type,
            source_location=row.source_location,
            exposure_category=HndlExposureCategory(row.exposure_category),
            normalized_algorithm=row.normalized_algorithm,
            primitive_role=PrimitiveRole(row.primitive_role),
            cryptographic_mode=CryptographicMode(row.cryptographic_mode),
            readiness=QuantumReadinessStatus(row.readiness),
            overall_severity=RiskSeverity(row.overall_severity),
            confidence_level=ConfidenceLevel(row.confidence_level),
            quantum_vulnerability_score=row.quantum_vulnerability_score,
            hndl_data_exposure_score=row.hndl_data_exposure_score,
            business_impact_score=row.business_impact_score,
            migration_urgency_score=row.migration_urgency_score,
            confidence_score=row.confidence_score,
            dimension_scores=dim_scores,
            confidentiality_evaluation=HndlConfidentialityEvaluation.model_validate(
                row.confidentiality_evaluation
            ),
            factors=tuple(HndlRiskFactor.model_validate(f) for f in row.factors),
            recommendations=tuple(
                HndlRecommendation.model_validate(r) for r in row.recommendations
            ),
            missing_evidence=tuple(row.missing_evidence),
            conflicting_evidence=tuple(row.conflicting_evidence),
            assumptions=tuple(row.assumptions),
            evidence_refs=tuple(row.evidence_refs),
            standards_references=tuple(
                StandardsReference.model_validate(s) for s in row.standards_references
            ),
            evidence_metadata=dict(row.evidence_metadata),
            created_at=row.created_at,
        )

    @staticmethod
    def _to_assessment_dto(
        row: HndlRiskAssessmentModel,
        *,
        findings: tuple[HndlAssetFinding, ...] = (),
    ) -> HndlRiskAssessment:
        scope_val: Literal["snapshot", "asset"] = (
            "asset" if row.assessment_scope == "asset" else "snapshot"
        )
        return HndlRiskAssessment(
            assessment_id=row.id,
            tenant_id=row.tenant_id,
            snapshot_id=row.snapshot_id,
            target_asset_id=row.target_asset_id,
            assessment_scope=scope_val,
            policy_id=row.policy_id,
            policy_name=row.policy_name,
            policy_version=row.policy_version,
            methodology_version=row.methodology_version,
            status=HndlAssessmentStatus(row.status),
            request_id=row.request_id,
            actor_id=row.actor_id,
            parent_assessment_id=row.parent_assessment_id,
            reassessment_reason=row.reassessment_reason,
            total_assets_in_scope=row.total_assets_in_scope,
            assessed_asset_count=row.assessed_asset_count,
            failed_asset_count=row.failed_asset_count,
            summary_dimensions=dict(row.summary_dimensions),
            risk_summary=dict(row.risk_summary),
            methodology_metadata=dict(row.methodology_metadata),
            standards_references=tuple(
                StandardsReference.model_validate(s) for s in row.standards_references
            ),
            error_summary=row.error_summary,
            created_at=row.created_at,
            updated_at=row.updated_at,
            findings=findings,
        )

    @staticmethod
    def _to_summary_dto(row: HndlRiskAssessmentModel) -> HndlRiskAssessmentSummary:
        scope_val: Literal["snapshot", "asset"] = (
            "asset" if row.assessment_scope == "asset" else "snapshot"
        )
        dims = row.summary_dimensions
        rs = row.risk_summary
        return HndlRiskAssessmentSummary(
            assessment_id=row.id,
            tenant_id=row.tenant_id,
            snapshot_id=row.snapshot_id,
            target_asset_id=row.target_asset_id,
            assessment_scope=scope_val,
            status=HndlAssessmentStatus(row.status),
            policy_id=row.policy_id,
            policy_name=row.policy_name,
            policy_version=row.policy_version,
            methodology_version=row.methodology_version,
            total_assets_in_scope=row.total_assets_in_scope,
            assessed_asset_count=row.assessed_asset_count,
            failed_asset_count=row.failed_asset_count,
            dimension_averages={str(k): float(v) for k, v in dims.get("averages", {}).items()},
            dimension_maxima={str(k): float(v) for k, v in dims.get("maxima", {}).items()},
            severity_counts={str(k): int(v) for k, v in rs.get("severity_counts", {}).items()},
            exposure_category_counts={
                str(k): int(v) for k, v in rs.get("exposure_category_counts", {}).items()
            },
            confidence_counts={str(k): int(v) for k, v in rs.get("confidence_counts", {}).items()},
            unknown_or_insufficient_count=int(rs.get("unknown_or_insufficient_count", 0)),
            long_lived_exposed_count=int(rs.get("long_lived_exposed_count", 0)),
            priority_recommendations=tuple(
                HndlRecommendation.model_validate(r) for r in rs.get("priority_recommendations", [])
            ),
            standards_references=tuple(
                StandardsReference.model_validate(s) for s in row.standards_references
            ),
            methodology_notes=tuple(str(n) for n in rs.get("methodology_notes", [])),
        )
