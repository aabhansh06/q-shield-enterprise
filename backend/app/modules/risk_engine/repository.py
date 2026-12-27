"""Tenant-isolated data-access repositories for HNDL Risk Assessment Engine persistence."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import ConflictError, NotFoundError, ValidationDomainError
from app.core.sanitization import (
    ensure_finite_float,
    sanitize_evidence_metadata,
    validate_identifier,
    validate_optional_identifier,
    validate_pagination,
    validate_tenant_id,
)
from app.domain.types import QuantumReadinessStatus, RiskSeverity
from app.modules.risk_engine.contracts import (
    MAX_HNDL_ASSET_CONTEXTS,
    ConfidenceLevel,
    HndlAssessmentStatus,
    HndlExposureCategory,
)
from app.modules.risk_engine.models import (
    HndlAssetRiskFindingModel,
    HndlRiskAssessmentModel,
    HndlRiskPolicyModel,
)


class HndlRiskPolicyRepository:
    """Tenant-scoped repository managing versioned HNDL risk policies safely."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_policy_version(
        self,
        *,
        tenant_id: str,
        policy_name: str,
        policy_version: str,
        methodology_version: str,
        policy_config: dict[str, Any],
        is_active: bool = True,
        created_by_actor_id: str | None = None,
    ) -> HndlRiskPolicyModel:
        """Persist a new HNDL policy version, serializing active-policy updates."""
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_name = validate_identifier(policy_name, field_name="policy_name", max_length=128)
        clean_version = validate_identifier(
            policy_version, field_name="policy_version", max_length=64
        )
        clean_method = validate_identifier(
            methodology_version, field_name="methodology_version", max_length=64
        )
        clean_actor = validate_optional_identifier(
            created_by_actor_id, field_name="created_by_actor_id", max_length=128
        )
        sanitized_config = sanitize_evidence_metadata(policy_config, field_label="policy_config")

        savepoint = self._session.begin_nested()
        try:
            if is_active:
                active_stmt = (
                    select(HndlRiskPolicyModel)
                    .where(
                        HndlRiskPolicyModel.tenant_id == scoped_tenant,
                        HndlRiskPolicyModel.policy_name == clean_name,
                        HndlRiskPolicyModel.is_active.is_(True),
                    )
                    .with_for_update()
                )
                active_rows = list(self._session.scalars(active_stmt).all())
                for row in active_rows:
                    row.is_active = False
                if active_rows:
                    self._session.flush()

            model = HndlRiskPolicyModel(
                tenant_id=scoped_tenant,
                policy_name=clean_name,
                policy_version=clean_version,
                methodology_version=clean_method,
                is_active=is_active,
                policy_config=sanitized_config,
                created_by_actor_id=clean_actor,
            )
            self._session.add(model)
            self._session.flush()
            savepoint.commit()
        except IntegrityError as exc:
            savepoint.rollback()
            raise ConflictError(
                f"HNDL risk policy '{clean_name}' version '{clean_version}' conflicts with an "
                "existing or active policy version."
            ) from exc
        except Exception:
            savepoint.rollback()
            raise
        return model

    def get_by_id(self, policy_id: UUID, *, tenant_id: str) -> HndlRiskPolicyModel | None:
        """Fetch an HNDL risk policy version strictly scoped to tenant_id."""
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(HndlRiskPolicyModel).where(
            HndlRiskPolicyModel.id == policy_id,
            HndlRiskPolicyModel.tenant_id == scoped_tenant,
        )
        return self._session.scalars(stmt).first()

    def get_active_policy(
        self,
        *,
        tenant_id: str,
        policy_name: str | None = None,
    ) -> HndlRiskPolicyModel | None:
        """Fetch the active HNDL policy for a tenant (optionally filtered by policy_name)."""
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(HndlRiskPolicyModel).where(
            HndlRiskPolicyModel.tenant_id == scoped_tenant,
            HndlRiskPolicyModel.is_active.is_(True),
        )
        if policy_name is not None:
            clean_name = validate_identifier(policy_name, field_name="policy_name", max_length=128)
            stmt = stmt.where(HndlRiskPolicyModel.policy_name == clean_name)
        stmt = stmt.order_by(
            HndlRiskPolicyModel.created_at.desc(), HndlRiskPolicyModel.id.asc()
        ).limit(1)
        return self._session.scalars(stmt).first()

    def list_policies(
        self,
        *,
        tenant_id: str,
        policy_name: str | None = None,
        is_active: bool | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[HndlRiskPolicyModel]:
        """List paginated HNDL policy versions strictly scoped to tenant_id."""
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = select(HndlRiskPolicyModel).where(HndlRiskPolicyModel.tenant_id == scoped_tenant)
        if policy_name is not None:
            clean_name = validate_identifier(policy_name, field_name="policy_name", max_length=128)
            stmt = stmt.where(HndlRiskPolicyModel.policy_name == clean_name)
        if is_active is not None:
            stmt = stmt.where(HndlRiskPolicyModel.is_active.is_(is_active))
        stmt = (
            stmt.order_by(HndlRiskPolicyModel.created_at.desc(), HndlRiskPolicyModel.id.asc())
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_policies(
        self,
        *,
        tenant_id: str,
        policy_name: str | None = None,
        is_active: bool | None = None,
    ) -> int:
        """Count HNDL policy versions strictly scoped to tenant_id."""
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(func.count())
            .select_from(HndlRiskPolicyModel)
            .where(HndlRiskPolicyModel.tenant_id == scoped_tenant)
        )
        if policy_name is not None:
            clean_name = validate_identifier(policy_name, field_name="policy_name", max_length=128)
            stmt = stmt.where(HndlRiskPolicyModel.policy_name == clean_name)
        if is_active is not None:
            stmt = stmt.where(HndlRiskPolicyModel.is_active.is_(is_active))
        total = self._session.scalar(stmt)
        return int(total) if total is not None else 0

    def deactivate_policy(self, policy_id: UUID, *, tenant_id: str) -> HndlRiskPolicyModel:
        """Deactivate a persisted policy version without deleting version history."""
        row = self.get_by_id(policy_id, tenant_id=tenant_id)
        if row is None:
            raise NotFoundError(f"HNDL risk policy '{policy_id}' was not found.")
        row.is_active = False
        self._session.flush()
        return row


class HndlRiskAssessmentRepository:
    """Tenant-scoped repository managing HNDL assessment records."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_assessment(self, model: HndlRiskAssessmentModel) -> HndlRiskAssessmentModel:
        """Persist a new HNDL assessment run strictly within tenant boundaries."""
        model.tenant_id = validate_tenant_id(model.tenant_id)
        model.policy_name = validate_identifier(
            model.policy_name, field_name="policy_name", max_length=128
        )
        model.policy_version = validate_identifier(
            model.policy_version, field_name="policy_version", max_length=64
        )
        model.methodology_version = validate_identifier(
            model.methodology_version, field_name="methodology_version", max_length=64
        )
        model.request_id = validate_identifier(
            model.request_id, field_name="request_id", max_length=64
        )
        model.actor_id = validate_optional_identifier(
            model.actor_id, field_name="actor_id", max_length=128
        )
        model.reassessment_reason = validate_optional_identifier(
            model.reassessment_reason, field_name="reassessment_reason", max_length=256
        )
        model.error_summary = validate_optional_identifier(
            model.error_summary, field_name="error_summary", max_length=512
        )
        model.policy_snapshot = sanitize_evidence_metadata(
            model.policy_snapshot, field_label="policy_snapshot"
        )
        model.summary_dimensions = sanitize_evidence_metadata(
            model.summary_dimensions, field_label="summary_dimensions"
        )
        model.risk_summary = sanitize_evidence_metadata(
            model.risk_summary, field_label="risk_summary"
        )
        model.methodology_metadata = sanitize_evidence_metadata(
            model.methodology_metadata,
            field_label="methodology_metadata",
            max_items=MAX_HNDL_ASSET_CONTEXTS + 16,
            max_total_nodes=(MAX_HNDL_ASSET_CONTEXTS + 16) * 24,
        )

        savepoint = self._session.begin_nested()
        try:
            self._session.add(model)
            self._session.flush()
            savepoint.commit()
        except IntegrityError as exc:
            savepoint.rollback()
            raise ConflictError(
                "HNDL risk assessment conflicts with an existing request_id or foreign-key "
                "reference for this tenant."
            ) from exc
        except Exception:
            savepoint.rollback()
            raise
        return model

    def get_by_id(self, assessment_id: UUID, *, tenant_id: str) -> HndlRiskAssessmentModel | None:
        """Fetch an HNDL assessment strictly scoped to tenant_id."""
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(HndlRiskAssessmentModel).where(
            HndlRiskAssessmentModel.id == assessment_id,
            HndlRiskAssessmentModel.tenant_id == scoped_tenant,
        )
        return self._session.scalars(stmt).first()

    def get_by_request_id(
        self, request_id: str, *, tenant_id: str
    ) -> HndlRiskAssessmentModel | None:
        """Look up an existing assessment by (tenant_id, request_id) for idempotency."""
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_req = validate_identifier(request_id, field_name="request_id", max_length=64)
        stmt = select(HndlRiskAssessmentModel).where(
            HndlRiskAssessmentModel.tenant_id == scoped_tenant,
            HndlRiskAssessmentModel.request_id == clean_req,
        )
        return self._session.scalars(stmt).first()

    def list_assessments(
        self,
        *,
        tenant_id: str,
        snapshot_id: UUID | None = None,
        status: HndlAssessmentStatus | None = None,
        policy_id: UUID | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[HndlRiskAssessmentModel]:
        """List paginated HNDL assessments strictly scoped to tenant_id."""
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = self._apply_filters(
            select(HndlRiskAssessmentModel).where(
                HndlRiskAssessmentModel.tenant_id == scoped_tenant
            ),
            snapshot_id=snapshot_id,
            status=status,
            policy_id=policy_id,
        )
        stmt = (
            stmt.order_by(
                HndlRiskAssessmentModel.created_at.desc(), HndlRiskAssessmentModel.id.asc()
            )
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_assessments(
        self,
        *,
        tenant_id: str,
        snapshot_id: UUID | None = None,
        status: HndlAssessmentStatus | None = None,
        policy_id: UUID | None = None,
    ) -> int:
        """Count HNDL assessments strictly scoped to tenant_id."""
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = self._apply_filters(
            select(func.count())
            .select_from(HndlRiskAssessmentModel)
            .where(HndlRiskAssessmentModel.tenant_id == scoped_tenant),
            snapshot_id=snapshot_id,
            status=status,
            policy_id=policy_id,
        )
        total = self._session.scalar(stmt)
        return int(total) if total is not None else 0

    def _apply_filters(
        self,
        stmt: Any,
        *,
        snapshot_id: UUID | None,
        status: HndlAssessmentStatus | None,
        policy_id: UUID | None,
    ) -> Any:
        if snapshot_id is not None:
            stmt = stmt.where(HndlRiskAssessmentModel.snapshot_id == snapshot_id)
        if status is not None:
            stmt = stmt.where(HndlRiskAssessmentModel.status == status.value)
        if policy_id is not None:
            stmt = stmt.where(HndlRiskAssessmentModel.policy_id == policy_id)
        return stmt


class HndlAssetFindingRepository:
    """Tenant-scoped repository managing asset-level HNDL risk findings."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_findings(
        self, findings: Sequence[HndlAssetRiskFindingModel]
    ) -> list[HndlAssetRiskFindingModel]:
        """Validate and batch-persist asset-level findings inside caller transaction."""
        now = datetime.now(UTC)
        persisted: list[HndlAssetRiskFindingModel] = []
        for row in findings:
            if row.id is None:
                row.id = uuid4()
            if row.created_at is None:
                row.created_at = now
            if row.updated_at is None:
                row.updated_at = now
            self._validate_row(row)
            persisted.append(row)
        if persisted:
            savepoint = self._session.begin_nested()
            try:
                self._session.add_all(persisted)
                self._session.flush()
                savepoint.commit()
            except IntegrityError as exc:
                savepoint.rollback()
                raise ConflictError(
                    "HNDL asset finding conflicts with duplicate assessment/asset or invalid "
                    "tenant foreign-key reference."
                ) from exc
            except Exception:
                savepoint.rollback()
                raise
        return persisted

    def _validate_row(self, row: HndlAssetRiskFindingModel) -> None:
        row.tenant_id = validate_tenant_id(row.tenant_id)
        row.source_type = validate_identifier(
            row.source_type, field_name="source_type", max_length=64
        )
        row.source_location = validate_identifier(
            row.source_location, field_name="source_location", max_length=512
        )
        row.normalized_algorithm = validate_identifier(
            row.normalized_algorithm, field_name="normalized_algorithm", max_length=128
        )
        for score_name, score_val in (
            ("quantum_vulnerability_score", row.quantum_vulnerability_score),
            ("hndl_data_exposure_score", row.hndl_data_exposure_score),
            ("business_impact_score", row.business_impact_score),
            ("migration_urgency_score", row.migration_urgency_score),
            ("confidence_score", row.confidence_score),
        ):
            ensure_finite_float(score_val, field_label=score_name)
            if score_val < 0.0 or score_val > 100.0:
                raise ValidationDomainError(f"{score_name} must be between 0.0 and 100.0.")
        row.evidence_metadata = sanitize_evidence_metadata(
            row.evidence_metadata, field_label="finding.evidence_metadata"
        )
        row.dimension_scores = sanitize_evidence_metadata(
            row.dimension_scores, field_label="finding.dimension_scores"
        )
        row.confidentiality_evaluation = sanitize_evidence_metadata(
            row.confidentiality_evaluation, field_label="finding.confidentiality_evaluation"
        )

    def list_findings(
        self,
        *,
        tenant_id: str,
        assessment_id: UUID,
        severity: RiskSeverity | None = None,
        exposure_category: HndlExposureCategory | None = None,
        confidence_level: ConfidenceLevel | None = None,
        readiness: QuantumReadinessStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[HndlAssetRiskFindingModel]:
        """List paginated asset findings strictly scoped to tenant_id and assessment_id."""
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = self._apply_filters(
            select(HndlAssetRiskFindingModel).where(
                HndlAssetRiskFindingModel.tenant_id == scoped_tenant,
                HndlAssetRiskFindingModel.assessment_id == assessment_id,
            ),
            severity=severity,
            exposure_category=exposure_category,
            confidence_level=confidence_level,
            readiness=readiness,
        )
        stmt = (
            stmt.order_by(
                HndlAssetRiskFindingModel.migration_urgency_score.desc(),
                HndlAssetRiskFindingModel.asset_id.asc(),
            )
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def list_all_for_assessment(
        self,
        *,
        tenant_id: str,
        assessment_id: UUID,
        max_findings: int,
    ) -> list[HndlAssetRiskFindingModel]:
        """Load bounded findings for an assessment in a single indexed query (no OFFSET drift)."""
        scoped_tenant = validate_tenant_id(tenant_id)
        if max_findings < 1:
            raise ValidationDomainError("max_findings must be >= 1.")
        stmt = (
            select(HndlAssetRiskFindingModel)
            .where(
                HndlAssetRiskFindingModel.tenant_id == scoped_tenant,
                HndlAssetRiskFindingModel.assessment_id == assessment_id,
            )
            .order_by(
                HndlAssetRiskFindingModel.migration_urgency_score.desc(),
                HndlAssetRiskFindingModel.asset_id.asc(),
            )
            .limit(max_findings + 1)
        )
        rows = list(self._session.scalars(stmt).all())
        if len(rows) > max_findings:
            raise ValidationDomainError(
                f"Assessment '{assessment_id}' findings count exceeds limit ({max_findings})."
            )
        return rows

    def count_findings(
        self,
        *,
        tenant_id: str,
        assessment_id: UUID,
        severity: RiskSeverity | None = None,
        exposure_category: HndlExposureCategory | None = None,
        confidence_level: ConfidenceLevel | None = None,
        readiness: QuantumReadinessStatus | None = None,
    ) -> int:
        """Count asset findings strictly scoped to tenant_id and assessment_id."""
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = self._apply_filters(
            select(func.count())
            .select_from(HndlAssetRiskFindingModel)
            .where(
                HndlAssetRiskFindingModel.tenant_id == scoped_tenant,
                HndlAssetRiskFindingModel.assessment_id == assessment_id,
            ),
            severity=severity,
            exposure_category=exposure_category,
            confidence_level=confidence_level,
            readiness=readiness,
        )
        total = self._session.scalar(stmt)
        return int(total) if total is not None else 0

    def _apply_filters(
        self,
        stmt: Any,
        *,
        severity: RiskSeverity | None,
        exposure_category: HndlExposureCategory | None,
        confidence_level: ConfidenceLevel | None,
        readiness: QuantumReadinessStatus | None,
    ) -> Any:
        if severity is not None:
            stmt = stmt.where(HndlAssetRiskFindingModel.overall_severity == severity.value)
        if exposure_category is not None:
            stmt = stmt.where(
                HndlAssetRiskFindingModel.exposure_category == exposure_category.value
            )
        if confidence_level is not None:
            stmt = stmt.where(HndlAssetRiskFindingModel.confidence_level == confidence_level.value)
        if readiness is not None:
            stmt = stmt.where(HndlAssetRiskFindingModel.readiness == readiness.value)
        return stmt
