"""Tenant-isolated data-access repositories for PQC Migration Planning & Crypto Agility."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import ConflictError, ValidationDomainError
from app.core.sanitization import (
    ensure_finite_float,
    sanitize_evidence_metadata,
    validate_identifier,
    validate_optional_identifier,
    validate_pagination,
    validate_tenant_id,
)
from app.domain.types import RiskSeverity
from app.modules.migration_engine.contracts import (
    MAX_AGILITY_RULES,
    MAX_PROVIDER_CAPABILITIES,
    BlockerCategory,
    MigrationDecisionType,
    MigrationPlanStatus,
    MigrationStage,
)
from app.modules.migration_engine.models import (
    CryptoAgilityProfileModel,
    MigrationBlockerModel,
    MigrationDecisionModel,
    MigrationDependencyModel,
    MigrationPlanModel,
    MigrationPlanVersionModel,
    MigrationPolicyModel,
)


class MigrationPolicyRepository:
    """Tenant-scoped repository managing versioned migration policies."""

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
    ) -> MigrationPolicyModel:
        """Persist an immutable migration policy version, serializing active switches."""
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_name = validate_identifier(policy_name, field_name="policy_name", max_length=128)
        clean_ver = validate_identifier(policy_version, field_name="policy_version", max_length=64)
        clean_meth = validate_identifier(
            methodology_version, field_name="methodology_version", max_length=64
        )
        clean_actor = validate_optional_identifier(
            created_by_actor_id, field_name="created_by_actor_id", max_length=128
        )
        sanitized_cfg = sanitize_evidence_metadata(policy_config, field_label="policy_config")

        savepoint = self._session.begin_nested()
        try:
            if is_active:
                active_stmt = (
                    select(MigrationPolicyModel)
                    .where(
                        MigrationPolicyModel.tenant_id == scoped_tenant,
                        MigrationPolicyModel.policy_name == clean_name,
                        MigrationPolicyModel.is_active.is_(True),
                    )
                    .with_for_update()
                )
                active_rows = list(self._session.scalars(active_stmt).all())
                for row in active_rows:
                    row.is_active = False
                if active_rows:
                    self._session.flush()

            model = MigrationPolicyModel(
                tenant_id=scoped_tenant,
                policy_name=clean_name,
                policy_version=clean_ver,
                methodology_version=clean_meth,
                is_active=is_active,
                policy_config=sanitized_cfg,
                created_by_actor_id=clean_actor,
            )
            self._session.add(model)
            self._session.flush()
            savepoint.commit()
        except IntegrityError as exc:
            savepoint.rollback()
            raise ConflictError(
                f"Migration policy '{clean_name}' version '{clean_ver}' conflicts with an "
                "existing or active version."
            ) from exc
        except Exception:
            savepoint.rollback()
            raise
        return model

    def get_by_id(self, policy_id: UUID, *, tenant_id: str) -> MigrationPolicyModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(MigrationPolicyModel).where(
            MigrationPolicyModel.id == policy_id,
            MigrationPolicyModel.tenant_id == scoped_tenant,
        )
        return self._session.scalars(stmt).first()

    def get_active_policy(
        self, *, tenant_id: str, policy_name: str | None = None
    ) -> MigrationPolicyModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(MigrationPolicyModel).where(
            MigrationPolicyModel.tenant_id == scoped_tenant,
            MigrationPolicyModel.is_active.is_(True),
        )
        if policy_name is not None:
            clean_name = validate_identifier(policy_name, field_name="policy_name", max_length=128)
            stmt = stmt.where(MigrationPolicyModel.policy_name == clean_name)
        stmt = stmt.order_by(
            MigrationPolicyModel.created_at.desc(), MigrationPolicyModel.id.asc()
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
    ) -> list[MigrationPolicyModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = select(MigrationPolicyModel).where(MigrationPolicyModel.tenant_id == scoped_tenant)
        if policy_name is not None:
            clean_name = validate_identifier(policy_name, field_name="policy_name", max_length=128)
            stmt = stmt.where(MigrationPolicyModel.policy_name == clean_name)
        if is_active is not None:
            stmt = stmt.where(MigrationPolicyModel.is_active.is_(is_active))
        stmt = (
            stmt.order_by(MigrationPolicyModel.created_at.desc(), MigrationPolicyModel.id.asc())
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
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(func.count())
            .select_from(MigrationPolicyModel)
            .where(MigrationPolicyModel.tenant_id == scoped_tenant)
        )
        if policy_name is not None:
            clean_name = validate_identifier(policy_name, field_name="policy_name", max_length=128)
            stmt = stmt.where(MigrationPolicyModel.policy_name == clean_name)
        if is_active is not None:
            stmt = stmt.where(MigrationPolicyModel.is_active.is_(is_active))
        total = self._session.scalar(stmt)
        return int(total) if total is not None else 0


class CryptoAgilityProfileRepository:
    """Tenant-scoped repository managing versioned crypto-agility profiles."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_profile_version(
        self,
        *,
        tenant_id: str,
        profile_name: str,
        profile_version: str,
        profile_config: dict[str, Any],
        is_active: bool = True,
        created_by_actor_id: str | None = None,
    ) -> CryptoAgilityProfileModel:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_name = validate_identifier(profile_name, field_name="profile_name", max_length=128)
        clean_ver = validate_identifier(
            profile_version, field_name="profile_version", max_length=64
        )
        clean_actor = validate_optional_identifier(
            created_by_actor_id, field_name="created_by_actor_id", max_length=128
        )
        max_items = MAX_AGILITY_RULES + MAX_PROVIDER_CAPABILITIES + 16
        sanitized_cfg = sanitize_evidence_metadata(
            profile_config,
            field_label="profile_config",
            max_items=max_items,
            max_total_nodes=max_items * 24,
        )

        savepoint = self._session.begin_nested()
        try:
            if is_active:
                active_stmt = (
                    select(CryptoAgilityProfileModel)
                    .where(
                        CryptoAgilityProfileModel.tenant_id == scoped_tenant,
                        CryptoAgilityProfileModel.profile_name == clean_name,
                        CryptoAgilityProfileModel.is_active.is_(True),
                    )
                    .with_for_update()
                )
                active_rows = list(self._session.scalars(active_stmt).all())
                for row in active_rows:
                    row.is_active = False
                if active_rows:
                    self._session.flush()

            model = CryptoAgilityProfileModel(
                tenant_id=scoped_tenant,
                profile_name=clean_name,
                profile_version=clean_ver,
                is_active=is_active,
                profile_config=sanitized_cfg,
                created_by_actor_id=clean_actor,
            )
            self._session.add(model)
            self._session.flush()
            savepoint.commit()
        except IntegrityError as exc:
            savepoint.rollback()
            raise ConflictError(
                f"Crypto agility profile '{clean_name}' version '{clean_ver}' conflicts with "
                "an existing or active version."
            ) from exc
        except Exception:
            savepoint.rollback()
            raise
        return model

    def get_by_id(self, profile_id: UUID, *, tenant_id: str) -> CryptoAgilityProfileModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(CryptoAgilityProfileModel).where(
            CryptoAgilityProfileModel.id == profile_id,
            CryptoAgilityProfileModel.tenant_id == scoped_tenant,
        )
        return self._session.scalars(stmt).first()

    def get_active_profile(
        self, *, tenant_id: str, profile_name: str | None = None
    ) -> CryptoAgilityProfileModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(CryptoAgilityProfileModel).where(
            CryptoAgilityProfileModel.tenant_id == scoped_tenant,
            CryptoAgilityProfileModel.is_active.is_(True),
        )
        if profile_name is not None:
            clean_name = validate_identifier(
                profile_name, field_name="profile_name", max_length=128
            )
            stmt = stmt.where(CryptoAgilityProfileModel.profile_name == clean_name)
        stmt = stmt.order_by(
            CryptoAgilityProfileModel.created_at.desc(),
            CryptoAgilityProfileModel.id.asc(),
        ).limit(1)
        return self._session.scalars(stmt).first()

    def list_profiles(
        self,
        *,
        tenant_id: str,
        profile_name: str | None = None,
        is_active: bool | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[CryptoAgilityProfileModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = select(CryptoAgilityProfileModel).where(
            CryptoAgilityProfileModel.tenant_id == scoped_tenant
        )
        if profile_name is not None:
            clean_name = validate_identifier(
                profile_name, field_name="profile_name", max_length=128
            )
            stmt = stmt.where(CryptoAgilityProfileModel.profile_name == clean_name)
        if is_active is not None:
            stmt = stmt.where(CryptoAgilityProfileModel.is_active.is_(is_active))
        stmt = (
            stmt.order_by(
                CryptoAgilityProfileModel.created_at.desc(),
                CryptoAgilityProfileModel.id.asc(),
            )
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_profiles(
        self,
        *,
        tenant_id: str,
        profile_name: str | None = None,
        is_active: bool | None = None,
    ) -> int:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(func.count())
            .select_from(CryptoAgilityProfileModel)
            .where(CryptoAgilityProfileModel.tenant_id == scoped_tenant)
        )
        if profile_name is not None:
            clean_name = validate_identifier(
                profile_name, field_name="profile_name", max_length=128
            )
            stmt = stmt.where(CryptoAgilityProfileModel.profile_name == clean_name)
        if is_active is not None:
            stmt = stmt.where(CryptoAgilityProfileModel.is_active.is_(is_active))
        total = self._session.scalar(stmt)
        return int(total) if total is not None else 0


class MigrationPlanRepository:
    """Tenant-scoped repository managing migration plans, versions, decisions, and blockers."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_plan_with_version(
        self,
        *,
        plan: MigrationPlanModel,
        version: MigrationPlanVersionModel,
        decisions: Sequence[MigrationDecisionModel],
        dependencies: Sequence[MigrationDependencyModel],
        blockers: Sequence[MigrationBlockerModel],
    ) -> tuple[MigrationPlanModel, MigrationPlanVersionModel]:
        """Persist plan header, immutable version 1, decisions, edges, and blockers."""
        now = datetime.now(UTC)
        plan.tenant_id = validate_tenant_id(plan.tenant_id)
        plan.plan_name = validate_identifier(plan.plan_name, field_name="plan_name", max_length=128)
        plan.request_id = validate_identifier(
            plan.request_id, field_name="request_id", max_length=64
        )
        plan.created_by_actor_id = validate_optional_identifier(
            plan.created_by_actor_id, field_name="created_by_actor_id", max_length=128
        )
        plan.decision_counts = sanitize_evidence_metadata(
            plan.decision_counts, field_label="decision_counts"
        )
        plan.roadmap_summary = sanitize_evidence_metadata(
            plan.roadmap_summary,
            field_label="roadmap_summary",
            max_items=256,
            max_total_nodes=4096,
        )
        if plan.id is None:
            plan.id = uuid4()
        if version.id is None:
            version.id = uuid4()
        plan.current_version_id = version.id
        version.plan_id = plan.id
        version.tenant_id = plan.tenant_id
        version.request_id = validate_identifier(
            version.request_id, field_name="version.request_id", max_length=64
        )
        version.policy_snapshot = sanitize_evidence_metadata(
            version.policy_snapshot, field_label="policy_snapshot"
        )
        max_prof_items = MAX_AGILITY_RULES + MAX_PROVIDER_CAPABILITIES + 16
        version.agility_profile_snapshot = sanitize_evidence_metadata(
            version.agility_profile_snapshot,
            field_label="agility_profile_snapshot",
            max_items=max_prof_items,
            max_total_nodes=max_prof_items * 24,
        )
        version.roadmap_summary = sanitize_evidence_metadata(
            version.roadmap_summary,
            field_label="version.roadmap_summary",
            max_items=256,
            max_total_nodes=4096,
        )
        version.dependency_summary = sanitize_evidence_metadata(
            version.dependency_summary,
            field_label="version.dependency_summary",
            max_items=512,
            max_total_nodes=16384,
        )

        savepoint = self._session.begin_nested()
        try:
            self._session.add(plan)
            self._session.flush()
            self._session.add(version)
            self._session.flush()
            self._add_version_children(
                now=now,
                plan_id=plan.id,
                version_id=version.id,
                tenant_id=plan.tenant_id,
                decisions=decisions,
                dependencies=dependencies,
                blockers=blockers,
            )
            self._session.flush()
            savepoint.commit()
        except IntegrityError as exc:
            savepoint.rollback()
            raise ConflictError(
                "Migration plan conflicts with an existing request_id or foreign-key reference."
            ) from exc
        except Exception:
            savepoint.rollback()
            raise
        return plan, version

    def append_plan_version(
        self,
        *,
        plan: MigrationPlanModel,
        version: MigrationPlanVersionModel,
        decisions: Sequence[MigrationDecisionModel],
        dependencies: Sequence[MigrationDependencyModel],
        blockers: Sequence[MigrationBlockerModel],
    ) -> MigrationPlanVersionModel:
        """Append immutable version v+1 onto a row-locked migration plan."""
        now = datetime.now(UTC)
        if version.id is None:
            version.id = uuid4()
        version.plan_id = plan.id
        version.tenant_id = plan.tenant_id
        version.request_id = validate_identifier(
            version.request_id, field_name="version.request_id", max_length=64
        )
        version.policy_snapshot = sanitize_evidence_metadata(
            version.policy_snapshot, field_label="policy_snapshot"
        )
        max_prof_items = MAX_AGILITY_RULES + MAX_PROVIDER_CAPABILITIES + 16
        version.agility_profile_snapshot = sanitize_evidence_metadata(
            version.agility_profile_snapshot,
            field_label="agility_profile_snapshot",
            max_items=max_prof_items,
            max_total_nodes=max_prof_items * 24,
        )
        version.roadmap_summary = sanitize_evidence_metadata(
            version.roadmap_summary,
            field_label="version.roadmap_summary",
            max_items=256,
            max_total_nodes=4096,
        )
        version.dependency_summary = sanitize_evidence_metadata(
            version.dependency_summary,
            field_label="version.dependency_summary",
            max_items=512,
            max_total_nodes=16384,
        )

        savepoint = self._session.begin_nested()
        try:
            self._session.add(version)
            self._session.flush()
            self._add_version_children(
                now=now,
                plan_id=plan.id,
                version_id=version.id,
                tenant_id=plan.tenant_id,
                decisions=decisions,
                dependencies=dependencies,
                blockers=blockers,
            )
            self._session.flush()
            savepoint.commit()
        except IntegrityError as exc:
            savepoint.rollback()
            raise ConflictError(
                "Migration plan version conflicts with an existing request_id or version number."
            ) from exc
        except Exception:
            savepoint.rollback()
            raise
        return version

    def _add_version_children(
        self,
        *,
        now: datetime,
        plan_id: UUID,
        version_id: UUID,
        tenant_id: str,
        decisions: Sequence[MigrationDecisionModel],
        dependencies: Sequence[MigrationDependencyModel],
        blockers: Sequence[MigrationBlockerModel],
    ) -> None:
        dec_rows: list[MigrationDecisionModel] = []
        for dec in decisions:
            if dec.id is None:
                dec.id = uuid4()
            dec.plan_id = plan_id
            dec.plan_version_id = version_id
            dec.tenant_id = tenant_id
            if dec.created_at is None:
                dec.created_at = now
            if dec.updated_at is None:
                dec.updated_at = now
            ensure_finite_float(dec.priority_score, field_label="priority_score")
            dec.evidence_metadata = sanitize_evidence_metadata(
                dec.evidence_metadata, field_label="decision.evidence_metadata"
            )
            dec.details_payload = sanitize_evidence_metadata(
                dec.details_payload, field_label="decision.details_payload"
            )
            dec_rows.append(dec)

        dep_rows: list[MigrationDependencyModel] = []
        for edge in dependencies:
            if edge.id is None:
                edge.id = uuid4()
            edge.plan_id = plan_id
            edge.plan_version_id = version_id
            edge.tenant_id = tenant_id
            if edge.created_at is None:
                edge.created_at = now
            if edge.updated_at is None:
                edge.updated_at = now
            edge.edge_metadata = sanitize_evidence_metadata(
                edge.edge_metadata, field_label="dependency.edge_metadata"
            )
            dep_rows.append(edge)

        blk_rows: list[MigrationBlockerModel] = []
        for blk in blockers:
            if blk.id is None:
                blk.id = uuid4()
            blk.plan_id = plan_id
            blk.plan_version_id = version_id
            blk.tenant_id = tenant_id
            if blk.created_at is None:
                blk.created_at = now
            if blk.updated_at is None:
                blk.updated_at = now
            blk_rows.append(blk)

        if dec_rows:
            self._session.add_all(dec_rows)
        if dep_rows:
            self._session.add_all(dep_rows)
        if blk_rows:
            self._session.add_all(blk_rows)

    def get_by_id(self, plan_id: UUID, *, tenant_id: str) -> MigrationPlanModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(MigrationPlanModel).where(
            MigrationPlanModel.id == plan_id,
            MigrationPlanModel.tenant_id == scoped_tenant,
        )
        return self._session.scalars(stmt).first()

    def get_by_id_for_update(self, plan_id: UUID, *, tenant_id: str) -> MigrationPlanModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(MigrationPlanModel)
            .where(
                MigrationPlanModel.id == plan_id,
                MigrationPlanModel.tenant_id == scoped_tenant,
            )
            .with_for_update()
        )
        return self._session.scalars(stmt).first()

    def get_by_request_id(self, request_id: str, *, tenant_id: str) -> MigrationPlanModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_req = validate_identifier(request_id, field_name="request_id", max_length=64)
        stmt = select(MigrationPlanModel).where(
            MigrationPlanModel.tenant_id == scoped_tenant,
            MigrationPlanModel.request_id == clean_req,
        )
        return self._session.scalars(stmt).first()

    def get_version_by_request_id(
        self, request_id: str, *, tenant_id: str
    ) -> MigrationPlanVersionModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_req = validate_identifier(request_id, field_name="request_id", max_length=64)
        stmt = select(MigrationPlanVersionModel).where(
            MigrationPlanVersionModel.tenant_id == scoped_tenant,
            MigrationPlanVersionModel.request_id == clean_req,
        )
        return self._session.scalars(stmt).first()

    def get_version(
        self,
        *,
        plan_id: UUID,
        tenant_id: str,
        version_number: int,
    ) -> MigrationPlanVersionModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(MigrationPlanVersionModel).where(
            MigrationPlanVersionModel.tenant_id == scoped_tenant,
            MigrationPlanVersionModel.plan_id == plan_id,
            MigrationPlanVersionModel.version_number == version_number,
        )
        return self._session.scalars(stmt).first()

    def list_plans(
        self,
        *,
        tenant_id: str,
        snapshot_id: UUID | None = None,
        status: MigrationPlanStatus | None = None,
        reassessment_required: bool | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[MigrationPlanModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = select(MigrationPlanModel).where(MigrationPlanModel.tenant_id == scoped_tenant)
        if snapshot_id is not None:
            stmt = stmt.where(MigrationPlanModel.snapshot_id == snapshot_id)
        if status is not None:
            stmt = stmt.where(MigrationPlanModel.status == status.value)
        if reassessment_required is not None:
            stmt = stmt.where(MigrationPlanModel.reassessment_required.is_(reassessment_required))
        stmt = (
            stmt.order_by(MigrationPlanModel.created_at.desc(), MigrationPlanModel.id.asc())
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_plans(
        self,
        *,
        tenant_id: str,
        snapshot_id: UUID | None = None,
        status: MigrationPlanStatus | None = None,
        reassessment_required: bool | None = None,
    ) -> int:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(func.count())
            .select_from(MigrationPlanModel)
            .where(MigrationPlanModel.tenant_id == scoped_tenant)
        )
        if snapshot_id is not None:
            stmt = stmt.where(MigrationPlanModel.snapshot_id == snapshot_id)
        if status is not None:
            stmt = stmt.where(MigrationPlanModel.status == status.value)
        if reassessment_required is not None:
            stmt = stmt.where(MigrationPlanModel.reassessment_required.is_(reassessment_required))
        total = self._session.scalar(stmt)
        return int(total) if total is not None else 0

    def list_versions(
        self,
        *,
        plan_id: UUID,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
    ) -> list[MigrationPlanVersionModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = (
            select(MigrationPlanVersionModel)
            .where(
                MigrationPlanVersionModel.tenant_id == scoped_tenant,
                MigrationPlanVersionModel.plan_id == plan_id,
            )
            .order_by(MigrationPlanVersionModel.version_number.desc())
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_versions(self, *, plan_id: UUID, tenant_id: str) -> int:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(func.count())
            .select_from(MigrationPlanVersionModel)
            .where(
                MigrationPlanVersionModel.tenant_id == scoped_tenant,
                MigrationPlanVersionModel.plan_id == plan_id,
            )
        )
        total = self._session.scalar(stmt)
        return int(total) if total is not None else 0

    def list_decisions(
        self,
        *,
        tenant_id: str,
        plan_version_id: UUID,
        decision: MigrationDecisionType | None = None,
        stage: MigrationStage | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[MigrationDecisionModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = select(MigrationDecisionModel).where(
            MigrationDecisionModel.tenant_id == scoped_tenant,
            MigrationDecisionModel.plan_version_id == plan_version_id,
        )
        if decision is not None:
            stmt = stmt.where(MigrationDecisionModel.decision == decision.value)
        if stage is not None:
            stmt = stmt.where(MigrationDecisionModel.target_stage == stage.value)
        stmt = (
            stmt.order_by(
                MigrationDecisionModel.priority_rank.asc(), MigrationDecisionModel.id.asc()
            )
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_decisions(
        self,
        *,
        tenant_id: str,
        plan_version_id: UUID,
        decision: MigrationDecisionType | None = None,
        stage: MigrationStage | None = None,
    ) -> int:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(func.count())
            .select_from(MigrationDecisionModel)
            .where(
                MigrationDecisionModel.tenant_id == scoped_tenant,
                MigrationDecisionModel.plan_version_id == plan_version_id,
            )
        )
        if decision is not None:
            stmt = stmt.where(MigrationDecisionModel.decision == decision.value)
        if stage is not None:
            stmt = stmt.where(MigrationDecisionModel.target_stage == stage.value)
        total = self._session.scalar(stmt)
        return int(total) if total is not None else 0

    def list_all_decisions_for_version(
        self,
        *,
        tenant_id: str,
        plan_version_id: UUID,
        max_items: int,
    ) -> list[MigrationDecisionModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(MigrationDecisionModel)
            .where(
                MigrationDecisionModel.tenant_id == scoped_tenant,
                MigrationDecisionModel.plan_version_id == plan_version_id,
            )
            .order_by(MigrationDecisionModel.priority_rank.asc(), MigrationDecisionModel.id.asc())
            .limit(max_items + 1)
        )
        rows = list(self._session.scalars(stmt).all())
        if len(rows) > max_items:
            raise ValidationDomainError(
                f"Plan version '{plan_version_id}' decision count exceeds limit ({max_items})."
            )
        return rows

    def list_dependencies(
        self,
        *,
        tenant_id: str,
        plan_version_id: UUID,
        limit: int = 200,
        offset: int = 0,
    ) -> list[MigrationDependencyModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = (
            select(MigrationDependencyModel)
            .where(
                MigrationDependencyModel.tenant_id == scoped_tenant,
                MigrationDependencyModel.plan_version_id == plan_version_id,
            )
            .order_by(
                MigrationDependencyModel.source_node_id.asc(),
                MigrationDependencyModel.target_node_id.asc(),
                MigrationDependencyModel.edge_type.asc(),
            )
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_dependencies(self, *, tenant_id: str, plan_version_id: UUID) -> int:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(func.count())
            .select_from(MigrationDependencyModel)
            .where(
                MigrationDependencyModel.tenant_id == scoped_tenant,
                MigrationDependencyModel.plan_version_id == plan_version_id,
            )
        )
        total = self._session.scalar(stmt)
        return int(total) if total is not None else 0

    def get_blocker_by_id_for_update(
        self,
        blocker_id: UUID,
        *,
        tenant_id: str,
        plan_id: UUID,
    ) -> MigrationBlockerModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(MigrationBlockerModel)
            .where(
                MigrationBlockerModel.id == blocker_id,
                MigrationBlockerModel.tenant_id == scoped_tenant,
                MigrationBlockerModel.plan_id == plan_id,
            )
            .with_for_update()
        )
        return self._session.scalars(stmt).first()

    def list_blockers(
        self,
        *,
        tenant_id: str,
        plan_version_id: UUID,
        severity: RiskSeverity | None = None,
        category: BlockerCategory | None = None,
        is_resolved: bool | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[MigrationBlockerModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = select(MigrationBlockerModel).where(
            MigrationBlockerModel.tenant_id == scoped_tenant,
            MigrationBlockerModel.plan_version_id == plan_version_id,
        )
        if severity is not None:
            stmt = stmt.where(MigrationBlockerModel.severity == severity.value)
        if category is not None:
            stmt = stmt.where(MigrationBlockerModel.category == category.value)
        if is_resolved is not None:
            stmt = stmt.where(MigrationBlockerModel.is_resolved.is_(is_resolved))
        stmt = (
            stmt.order_by(MigrationBlockerModel.blocker_key.asc(), MigrationBlockerModel.id.asc())
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_blockers(
        self,
        *,
        tenant_id: str,
        plan_version_id: UUID,
        severity: RiskSeverity | None = None,
        category: BlockerCategory | None = None,
        is_resolved: bool | None = None,
    ) -> int:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(func.count())
            .select_from(MigrationBlockerModel)
            .where(
                MigrationBlockerModel.tenant_id == scoped_tenant,
                MigrationBlockerModel.plan_version_id == plan_version_id,
            )
        )
        if severity is not None:
            stmt = stmt.where(MigrationBlockerModel.severity == severity.value)
        if category is not None:
            stmt = stmt.where(MigrationBlockerModel.category == category.value)
        if is_resolved is not None:
            stmt = stmt.where(MigrationBlockerModel.is_resolved.is_(is_resolved))
        total = self._session.scalar(stmt)
        return int(total) if total is not None else 0
