"""Tenant-isolated data-access repositories for Discovery and CBOM persistence."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import ConflictError, NotFoundError, ValidationDomainError
from app.core.sanitization import (
    sanitize_evidence_metadata,
    validate_identifier,
    validate_optional_identifier,
    validate_pagination,
    validate_tenant_id,
)
from app.domain.types import CryptographicMode, QuantumReadinessStatus, RiskSeverity
from app.modules.discovery.contracts import (
    MAX_CBOM_COLLECTION_ITEMS,
    MAX_CBOM_DOCUMENT_DEPTH,
    MAX_CBOM_TOTAL_NODES,
    CryptoAssetType,
    DiscoveryJobStatus,
    DiscoveryTargetType,
    sanitize_discovery_asset_evidence_metadata,
)
from app.modules.discovery.models import (
    CbomSnapshotModel,
    CryptoAssetModel,
    DiscoveryJobModel,
    DiscoveryTargetModel,
)


def _ensure_non_negative_counts(counts: dict[str, int] | None) -> dict[str, int]:
    if not counts:
        return {}
    cleaned: dict[str, int] = {}
    for k, v in counts.items():
        key = validate_identifier(str(k), field_name="summary_counts key", max_length=64)
        if not isinstance(v, int) or isinstance(v, bool) or v < 0:
            raise ValidationDomainError("summary_counts values must be non-negative integers.")
        cleaned[key] = v
    return cleaned


class DiscoveryTargetRepository:
    """Tenant-scoped repository managing authorized discovery targets."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_target(self, target: DiscoveryTargetModel) -> DiscoveryTargetModel:
        """Persist a new discovery target, rejecting duplicates per tenant."""
        target.tenant_id = validate_tenant_id(target.tenant_id)
        target.name = validate_identifier(target.name, field_name="name", max_length=128)
        target.target_type = validate_identifier(
            target.target_type, field_name="target_type", max_length=64
        )
        target.target_identifier = validate_identifier(
            target.target_identifier, field_name="target_identifier", max_length=512
        )
        target.authorized_by_actor_id = validate_optional_identifier(
            target.authorized_by_actor_id, field_name="authorized_by_actor_id", max_length=128
        )
        target.target_metadata = sanitize_evidence_metadata(
            target.target_metadata, field_label="target_metadata"
        )

        savepoint = self._session.begin_nested()
        try:
            self._session.add(target)
            self._session.flush()
            savepoint.commit()
        except IntegrityError as exc:
            savepoint.rollback()
            raise ConflictError(
                f"Discovery target '{target.target_type}:{target.target_identifier}' "
                "already exists for tenant."
            ) from exc
        except Exception:
            savepoint.rollback()
            raise
        return target

    def get_by_id(self, target_id: UUID, *, tenant_id: str) -> DiscoveryTargetModel | None:
        """Fetch a discovery target strictly scoped to tenant_id."""
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(DiscoveryTargetModel).where(
            DiscoveryTargetModel.id == target_id,
            DiscoveryTargetModel.tenant_id == scoped_tenant,
        )
        return self._session.scalars(stmt).first()

    def get_by_id_for_update(
        self, target_id: UUID, *, tenant_id: str
    ) -> DiscoveryTargetModel | None:
        """Fetch and lock a tenant-scoped discovery target row via SELECT ... FOR UPDATE."""
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(DiscoveryTargetModel)
            .where(
                DiscoveryTargetModel.id == target_id,
                DiscoveryTargetModel.tenant_id == scoped_tenant,
            )
            .with_for_update()
        )
        return self._session.scalars(stmt).first()

    def get_by_identifier(
        self,
        *,
        tenant_id: str,
        target_type: DiscoveryTargetType,
        target_identifier: str,
    ) -> DiscoveryTargetModel | None:
        """Fetch a target by (tenant_id, target_type, target_identifier)."""
        scoped_tenant = validate_tenant_id(tenant_id)
        cleaned_id = validate_identifier(
            target_identifier, field_name="target_identifier", max_length=512
        )
        stmt = select(DiscoveryTargetModel).where(
            DiscoveryTargetModel.tenant_id == scoped_tenant,
            DiscoveryTargetModel.target_type == target_type.value,
            DiscoveryTargetModel.target_identifier == cleaned_id,
        )
        return self._session.scalars(stmt).first()

    def list_targets(
        self,
        *,
        tenant_id: str,
        target_type: DiscoveryTargetType | None = None,
        is_authorized: bool | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[DiscoveryTargetModel]:
        """List paginated discovery targets strictly scoped to tenant_id."""
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = select(DiscoveryTargetModel).where(DiscoveryTargetModel.tenant_id == scoped_tenant)
        if target_type is not None:
            stmt = stmt.where(DiscoveryTargetModel.target_type == target_type.value)
        if is_authorized is not None:
            stmt = stmt.where(DiscoveryTargetModel.is_authorized.is_(is_authorized))
        stmt = (
            stmt.order_by(DiscoveryTargetModel.created_at.desc(), DiscoveryTargetModel.id.asc())
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_targets(
        self,
        *,
        tenant_id: str,
        target_type: DiscoveryTargetType | None = None,
        is_authorized: bool | None = None,
    ) -> int:
        """Count discovery targets strictly scoped to tenant_id."""
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(func.count())
            .select_from(DiscoveryTargetModel)
            .where(DiscoveryTargetModel.tenant_id == scoped_tenant)
        )
        if target_type is not None:
            stmt = stmt.where(DiscoveryTargetModel.target_type == target_type.value)
        if is_authorized is not None:
            stmt = stmt.where(DiscoveryTargetModel.is_authorized.is_(is_authorized))
        total = self._session.scalar(stmt)
        return int(total) if total is not None else 0

    def set_authorization(
        self,
        target_id: UUID,
        *,
        tenant_id: str,
        is_authorized: bool,
        actor_id: str,
    ) -> DiscoveryTargetModel:
        """Update authorization status for a tenant-owned target."""
        row = self.get_by_id(target_id, tenant_id=tenant_id)
        if row is None:
            raise NotFoundError(f"Discovery target '{target_id}' was not found.")
        cleaned_actor = validate_identifier(actor_id, field_name="actor_id", max_length=128)
        row.is_authorized = is_authorized
        row.authorized_by_actor_id = cleaned_actor if is_authorized else None
        row.authorized_at = datetime.now(UTC) if is_authorized else None
        self._session.flush()
        return row

    def update_target_metadata(
        self,
        target_id: UUID,
        *,
        tenant_id: str,
        name: str | None = None,
        target_metadata: dict[str, Any] | None = None,
    ) -> DiscoveryTargetModel:
        """Update mutable metadata fields (name and/or target_metadata) for a tenant target."""
        if name is None and target_metadata is None:
            raise ValidationDomainError(
                "At least one updatable field ('name' or 'target_metadata') must be provided."
            )
        row = self.get_by_id(target_id, tenant_id=tenant_id)
        if row is None:
            raise NotFoundError(f"Discovery target '{target_id}' was not found.")
        if name is not None:
            row.name = validate_identifier(name, field_name="name", max_length=128)
        if target_metadata is not None:
            row.target_metadata = sanitize_evidence_metadata(
                target_metadata, field_label="target_metadata"
            )
        self._session.flush()
        return row


class DiscoveryJobRepository:
    """Tenant-scoped repository managing discovery scan jobs."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_job(self, job: DiscoveryJobModel) -> DiscoveryJobModel:
        """Persist a new discovery job strictly scoped to tenant_id."""
        job.tenant_id = validate_tenant_id(job.tenant_id)
        job.status = validate_identifier(job.status, field_name="status", max_length=32)
        job.trigger_type = validate_identifier(
            job.trigger_type, field_name="trigger_type", max_length=32
        )
        job.request_id = validate_identifier(job.request_id, field_name="request_id", max_length=64)
        job.requested_by_actor_id = validate_optional_identifier(
            job.requested_by_actor_id, field_name="requested_by_actor_id", max_length=128
        )
        job.error_summary = validate_optional_identifier(
            job.error_summary, field_name="error_summary", max_length=512
        )
        job.summary_counts = _ensure_non_negative_counts(job.summary_counts)
        savepoint = self._session.begin_nested()
        try:
            self._session.add(job)
            self._session.flush()
            savepoint.commit()
        except IntegrityError as exc:
            savepoint.rollback()
            raise ConflictError(
                "Discovery job conflicts with an active execution or duplicate request_id "
                "for this target."
            ) from exc
        except Exception:
            savepoint.rollback()
            raise
        return job

    def get_by_id(self, job_id: UUID, *, tenant_id: str) -> DiscoveryJobModel | None:
        """Fetch a discovery job strictly scoped to tenant_id."""
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(DiscoveryJobModel).where(
            DiscoveryJobModel.id == job_id,
            DiscoveryJobModel.tenant_id == scoped_tenant,
        )
        return self._session.scalars(stmt).first()

    def list_jobs(
        self,
        *,
        tenant_id: str,
        target_id: UUID | None = None,
        status: DiscoveryJobStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[DiscoveryJobModel]:
        """List paginated discovery jobs strictly scoped to tenant_id."""
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = select(DiscoveryJobModel).where(DiscoveryJobModel.tenant_id == scoped_tenant)
        if target_id is not None:
            stmt = stmt.where(DiscoveryJobModel.target_id == target_id)
        if status is not None:
            stmt = stmt.where(DiscoveryJobModel.status == status.value)
        stmt = (
            stmt.order_by(DiscoveryJobModel.created_at.desc(), DiscoveryJobModel.id.asc())
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_jobs(
        self,
        *,
        tenant_id: str,
        target_id: UUID | None = None,
        status: DiscoveryJobStatus | None = None,
    ) -> int:
        """Count discovery jobs strictly scoped to tenant_id."""
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(func.count())
            .select_from(DiscoveryJobModel)
            .where(DiscoveryJobModel.tenant_id == scoped_tenant)
        )
        if target_id is not None:
            stmt = stmt.where(DiscoveryJobModel.target_id == target_id)
        if status is not None:
            stmt = stmt.where(DiscoveryJobModel.status == status.value)
        total = self._session.scalar(stmt)
        return int(total) if total is not None else 0

    def count_active_jobs(self, *, tenant_id: str, target_id: UUID) -> int:
        """Count pending or running discovery jobs for a tenant-owned target."""
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(func.count())
            .select_from(DiscoveryJobModel)
            .where(
                DiscoveryJobModel.tenant_id == scoped_tenant,
                DiscoveryJobModel.target_id == target_id,
                DiscoveryJobModel.status.in_(
                    (DiscoveryJobStatus.PENDING.value, DiscoveryJobStatus.RUNNING.value)
                ),
            )
        )
        total = self._session.scalar(stmt)
        return int(total) if total is not None else 0

    def count_by_request_id(
        self,
        *,
        tenant_id: str,
        target_id: UUID,
        request_id: str,
    ) -> int:
        """Count discovery jobs matching a request_id within (tenant_id, target_id)."""
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_request_id = validate_identifier(request_id, field_name="request_id", max_length=64)
        stmt = (
            select(func.count())
            .select_from(DiscoveryJobModel)
            .where(
                DiscoveryJobModel.tenant_id == scoped_tenant,
                DiscoveryJobModel.target_id == target_id,
                DiscoveryJobModel.request_id == clean_request_id,
            )
        )
        total = self._session.scalar(stmt)
        return int(total) if total is not None else 0

    def update_status(
        self,
        job_id: UUID,
        *,
        tenant_id: str,
        status: DiscoveryJobStatus,
        error_summary: str | None = None,
        summary_counts: dict[str, int] | None = None,
    ) -> DiscoveryJobModel:
        """Transition a tenant-owned discovery job status cleanly."""
        row = self.get_by_id(job_id, tenant_id=tenant_id)
        if row is None:
            raise NotFoundError(f"Discovery job '{job_id}' was not found.")
        row.status = status.value
        now = datetime.now(UTC)
        if status == DiscoveryJobStatus.RUNNING and row.started_at is None:
            row.started_at = now
        if status in {DiscoveryJobStatus.COMPLETED, DiscoveryJobStatus.FAILED}:
            row.completed_at = now
        if error_summary is not None:
            row.error_summary = validate_identifier(
                error_summary, field_name="error_summary", max_length=512
            )
        if summary_counts is not None:
            row.summary_counts = _ensure_non_negative_counts(summary_counts)
        self._session.flush()
        return row


class CbomSnapshotRepository:
    """Tenant-scoped repository managing CycloneDX CBOM snapshots."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_snapshot(self, snapshot: CbomSnapshotModel) -> CbomSnapshotModel:
        """Validate secret hygiene and tenant invariants before persisting a CBOM snapshot."""
        snapshot.tenant_id = validate_tenant_id(snapshot.tenant_id)
        snapshot.bom_format = validate_identifier(
            snapshot.bom_format or "CycloneDX", field_name="bom_format", max_length=32
        )
        snapshot.spec_version = validate_identifier(
            snapshot.spec_version or "1.6", field_name="spec_version", max_length=16
        )
        snapshot.serial_number = validate_identifier(
            snapshot.serial_number, field_name="serial_number", max_length=128
        )
        snapshot.created_by_actor_id = validate_optional_identifier(
            snapshot.created_by_actor_id, field_name="created_by_actor_id", max_length=128
        )
        if snapshot.snapshot_version < 1:
            raise ValidationDomainError("snapshot_version must be >= 1.")
        if snapshot.asset_count < 0:
            raise ValidationDomainError("asset_count must be >= 0.")

        snapshot.risk_summary = sanitize_evidence_metadata(
            snapshot.risk_summary, field_label="risk_summary"
        )
        snapshot.cbom_document = sanitize_evidence_metadata(
            snapshot.cbom_document,
            field_label="cbom_document",
            max_depth=MAX_CBOM_DOCUMENT_DEPTH,
            max_items=MAX_CBOM_COLLECTION_ITEMS,
            max_total_nodes=MAX_CBOM_TOTAL_NODES,
        )

        savepoint = self._session.begin_nested()
        try:
            self._session.add(snapshot)
            self._session.flush()
            savepoint.commit()
        except IntegrityError as exc:
            savepoint.rollback()
            raise ConflictError(
                "CBOM snapshot conflicts with an existing snapshot version or serial for this "
                "target, or references an invalid target/job."
            ) from exc
        except Exception:
            savepoint.rollback()
            raise
        return snapshot

    def get_by_id(self, snapshot_id: UUID, *, tenant_id: str) -> CbomSnapshotModel | None:
        """Fetch a CBOM snapshot strictly scoped to tenant_id."""
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(CbomSnapshotModel).where(
            CbomSnapshotModel.id == snapshot_id,
            CbomSnapshotModel.tenant_id == scoped_tenant,
        )
        return self._session.scalars(stmt).first()

    def get_by_job_id(self, job_id: UUID, *, tenant_id: str) -> CbomSnapshotModel | None:
        """Fetch a CBOM snapshot associated with a tenant-owned discovery job."""
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(CbomSnapshotModel).where(
            CbomSnapshotModel.job_id == job_id,
            CbomSnapshotModel.tenant_id == scoped_tenant,
        )
        return self._session.scalars(stmt).first()

    def list_snapshots(
        self,
        *,
        tenant_id: str,
        target_id: UUID | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[CbomSnapshotModel]:
        """List paginated CBOM snapshots strictly scoped to tenant_id."""
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = select(CbomSnapshotModel).where(CbomSnapshotModel.tenant_id == scoped_tenant)
        if target_id is not None:
            stmt = stmt.where(CbomSnapshotModel.target_id == target_id)
        stmt = (
            stmt.order_by(CbomSnapshotModel.created_at.desc(), CbomSnapshotModel.id.asc())
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_snapshots(
        self,
        *,
        tenant_id: str,
        target_id: UUID | None = None,
    ) -> int:
        """Count CBOM snapshots strictly scoped to tenant_id."""
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(func.count())
            .select_from(CbomSnapshotModel)
            .where(CbomSnapshotModel.tenant_id == scoped_tenant)
        )
        if target_id is not None:
            stmt = stmt.where(CbomSnapshotModel.target_id == target_id)
        total = self._session.scalar(stmt)
        return int(total) if total is not None else 0

    def get_max_snapshot_version(self, *, tenant_id: str, target_id: UUID) -> int:
        """Return the highest persisted snapshot_version for a tenant-owned target (0 if none)."""
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(func.coalesce(func.max(CbomSnapshotModel.snapshot_version), 0)).where(
            CbomSnapshotModel.tenant_id == scoped_tenant,
            CbomSnapshotModel.target_id == target_id,
        )
        val = self._session.scalar(stmt)
        return int(val) if val is not None else 0


class CryptoAssetRepository:
    """Tenant-scoped repository managing persisted cryptographic assets."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_assets(self, assets: Sequence[CryptoAssetModel]) -> list[CryptoAssetModel]:
        """Validate and persist a batch of non-secret cryptographic assets."""
        persisted: list[CryptoAssetModel] = []
        for asset in assets:
            self._validate_asset_model(asset)
            self._session.add(asset)
            persisted.append(asset)
        if persisted:
            self._session.flush()
        return persisted

    def _validate_asset_model(self, asset: CryptoAssetModel) -> None:
        asset.tenant_id = validate_tenant_id(asset.tenant_id)
        try:
            CryptoAssetType(asset.asset_type)
        except ValueError as exc:
            raise ValidationDomainError(f"Unsupported asset_type '{asset.asset_type}'.") from exc
        asset.source_type = validate_identifier(
            asset.source_type, field_name="source_type", max_length=64
        )
        asset.source_location = validate_identifier(
            asset.source_location, field_name="source_location", max_length=512
        )
        asset.raw_algorithm_name = validate_identifier(
            asset.raw_algorithm_name, field_name="raw_algorithm_name", max_length=128
        )
        asset.normalized_algorithm = validate_identifier(
            asset.normalized_algorithm, field_name="normalized_algorithm", max_length=128
        )
        asset.parameter_set = validate_optional_identifier(
            asset.parameter_set, field_name="parameter_set", max_length=64
        )
        if asset.key_size_bits is not None and asset.key_size_bits < 1:
            raise ValidationDomainError("key_size_bits must be >= 1.")
        if asset.is_inferred:
            asset.inference_basis = validate_identifier(
                asset.inference_basis or "", field_name="inference_basis", max_length=256
            )
        elif asset.inference_basis is not None:
            raise ValidationDomainError("inference_basis must be None when is_inferred is False.")
        asset.evidence_metadata = sanitize_discovery_asset_evidence_metadata(
            asset.evidence_metadata, field_label="evidence_metadata"
        )

    def get_by_id(self, asset_id: UUID, *, tenant_id: str) -> CryptoAssetModel | None:
        """Fetch a single cryptographic asset strictly scoped to tenant_id."""
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(CryptoAssetModel).where(
            CryptoAssetModel.id == asset_id,
            CryptoAssetModel.tenant_id == scoped_tenant,
        )
        return self._session.scalars(stmt).first()

    def list_assets(
        self,
        *,
        tenant_id: str,
        snapshot_id: UUID | None = None,
        asset_type: CryptoAssetType | None = None,
        readiness: QuantumReadinessStatus | None = None,
        severity: RiskSeverity | None = None,
        cryptographic_mode: CryptographicMode | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[CryptoAssetModel]:
        """List paginated cryptographic assets strictly scoped to tenant_id."""
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = self._apply_asset_filters(
            select(CryptoAssetModel).where(CryptoAssetModel.tenant_id == scoped_tenant),
            snapshot_id=snapshot_id,
            asset_type=asset_type,
            readiness=readiness,
            severity=severity,
            cryptographic_mode=cryptographic_mode,
        )
        stmt = (
            stmt.order_by(CryptoAssetModel.observed_at.desc(), CryptoAssetModel.id.asc())
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_assets(
        self,
        *,
        tenant_id: str,
        snapshot_id: UUID | None = None,
        asset_type: CryptoAssetType | None = None,
        readiness: QuantumReadinessStatus | None = None,
        severity: RiskSeverity | None = None,
        cryptographic_mode: CryptographicMode | None = None,
    ) -> int:
        """Count cryptographic assets strictly scoped to tenant_id."""
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = self._apply_asset_filters(
            select(func.count())
            .select_from(CryptoAssetModel)
            .where(CryptoAssetModel.tenant_id == scoped_tenant),
            snapshot_id=snapshot_id,
            asset_type=asset_type,
            readiness=readiness,
            severity=severity,
            cryptographic_mode=cryptographic_mode,
        )
        total = self._session.scalar(stmt)
        return int(total) if total is not None else 0

    def _apply_asset_filters(
        self,
        stmt: Any,
        *,
        snapshot_id: UUID | None,
        asset_type: CryptoAssetType | None,
        readiness: QuantumReadinessStatus | None,
        severity: RiskSeverity | None,
        cryptographic_mode: CryptographicMode | None,
    ) -> Any:
        if snapshot_id is not None:
            stmt = stmt.where(CryptoAssetModel.snapshot_id == snapshot_id)
        if asset_type is not None:
            stmt = stmt.where(CryptoAssetModel.asset_type == asset_type.value)
        if readiness is not None:
            stmt = stmt.where(CryptoAssetModel.readiness == readiness.value)
        if severity is not None:
            stmt = stmt.where(CryptoAssetModel.severity == severity.value)
        if cryptographic_mode is not None:
            stmt = stmt.where(CryptoAssetModel.cryptographic_mode == cryptographic_mode.value)
        return stmt
