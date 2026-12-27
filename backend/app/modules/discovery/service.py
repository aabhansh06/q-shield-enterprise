"""Offline cryptographic discovery orchestration and CBOM persistence service."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import (
    AuthorizationError,
    ConflictError,
    NotFoundError,
    ValidationDomainError,
)
from app.core.logging import request_id_var
from app.core.sanitization import (
    validate_identifier,
    validate_optional_identifier,
    validate_tenant_id,
)
from app.domain.ports import TenantGovernancePort, TenantGovernanceSnapshot
from app.domain.types import (
    CorrelationContext,
    CryptographicMode,
    ModuleName,
    PrimitiveRole,
    QuantumReadinessStatus,
    RiskSeverity,
)
from app.modules.audit.contracts import AuditEventInput, AuditPort
from app.modules.crypto_engine.contracts import CryptoEnginePort
from app.modules.discovery.adapters import (
    CbomImportAdapter,
    DependencyManifestAdapter,
    RawObservedAsset,
    TlsConfigAdapter,
    X509CertificateAdapter,
)
from app.modules.discovery.cbom import (
    CycloneDxCbomBuilder,
    compute_risk_summary,
    validate_cyclonedx_cbom,
)
from app.modules.discovery.contracts import (
    MAX_CBOM_COLLECTION_ITEMS,
    MAX_CBOM_EXPORT_BYTES,
    CbomAssetSummary,
    CbomSnapshot,
    CbomSnapshotMetadata,
    CbomSnapshotSummary,
    CryptoAssetType,
    DiscoveredAsset,
    DiscoveredAssetCreate,
    DiscoveryJob,
    DiscoveryJobStatus,
    DiscoveryTarget,
    DiscoveryTargetCreate,
    DiscoveryTargetType,
    DiscoveryTriggerType,
)
from app.modules.discovery.models import (
    CbomSnapshotModel,
    CryptoAssetModel,
    DiscoveryJobModel,
    DiscoveryTargetModel,
)
from app.modules.discovery.normalizer import DiscoveryNormalizer
from app.modules.discovery.repository import (
    CbomSnapshotRepository,
    CryptoAssetRepository,
    DiscoveryJobRepository,
    DiscoveryTargetRepository,
)

_SNAPSHOT_ASSET_PAGE_SIZE = 200


class OfflineDiscoveryResult(BaseModel):
    """Completed offline discovery execution output with persisted job and snapshot."""

    model_config = ConfigDict(frozen=True)

    job: DiscoveryJob
    snapshot: CbomSnapshot


class DiscoveryJobResults(BaseModel):
    """Completed discovery job paired with its CBOM snapshot and paginated discovered assets."""

    model_config = ConfigDict(frozen=True)

    job: DiscoveryJob
    snapshot_id: UUID
    tenant_id: str = Field(min_length=1, max_length=128)
    target_id: UUID
    bom_format: Literal["CycloneDX"] = "CycloneDX"
    spec_version: Literal["1.6"] = "1.6"
    serial_number: str = Field(min_length=1, max_length=128)
    snapshot_version: int = Field(ge=1)
    asset_count: int = Field(ge=0)
    risk_summary: dict[str, Any] = Field(default_factory=dict)
    cbom_document: dict[str, Any] | None = None
    assets: list[DiscoveredAsset] = Field(default_factory=list)
    total_assets: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)


class DiscoveryService:
    """Offline discovery pipeline orchestrating adapters, normalizer, CBOM builder, and DB repos."""

    def __init__(
        self,
        session: Session | None = None,
        *,
        tenant_id: str | None = None,
        max_snapshot_assets: int = MAX_CBOM_COLLECTION_ITEMS,
        crypto_engine: CryptoEnginePort | None = None,
        normalizer: DiscoveryNormalizer | None = None,
        cbom_builder: CycloneDxCbomBuilder | None = None,
        x509_adapter: X509CertificateAdapter | None = None,
        tls_config_adapter: TlsConfigAdapter | None = None,
        dependency_adapter: DependencyManifestAdapter | None = None,
        cbom_import_adapter: CbomImportAdapter | None = None,
        governance_port: TenantGovernancePort | None = None,
        audit_port: AuditPort | None = None,
    ) -> None:
        if max_snapshot_assets < 1 or max_snapshot_assets > MAX_CBOM_COLLECTION_ITEMS:
            raise ValidationDomainError(
                f"max_snapshot_assets must be between 1 and {MAX_CBOM_COLLECTION_ITEMS}."
            )
        self._session = session
        self._tenant_id = validate_tenant_id(tenant_id) if tenant_id is not None else None
        self._max_snapshot_assets = max_snapshot_assets
        self._governance_port = governance_port
        self._audit_port = audit_port
        self._normalizer = (
            normalizer
            if normalizer is not None
            else DiscoveryNormalizer(crypto_engine=crypto_engine)
        )
        self._cbom_builder = cbom_builder if cbom_builder is not None else CycloneDxCbomBuilder()
        self._x509_adapter = x509_adapter if x509_adapter is not None else X509CertificateAdapter()
        self._tls_config_adapter = (
            tls_config_adapter if tls_config_adapter is not None else TlsConfigAdapter()
        )
        self._dependency_adapter = (
            dependency_adapter if dependency_adapter is not None else DependencyManifestAdapter()
        )
        self._cbom_import_adapter = (
            cbom_import_adapter if cbom_import_adapter is not None else CbomImportAdapter()
        )

    def _emit_audit_event(
        self,
        *,
        action: str,
        resource_type: str,
        resource_id: str,
        outcome: str,
        tenant_id: str,
        actor_id: str | None,
        request_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        if self._audit_port is None:
            return
        raw_req = request_id or request_id_var.get("-")
        corr_req = raw_req if raw_req and raw_req != "-" else str(uuid.uuid4())
        safe_meta = dict(metadata or {})
        safe_meta["tenant_id"] = tenant_id
        self._audit_port.record_event(
            AuditEventInput(
                source_module=ModuleName.DISCOVERY,
                action=action,
                resource_type=resource_type,
                resource_id=resource_id[:128],
                outcome=outcome,
                metadata=safe_meta,
            ),
            context=CorrelationContext(
                request_id=corr_req[:64],
                actor_id=actor_id,
                tenant_id=tenant_id,
            ),
        )

    def get_snapshot(
        self,
        snapshot_id: UUID,
        *,
        context: CorrelationContext,
    ) -> CbomSnapshotSummary | None:
        """Implement DiscoveryPort.get_snapshot scoped to the configured tenant_id."""
        del context
        if self._tenant_id is None:
            raise ValidationDomainError(
                "DiscoveryService requires tenant_id for DiscoveryPort.get_snapshot."
            )
        db = self._require_session(None)
        snapshot_repo = CbomSnapshotRepository(db)
        target_repo = DiscoveryTargetRepository(db)

        snapshot = snapshot_repo.get_by_id(snapshot_id, tenant_id=self._tenant_id)
        if snapshot is None:
            return None
        target = target_repo.get_by_id(snapshot.target_id, tenant_id=self._tenant_id)
        target_identifier = (
            target.target_identifier if target is not None else str(snapshot.target_id)
        )
        assets = self._load_snapshot_assets(
            db=db,
            tenant_id=self._tenant_id,
            snapshot_id=snapshot.id,
        )
        return CbomSnapshotSummary(
            snapshot_id=snapshot.id,
            target_identifier=target_identifier,
            created_at=snapshot.created_at,
            assets=tuple(
                CbomAssetSummary(
                    asset_id=item.id,
                    location=item.source_location,
                    algorithm_name=item.normalized_algorithm,
                    readiness=QuantumReadinessStatus(item.readiness),
                )
                for item in assets
            ),
        )

    def _require_governance(
        self, *, db: Session, tenant_id: str
    ) -> TenantGovernanceSnapshot | None:
        if self._governance_port is None:
            return None
        gov = self._governance_port.get_tenant_governance(tenant_id=tenant_id, session=db)
        if gov is not None and gov.tenant_status != "active":
            raise ConflictError(
                f"Discovery operation rejected because tenant status is '{gov.tenant_status}'."
            )
        return gov

    def register_target(
        self,
        *,
        tenant_id: str,
        target_in: DiscoveryTargetCreate,
        actor_id: str | None = None,
        session: Session | None = None,
    ) -> DiscoveryTarget:
        """Persist a tenant-scoped discovery target cleanly."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        cleaned_actor = validate_optional_identifier(
            actor_id, field_name="actor_id", max_length=128
        )
        now = datetime.now(UTC)

        repo = DiscoveryTargetRepository(db)
        gov = self._require_governance(db=db, tenant_id=scoped_tenant)
        if (
            gov is not None
            and repo.count_targets(tenant_id=scoped_tenant) >= gov.max_discovery_targets
        ):
            raise ConflictError(
                f"Tenant discovery target quota ({gov.max_discovery_targets}) reached."
            )

        model = DiscoveryTargetModel(
            tenant_id=scoped_tenant,
            name=target_in.name,
            target_type=target_in.target_type.value,
            target_identifier=target_in.target_identifier,
            is_authorized=target_in.is_authorized,
            allow_private_network=target_in.allow_private_network,
            authorized_by_actor_id=cleaned_actor if target_in.is_authorized else None,
            authorized_at=now if target_in.is_authorized else None,
            target_metadata=target_in.target_metadata,
        )
        try:
            persisted = repo.create_target(model)
            self._emit_audit_event(
                action="discovery_target_registered",
                resource_type="discovery_target",
                resource_id=str(persisted.id),
                outcome="succeeded",
                tenant_id=scoped_tenant,
                actor_id=cleaned_actor,
                metadata={"target_type": persisted.target_type},
            )
            db.commit()
            db.refresh(persisted)
        except Exception:
            db.rollback()
            raise
        return self._to_target_dto(persisted)

    def get_target(
        self,
        *,
        target_id: UUID,
        tenant_id: str,
        session: Session | None = None,
    ) -> DiscoveryTarget:
        """Fetch a single discovery target strictly scoped to tenant_id."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        row = DiscoveryTargetRepository(db).get_by_id(target_id, tenant_id=scoped_tenant)
        if row is None:
            raise NotFoundError(f"Discovery target '{target_id}' was not found.")
        return self._to_target_dto(row)

    def list_targets(
        self,
        *,
        tenant_id: str,
        target_type: DiscoveryTargetType | None = None,
        is_authorized: bool | None = None,
        limit: int = 50,
        offset: int = 0,
        session: Session | None = None,
    ) -> list[DiscoveryTarget]:
        """List paginated discovery targets strictly scoped to tenant_id."""
        db = self._require_session(session)
        rows = DiscoveryTargetRepository(db).list_targets(
            tenant_id=tenant_id,
            target_type=target_type,
            is_authorized=is_authorized,
            limit=limit,
            offset=offset,
        )
        return [self._to_target_dto(row) for row in rows]

    def count_targets(
        self,
        *,
        tenant_id: str,
        target_type: DiscoveryTargetType | None = None,
        is_authorized: bool | None = None,
        session: Session | None = None,
    ) -> int:
        """Count discovery targets strictly scoped to tenant_id."""
        db = self._require_session(session)
        return DiscoveryTargetRepository(db).count_targets(
            tenant_id=tenant_id,
            target_type=target_type,
            is_authorized=is_authorized,
        )

    def update_target(
        self,
        *,
        target_id: UUID,
        tenant_id: str,
        name: str | None = None,
        target_metadata: dict[str, Any] | None = None,
        session: Session | None = None,
    ) -> DiscoveryTarget:
        """Update mutable metadata fields on a tenant-owned discovery target."""
        db = self._require_session(session)
        repo = DiscoveryTargetRepository(db)
        try:
            updated = repo.update_target_metadata(
                target_id,
                tenant_id=tenant_id,
                name=name,
                target_metadata=target_metadata,
            )
            self._emit_audit_event(
                action="discovery_target_updated",
                resource_type="discovery_target",
                resource_id=str(updated.id),
                outcome="succeeded",
                tenant_id=tenant_id,
                actor_id=None,
                metadata={"name": updated.name},
            )
            db.commit()
            db.refresh(updated)
        except IntegrityError as exc:
            db.rollback()
            raise ConflictError(
                "Discovery target update conflicted with an existing target record."
            ) from exc
        except Exception:
            db.rollback()
            raise
        return self._to_target_dto(updated)

    def set_target_authorization(
        self,
        *,
        target_id: UUID,
        tenant_id: str,
        is_authorized: bool,
        actor_id: str,
        session: Session | None = None,
    ) -> DiscoveryTarget:
        """Update target authorization status strictly within the owning tenant."""
        db = self._require_session(session)
        repo = DiscoveryTargetRepository(db)
        try:
            updated = repo.set_authorization(
                target_id,
                tenant_id=tenant_id,
                is_authorized=is_authorized,
                actor_id=actor_id,
            )
            self._emit_audit_event(
                action="discovery_target_authorization_updated",
                resource_type="discovery_target",
                resource_id=str(updated.id),
                outcome="succeeded",
                tenant_id=tenant_id,
                actor_id=actor_id,
                metadata={"is_authorized": updated.is_authorized},
            )
            db.commit()
            db.refresh(updated)
        except IntegrityError as exc:
            db.rollback()
            raise ConflictError(
                "Discovery target authorization update conflicted with target constraints."
            ) from exc
        except Exception:
            db.rollback()
            raise
        return self._to_target_dto(updated)

    def analyze_offline(
        self,
        *,
        source_kind: DiscoveryTargetType,
        payload: Any,
        source_location: str,
        target_identifier: str | None = None,
        snapshot_version: int = 1,
        assessment_policy_id: UUID | None = None,
        observed_at: datetime | None = None,
    ) -> tuple[list[DiscoveredAssetCreate], dict[str, Any], dict[str, Any]]:
        """Run offline adapter -> normalizer -> CBOM generation without touching a DB."""
        if source_kind == DiscoveryTargetType.TLS_ENDPOINT:
            raise ValidationDomainError(
                "Live TLS endpoint probing is not supported in offline discovery mode."
            )

        clean_location = validate_identifier(
            source_location, field_name="source_location", max_length=512
        )
        clean_target_id = validate_identifier(
            target_identifier or clean_location,
            field_name="target_identifier",
            max_length=512,
        )
        observations = self._run_adapter(
            source_kind=source_kind,
            payload=payload,
            source_location=clean_location,
            observed_at=observed_at,
        )
        normalized = self._normalizer.normalize_many(
            observations,
            assessment_policy_id=assessment_policy_id,
        )
        risk_summary = compute_risk_summary(normalized)
        cbom_document = self._cbom_builder.build(
            normalized,
            target_identifier=clean_target_id,
            snapshot_version=snapshot_version,
            generated_at=observed_at,
        )
        if type(self._cbom_builder) is not CycloneDxCbomBuilder:
            cbom_document = validate_cyclonedx_cbom(cbom_document)
        return normalized, risk_summary, cbom_document

    def discover_offline(
        self,
        *,
        tenant_id: str,
        target_id: UUID,
        source_kind: DiscoveryTargetType,
        payload: Any,
        source_location: str,
        actor_id: str | None = None,
        request_id: str | None = None,
        trigger_type: DiscoveryTriggerType = DiscoveryTriggerType.MANUAL,
        assessment_policy_id: UUID | None = None,
        observed_at: datetime | None = None,
        session: Session | None = None,
    ) -> OfflineDiscoveryResult:
        """Execute offline discovery and persist job, CBOM snapshot, and assets atomically."""
        if source_kind == DiscoveryTargetType.TLS_ENDPOINT:
            raise ValidationDomainError(
                "Live TLS endpoint probing is not supported in offline discovery mode."
            )

        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        cleaned_actor = validate_optional_identifier(
            actor_id, field_name="actor_id", max_length=128
        )
        clean_request_id = validate_identifier(
            request_id or str(uuid.uuid4()),
            field_name="request_id",
            max_length=64,
        )

        target_repo = DiscoveryTargetRepository(db)
        job_repo = DiscoveryJobRepository(db)
        snapshot_repo = CbomSnapshotRepository(db)
        asset_repo = CryptoAssetRepository(db)

        try:
            self._require_governance(db=db, tenant_id=scoped_tenant)
            target = target_repo.get_by_id_for_update(target_id, tenant_id=scoped_tenant)
            if target is None:
                raise NotFoundError(f"Discovery target '{target_id}' was not found.")
            if not target.is_authorized:
                raise AuthorizationError(
                    f"Discovery target '{target_id}' is not authorized for discovery execution."
                )
            if target.target_type != source_kind.value:
                raise ValidationDomainError(
                    f"Target '{target_id}' has type '{target.target_type}', "
                    f"expected '{source_kind.value}'."
                )
            if job_repo.count_active_jobs(tenant_id=scoped_tenant, target_id=target.id) > 0:
                raise ConflictError(
                    f"Discovery target '{target_id}' already has a pending or running job."
                )
            if (
                request_id is not None
                and job_repo.count_by_request_id(
                    tenant_id=scoped_tenant,
                    target_id=target.id,
                    request_id=clean_request_id,
                )
                > 0
            ):
                raise ConflictError(
                    f"Discovery job with request_id '{clean_request_id}' has already been "
                    "submitted for this target."
                )

            next_version = (
                snapshot_repo.get_max_snapshot_version(
                    tenant_id=scoped_tenant,
                    target_id=target.id,
                )
                + 1
            )

            normalized_assets, risk_summary, cbom_document = self.analyze_offline(
                source_kind=source_kind,
                payload=payload,
                source_location=source_location,
                target_identifier=target.target_identifier,
                snapshot_version=next_version,
                assessment_policy_id=assessment_policy_id,
                observed_at=observed_at,
            )

            now = datetime.now(UTC)
            summary_counts = {
                "total_assets": len(normalized_assets),
                "observed_assets": int(risk_summary["observed_count"]),
                "inferred_assets": int(risk_summary["inferred_count"]),
            }

            job_model = DiscoveryJobModel(
                tenant_id=scoped_tenant,
                target_id=target.id,
                status=DiscoveryJobStatus.COMPLETED.value,
                trigger_type=trigger_type.value,
                requested_by_actor_id=cleaned_actor,
                request_id=clean_request_id,
                started_at=now,
                completed_at=now,
                summary_counts=summary_counts,
            )
            persisted_job = job_repo.create_job(job_model)

            snapshot_model = CbomSnapshotModel(
                tenant_id=scoped_tenant,
                target_id=target.id,
                job_id=persisted_job.id,
                bom_format="CycloneDX",
                spec_version="1.6",
                serial_number=str(cbom_document["serialNumber"]),
                snapshot_version=next_version,
                asset_count=len(normalized_assets),
                risk_summary=risk_summary,
                cbom_document=cbom_document,
                created_by_actor_id=cleaned_actor,
            )
            persisted_snapshot = snapshot_repo.create_snapshot(snapshot_model)

            asset_models = [
                self._to_asset_model(
                    item,
                    tenant_id=scoped_tenant,
                    snapshot_id=persisted_snapshot.id,
                )
                for item in normalized_assets
            ]
            persisted_assets = asset_repo.create_assets(asset_models)
            self._emit_audit_event(
                action="discovery_offline_job_completed",
                resource_type="discovery_job",
                resource_id=str(persisted_job.id),
                outcome="succeeded",
                tenant_id=scoped_tenant,
                actor_id=cleaned_actor,
                request_id=clean_request_id,
                metadata={
                    "target_id": str(target.id),
                    "snapshot_id": str(persisted_snapshot.id),
                    "asset_count": len(normalized_assets),
                },
            )

            db.commit()
            db.refresh(persisted_job)
            db.refresh(persisted_snapshot)
            for asset_row in persisted_assets:
                db.refresh(asset_row)
        except IntegrityError as exc:
            db.rollback()
            raise ConflictError(
                "Discovery job persistence conflicted with existing target or snapshot state."
            ) from exc
        except Exception:
            db.rollback()
            raise

        asset_dtos = tuple(self._to_asset_dto(row) for row in persisted_assets)
        return OfflineDiscoveryResult(
            job=self._to_job_dto(persisted_job),
            snapshot=self._to_snapshot_dto(persisted_snapshot, assets=asset_dtos),
        )

    def get_job(
        self,
        *,
        job_id: UUID,
        tenant_id: str,
        session: Session | None = None,
    ) -> DiscoveryJob:
        """Fetch a single discovery job strictly scoped to tenant_id."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        row = DiscoveryJobRepository(db).get_by_id(job_id, tenant_id=scoped_tenant)
        if row is None:
            raise NotFoundError(f"Discovery job '{job_id}' was not found.")
        return self._to_job_dto(row)

    def list_jobs(
        self,
        *,
        tenant_id: str,
        target_id: UUID | None = None,
        status: DiscoveryJobStatus | None = None,
        limit: int = 50,
        offset: int = 0,
        session: Session | None = None,
    ) -> list[DiscoveryJob]:
        """List paginated discovery jobs strictly scoped to tenant_id."""
        db = self._require_session(session)
        rows = DiscoveryJobRepository(db).list_jobs(
            tenant_id=tenant_id,
            target_id=target_id,
            status=status,
            limit=limit,
            offset=offset,
        )
        return [self._to_job_dto(row) for row in rows]

    def count_jobs(
        self,
        *,
        tenant_id: str,
        target_id: UUID | None = None,
        status: DiscoveryJobStatus | None = None,
        session: Session | None = None,
    ) -> int:
        """Count discovery jobs strictly scoped to tenant_id."""
        db = self._require_session(session)
        return DiscoveryJobRepository(db).count_jobs(
            tenant_id=tenant_id,
            target_id=target_id,
            status=status,
        )

    def get_job_results(
        self,
        *,
        job_id: UUID,
        tenant_id: str,
        asset_type: CryptoAssetType | None = None,
        readiness: QuantumReadinessStatus | None = None,
        severity: RiskSeverity | None = None,
        cryptographic_mode: CryptographicMode | None = None,
        include_cbom: bool = True,
        limit: int = 50,
        offset: int = 0,
        session: Session | None = None,
    ) -> DiscoveryJobResults:
        """Retrieve a completed discovery job's CBOM snapshot metadata and paginated assets."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        job_row = DiscoveryJobRepository(db).get_by_id(job_id, tenant_id=scoped_tenant)
        if job_row is None:
            raise NotFoundError(f"Discovery job '{job_id}' was not found.")

        job_dto = self._to_job_dto(job_row)
        if job_dto.status != DiscoveryJobStatus.COMPLETED:
            raise ConflictError(
                f"Discovery job '{job_id}' has status '{job_dto.status.value}' "
                "and does not have completed results."
            )

        snapshot_row = CbomSnapshotRepository(db).get_by_job_id(job_id, tenant_id=scoped_tenant)
        if snapshot_row is None:
            raise NotFoundError(f"CBOM snapshot for discovery job '{job_id}' was not found.")

        asset_repo = CryptoAssetRepository(db)
        asset_rows = asset_repo.list_assets(
            tenant_id=scoped_tenant,
            snapshot_id=snapshot_row.id,
            asset_type=asset_type,
            readiness=readiness,
            severity=severity,
            cryptographic_mode=cryptographic_mode,
            limit=limit,
            offset=offset,
        )
        total_assets = asset_repo.count_assets(
            tenant_id=scoped_tenant,
            snapshot_id=snapshot_row.id,
            asset_type=asset_type,
            readiness=readiness,
            severity=severity,
            cryptographic_mode=cryptographic_mode,
        )
        bom_format_value: Literal["CycloneDX"] = "CycloneDX"
        spec_version_value: Literal["1.6"] = "1.6"
        return DiscoveryJobResults(
            job=job_dto,
            snapshot_id=snapshot_row.id,
            tenant_id=snapshot_row.tenant_id,
            target_id=snapshot_row.target_id,
            bom_format=bom_format_value,
            spec_version=spec_version_value,
            serial_number=snapshot_row.serial_number,
            snapshot_version=snapshot_row.snapshot_version,
            asset_count=snapshot_row.asset_count,
            risk_summary=dict(snapshot_row.risk_summary),
            cbom_document=dict(snapshot_row.cbom_document) if include_cbom else None,
            assets=[self._to_asset_dto(row) for row in asset_rows],
            total_assets=total_assets,
            limit=limit,
            offset=offset,
        )

    def get_snapshot_detail(
        self,
        snapshot_id: UUID,
        *,
        tenant_id: str,
        session: Session | None = None,
    ) -> CbomSnapshot | None:
        """Fetch a tenant-owned CBOM snapshot along with its persisted assets."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        snapshot = CbomSnapshotRepository(db).get_by_id(snapshot_id, tenant_id=scoped_tenant)
        if snapshot is None:
            return None
        assets = self._load_snapshot_assets(
            db=db,
            tenant_id=scoped_tenant,
            snapshot_id=snapshot.id,
        )
        return self._to_snapshot_dto(
            snapshot,
            assets=tuple(self._to_asset_dto(row) for row in assets),
        )

    def list_snapshots(
        self,
        *,
        tenant_id: str,
        target_id: UUID | None = None,
        limit: int = 50,
        offset: int = 0,
        session: Session | None = None,
    ) -> list[CbomSnapshotMetadata]:
        """List paginated CBOM snapshot metadata scoped to tenant_id without loading assets."""
        db = self._require_session(session)
        rows = CbomSnapshotRepository(db).list_snapshots(
            tenant_id=tenant_id,
            target_id=target_id,
            limit=limit,
            offset=offset,
        )
        return [self._to_snapshot_metadata_dto(row) for row in rows]

    def count_snapshots(
        self,
        *,
        tenant_id: str,
        target_id: UUID | None = None,
        session: Session | None = None,
    ) -> int:
        """Count CBOM snapshots strictly scoped to tenant_id."""
        db = self._require_session(session)
        return CbomSnapshotRepository(db).count_snapshots(
            tenant_id=tenant_id,
            target_id=target_id,
        )

    def get_snapshot_metadata(
        self,
        *,
        snapshot_id: UUID,
        tenant_id: str,
        session: Session | None = None,
    ) -> CbomSnapshotMetadata:
        """Fetch metadata for one tenant-owned CBOM snapshot without loading all assets."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        snapshot = CbomSnapshotRepository(db).get_by_id(snapshot_id, tenant_id=scoped_tenant)
        if snapshot is None:
            raise NotFoundError(f"CBOM snapshot '{snapshot_id}' was not found.")
        return self._to_snapshot_metadata_dto(snapshot)

    def export_snapshot_cbom(
        self,
        *,
        snapshot_id: UUID,
        tenant_id: str,
        max_export_bytes: int = MAX_CBOM_EXPORT_BYTES,
        session: Session | None = None,
    ) -> dict[str, Any]:
        """Validate and return the exact CycloneDX 1.6 CBOM JSON document within size bounds."""
        if max_export_bytes < 1:
            raise ValidationDomainError("max_export_bytes must be >= 1.")
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        snapshot = CbomSnapshotRepository(db).get_by_id(snapshot_id, tenant_id=scoped_tenant)
        if snapshot is None:
            raise NotFoundError(f"CBOM snapshot '{snapshot_id}' was not found.")
        raw_document = dict(snapshot.cbom_document)
        try:
            raw_serialized_bytes = len(json.dumps(raw_document).encode("utf-8"))
        except (TypeError, ValueError) as exc:
            raise ValidationDomainError(
                f"CBOM snapshot '{snapshot_id}' contains invalid CBOM JSON data."
            ) from exc
        if raw_serialized_bytes > max_export_bytes:
            raise ValidationDomainError(
                f"CBOM snapshot '{snapshot_id}' exceeds maximum export size "
                f"({max_export_bytes} bytes)."
            )
        validated = validate_cyclonedx_cbom(raw_document)
        serialized_bytes = len(json.dumps(validated).encode("utf-8"))
        if serialized_bytes > max_export_bytes:
            raise ValidationDomainError(
                f"CBOM snapshot '{snapshot_id}' exceeds maximum export size "
                f"({max_export_bytes} bytes)."
            )
        return validated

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
        session: Session | None = None,
    ) -> list[DiscoveredAsset]:
        """List paginated cryptographic assets strictly scoped to tenant_id."""
        db = self._require_session(session)
        rows = CryptoAssetRepository(db).list_assets(
            tenant_id=tenant_id,
            snapshot_id=snapshot_id,
            asset_type=asset_type,
            readiness=readiness,
            severity=severity,
            cryptographic_mode=cryptographic_mode,
            limit=limit,
            offset=offset,
        )
        return [self._to_asset_dto(row) for row in rows]

    def count_assets(
        self,
        *,
        tenant_id: str,
        snapshot_id: UUID | None = None,
        asset_type: CryptoAssetType | None = None,
        readiness: QuantumReadinessStatus | None = None,
        severity: RiskSeverity | None = None,
        cryptographic_mode: CryptographicMode | None = None,
        session: Session | None = None,
    ) -> int:
        """Count cryptographic assets strictly scoped to tenant_id."""
        db = self._require_session(session)
        return CryptoAssetRepository(db).count_assets(
            tenant_id=tenant_id,
            snapshot_id=snapshot_id,
            asset_type=asset_type,
            readiness=readiness,
            severity=severity,
            cryptographic_mode=cryptographic_mode,
        )

    def get_asset(
        self,
        *,
        asset_id: UUID,
        tenant_id: str,
        session: Session | None = None,
    ) -> DiscoveredAsset:
        """Fetch a single discovered cryptographic asset strictly scoped to tenant_id."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        row = CryptoAssetRepository(db).get_by_id(asset_id, tenant_id=scoped_tenant)
        if row is None:
            raise NotFoundError(f"Cryptographic asset '{asset_id}' was not found.")
        return self._to_asset_dto(row)

    def _load_snapshot_assets(
        self,
        *,
        db: Session,
        tenant_id: str,
        snapshot_id: UUID,
    ) -> list[CryptoAssetModel]:
        asset_repo = CryptoAssetRepository(db)
        total_assets = asset_repo.count_assets(tenant_id=tenant_id, snapshot_id=snapshot_id)
        if total_assets == 0:
            return []
        if total_assets > self._max_snapshot_assets:
            raise ValidationDomainError(
                f"Snapshot '{snapshot_id}' asset count ({total_assets}) exceeds "
                f"maximum allowed limit ({self._max_snapshot_assets})."
            )
        assets: list[CryptoAssetModel] = []
        seen_ids: set[UUID] = set()
        offset = 0
        while len(assets) < total_assets:
            page = asset_repo.list_assets(
                tenant_id=tenant_id,
                snapshot_id=snapshot_id,
                limit=_SNAPSHOT_ASSET_PAGE_SIZE,
                offset=offset,
            )
            if not page:
                break
            for row in page:
                if row.id not in seen_ids:
                    seen_ids.add(row.id)
                    assets.append(row)
            if len(page) < _SNAPSHOT_ASSET_PAGE_SIZE:
                break
            offset += len(page)
        return assets

    def _require_session(self, session: Session | None) -> Session:
        resolved = session if session is not None else self._session
        if resolved is None:
            raise ValidationDomainError(
                "A database session is required for persistence operations."
            )
        return resolved

    def _run_adapter(
        self,
        *,
        source_kind: DiscoveryTargetType,
        payload: Any,
        source_location: str,
        observed_at: datetime | None,
    ) -> list[RawObservedAsset]:
        if source_kind == DiscoveryTargetType.X509_ARTIFACT:
            return self._x509_adapter.discover(
                payload,
                source_location=source_location,
                observed_at=observed_at,
            )
        if source_kind == DiscoveryTargetType.TLS_CONFIG:
            return self._tls_config_adapter.discover(
                payload,
                source_location=source_location,
                observed_at=observed_at,
            )
        if source_kind == DiscoveryTargetType.DEPENDENCY_MANIFEST:
            return self._dependency_adapter.discover(
                payload,
                source_location=source_location,
                observed_at=observed_at,
            )
        if source_kind == DiscoveryTargetType.CBOM_IMPORT:
            return self._cbom_import_adapter.discover(
                payload,
                source_location=source_location,
                observed_at=observed_at,
            )
        raise ValidationDomainError(f"Unsupported offline discovery source '{source_kind}'.")

    @staticmethod
    def _to_target_dto(model: DiscoveryTargetModel) -> DiscoveryTarget:
        return DiscoveryTarget(
            target_id=model.id,
            tenant_id=model.tenant_id,
            name=model.name,
            target_type=DiscoveryTargetType(model.target_type),
            target_identifier=model.target_identifier,
            is_authorized=model.is_authorized,
            allow_private_network=model.allow_private_network,
            authorized_by_actor_id=model.authorized_by_actor_id,
            authorized_at=model.authorized_at,
            target_metadata=dict(model.target_metadata),
            created_at=model.created_at,
            updated_at=model.updated_at,
        )

    @staticmethod
    def _to_job_dto(model: DiscoveryJobModel) -> DiscoveryJob:
        return DiscoveryJob(
            job_id=model.id,
            tenant_id=model.tenant_id,
            target_id=model.target_id,
            status=DiscoveryJobStatus(model.status),
            trigger_type=DiscoveryTriggerType(model.trigger_type),
            requested_by_actor_id=model.requested_by_actor_id,
            request_id=model.request_id,
            started_at=model.started_at,
            completed_at=model.completed_at,
            error_summary=model.error_summary,
            summary_counts=dict(model.summary_counts),
            created_at=model.created_at,
            updated_at=model.updated_at,
        )

    @staticmethod
    def _to_asset_model(
        item: DiscoveredAssetCreate,
        *,
        tenant_id: str,
        snapshot_id: UUID,
    ) -> CryptoAssetModel:
        return CryptoAssetModel(
            tenant_id=tenant_id,
            snapshot_id=snapshot_id,
            asset_type=item.asset_type.value,
            source_type=item.source_type,
            source_location=item.source_location,
            observed_at=item.observed_at,
            is_inferred=item.is_inferred,
            inference_basis=item.inference_basis,
            raw_algorithm_name=item.raw_algorithm_name,
            oid_or_iana_id=item.oid_or_iana_id,
            key_size_bits=item.key_size_bits,
            curve_name=item.curve_name,
            signature_scheme=item.signature_scheme,
            signature_oid=item.signature_oid,
            tls_version=item.tls_version,
            cipher_suite=item.cipher_suite,
            provider_name=item.provider_name,
            provider_version=item.provider_version,
            cert_subject=item.cert_subject,
            cert_issuer=item.cert_issuer,
            cert_serial_number=item.cert_serial_number,
            cert_not_before=item.cert_not_before,
            cert_not_after=item.cert_not_after,
            cert_sha256_fingerprint=item.cert_sha256_fingerprint,
            package_name=item.package_name,
            package_version=item.package_version,
            package_ecosystem=item.package_ecosystem,
            normalized_algorithm=item.normalized_algorithm,
            algorithm_family=item.algorithm_family,
            primitive_role=item.primitive_role.value,
            cryptographic_mode=item.cryptographic_mode.value,
            parameter_set=item.parameter_set,
            readiness=item.readiness.value,
            severity=item.severity.value,
            recommended_replacement=item.recommended_replacement,
            rationale=item.rationale,
            assessment_policy_id=item.assessment_policy_id,
            evidence_metadata=dict(item.evidence_metadata),
        )

    @staticmethod
    def _to_asset_dto(model: CryptoAssetModel) -> DiscoveredAsset:
        return DiscoveredAsset(
            asset_id=model.id,
            tenant_id=model.tenant_id,
            snapshot_id=model.snapshot_id,
            asset_type=CryptoAssetType(model.asset_type),
            source_type=model.source_type,
            source_location=model.source_location,
            observed_at=model.observed_at,
            is_inferred=model.is_inferred,
            inference_basis=model.inference_basis,
            raw_algorithm_name=model.raw_algorithm_name,
            oid_or_iana_id=model.oid_or_iana_id,
            key_size_bits=model.key_size_bits,
            curve_name=model.curve_name,
            signature_scheme=model.signature_scheme,
            signature_oid=model.signature_oid,
            tls_version=model.tls_version,
            cipher_suite=model.cipher_suite,
            provider_name=model.provider_name,
            provider_version=model.provider_version,
            cert_subject=model.cert_subject,
            cert_issuer=model.cert_issuer,
            cert_serial_number=model.cert_serial_number,
            cert_not_before=model.cert_not_before,
            cert_not_after=model.cert_not_after,
            cert_sha256_fingerprint=model.cert_sha256_fingerprint,
            package_name=model.package_name,
            package_version=model.package_version,
            package_ecosystem=model.package_ecosystem,
            normalized_algorithm=model.normalized_algorithm,
            algorithm_family=model.algorithm_family,
            primitive_role=PrimitiveRole(model.primitive_role),
            cryptographic_mode=CryptographicMode(model.cryptographic_mode),
            parameter_set=model.parameter_set,
            readiness=QuantumReadinessStatus(model.readiness),
            severity=RiskSeverity(model.severity),
            recommended_replacement=model.recommended_replacement,
            rationale=model.rationale,
            assessment_policy_id=model.assessment_policy_id,
            evidence_metadata=dict(model.evidence_metadata),
            created_at=model.created_at,
            updated_at=model.updated_at,
        )

    @staticmethod
    def _to_snapshot_metadata_dto(model: CbomSnapshotModel) -> CbomSnapshotMetadata:
        return CbomSnapshotMetadata(
            snapshot_id=model.id,
            tenant_id=model.tenant_id,
            target_id=model.target_id,
            job_id=model.job_id,
            bom_format="CycloneDX",
            spec_version="1.6",
            serial_number=model.serial_number,
            snapshot_version=model.snapshot_version,
            asset_count=model.asset_count,
            risk_summary=dict(model.risk_summary),
            created_by_actor_id=model.created_by_actor_id,
            created_at=model.created_at,
            updated_at=model.updated_at,
        )

    @staticmethod
    def _to_snapshot_dto(
        model: CbomSnapshotModel,
        *,
        assets: tuple[DiscoveredAsset, ...],
    ) -> CbomSnapshot:
        return CbomSnapshot(
            snapshot_id=model.id,
            tenant_id=model.tenant_id,
            target_id=model.target_id,
            job_id=model.job_id,
            bom_format="CycloneDX",
            spec_version="1.6",
            serial_number=model.serial_number,
            snapshot_version=model.snapshot_version,
            asset_count=model.asset_count,
            risk_summary=dict(model.risk_summary),
            cbom_document=dict(model.cbom_document),
            created_by_actor_id=model.created_by_actor_id,
            assets=assets,
            created_at=model.created_at,
            updated_at=model.updated_at,
        )
