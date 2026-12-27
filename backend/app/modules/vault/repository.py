"""Tenant-isolated SQLAlchemy repository for Secure File Vault keys and encrypted files."""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import ConflictError
from app.core.sanitization import (
    validate_identifier,
    validate_pagination,
    validate_tenant_id,
)
from app.modules.vault.contracts import KeyStatus, VaultFileStatus, VaultVersionStatus
from app.modules.vault.models import (
    VaultFileModel,
    VaultFileVersionModel,
    VaultKeyReferenceModel,
    VaultKeyRotationEventModel,
)


class VaultRepository:
    """Tenant-scoped persistence gateway for keys, rotations, files, and versions."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def _supports_for_update(self) -> bool:
        bind = self._session.get_bind()
        return bind.dialect.name == "postgresql"

    # --- Keys ---

    def create_key(self, row: VaultKeyReferenceModel) -> VaultKeyReferenceModel:
        validate_tenant_id(row.tenant_id)
        try:
            self._session.add(row)
            self._session.flush()
            return row
        except IntegrityError as exc:
            self._session.rollback()
            raise ConflictError("Vault key reference conflicted with existing tenant key.") from exc

    def get_active_key_by_alias(
        self, *, tenant_id: str, key_alias: str, for_update: bool = False
    ) -> VaultKeyReferenceModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_alias = validate_identifier(key_alias, field_name="key_alias", max_length=128)
        stmt = select(VaultKeyReferenceModel).where(
            VaultKeyReferenceModel.tenant_id == scoped_tenant,
            VaultKeyReferenceModel.key_alias == clean_alias,
            VaultKeyReferenceModel.is_active.is_(True),
        )
        if for_update:
            stmt = stmt.execution_options(populate_existing=True)
            if self._supports_for_update():
                stmt = stmt.with_for_update()
        return self._session.scalar(stmt)

    def get_key_by_id(
        self, *, key_id: UUID, tenant_id: str, for_update: bool = False
    ) -> VaultKeyReferenceModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(VaultKeyReferenceModel).where(
            VaultKeyReferenceModel.tenant_id == scoped_tenant,
            VaultKeyReferenceModel.id == key_id,
        )
        if for_update:
            stmt = stmt.execution_options(populate_existing=True)
            if self._supports_for_update():
                stmt = stmt.with_for_update()
        return self._session.scalar(stmt)

    def list_keys(
        self, *, tenant_id: str, limit: int = 50, offset: int = 0
    ) -> list[VaultKeyReferenceModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = (
            select(VaultKeyReferenceModel)
            .where(VaultKeyReferenceModel.tenant_id == scoped_tenant)
            .order_by(
                VaultKeyReferenceModel.key_alias.asc(), VaultKeyReferenceModel.key_version.desc()
            )
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_keys(self, *, tenant_id: str) -> int:
        scoped_tenant = validate_tenant_id(tenant_id)
        total = self._session.scalar(
            select(func.count())
            .select_from(VaultKeyReferenceModel)
            .where(VaultKeyReferenceModel.tenant_id == scoped_tenant)
        )
        return int(total or 0)

    def count_dependent_versions_by_key_ids(
        self, *, tenant_id: str, key_ids: list[UUID]
    ) -> dict[UUID, int]:
        if not key_ids:
            return {}
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(VaultFileVersionModel.key_reference_id, func.count())
            .where(
                VaultFileVersionModel.tenant_id == scoped_tenant,
                VaultFileVersionModel.key_reference_id.in_(key_ids),
                VaultFileVersionModel.status == VaultVersionStatus.COMPLETED.value,
            )
            .group_by(VaultFileVersionModel.key_reference_id)
        )
        rows = self._session.execute(stmt).all()
        return {kid: int(cnt) for kid, cnt in rows}

    def list_keys_by_alias(self, *, tenant_id: str, key_alias: str) -> list[VaultKeyReferenceModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_alias = validate_identifier(key_alias, field_name="key_alias", max_length=128)
        stmt = (
            select(VaultKeyReferenceModel)
            .where(
                VaultKeyReferenceModel.tenant_id == scoped_tenant,
                VaultKeyReferenceModel.key_alias == clean_alias,
            )
            .order_by(VaultKeyReferenceModel.key_version.asc())
        )
        return list(self._session.scalars(stmt).all())

    def list_completed_versions_by_key_ids(
        self, *, tenant_id: str, key_ids: list[UUID], limit: int = 200
    ) -> list[VaultFileVersionModel]:
        if not key_ids:
            return []
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=0)
        stmt = (
            select(VaultFileVersionModel)
            .where(
                VaultFileVersionModel.tenant_id == scoped_tenant,
                VaultFileVersionModel.key_reference_id.in_(key_ids),
                VaultFileVersionModel.status == VaultVersionStatus.COMPLETED.value,
            )
            .order_by(VaultFileVersionModel.created_at.asc())
            .limit(limit)
        )
        return list(self._session.scalars(stmt).all())

    def create_rotation_event(self, row: VaultKeyRotationEventModel) -> VaultKeyRotationEventModel:
        try:
            self._session.add(row)
            self._session.flush()
            return row
        except IntegrityError as exc:
            self._session.rollback()
            raise ConflictError(
                "Vault key rotation conflicted with an existing rotation or request_id."
            ) from exc

    def get_rotation_event_by_request_id(
        self, *, tenant_id: str, request_id: str
    ) -> VaultKeyRotationEventModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_req = validate_identifier(request_id, field_name="request_id", max_length=64)
        return self._session.scalar(
            select(VaultKeyRotationEventModel).where(
                VaultKeyRotationEventModel.tenant_id == scoped_tenant,
                VaultKeyRotationEventModel.request_id == clean_req,
            )
        )

    # --- Files & Versions ---

    def create_file(self, row: VaultFileModel) -> VaultFileModel:
        try:
            self._session.add(row)
            self._session.flush()
            return row
        except IntegrityError as exc:
            self._session.rollback()
            raise ConflictError("Vault file upload conflicted with existing request_id.") from exc

    def create_version(self, row: VaultFileVersionModel) -> VaultFileVersionModel:
        try:
            self._session.add(row)
            self._session.flush()
            return row
        except IntegrityError as exc:
            self._session.rollback()
            raise ConflictError(
                "Vault file version conflicted with an existing version or request_id."
            ) from exc

    def get_version_by_request_id(
        self, *, tenant_id: str, request_id: str
    ) -> VaultFileVersionModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_req = validate_identifier(request_id, field_name="request_id", max_length=64)
        return self._session.scalar(
            select(VaultFileVersionModel).where(
                VaultFileVersionModel.tenant_id == scoped_tenant,
                VaultFileVersionModel.request_id == clean_req,
            )
        )

    def get_file_by_id(
        self, *, file_id: UUID, tenant_id: str, for_update: bool = False
    ) -> VaultFileModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(VaultFileModel).where(
            VaultFileModel.tenant_id == scoped_tenant,
            VaultFileModel.id == file_id,
        )
        if for_update and self._supports_for_update():
            stmt = stmt.with_for_update()
        return self._session.scalar(stmt)

    def get_file_by_request_id(self, *, tenant_id: str, request_id: str) -> VaultFileModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_req = validate_identifier(request_id, field_name="request_id", max_length=64)
        return self._session.scalar(
            select(VaultFileModel).where(
                VaultFileModel.tenant_id == scoped_tenant,
                VaultFileModel.request_id == clean_req,
            )
        )

    def list_files(
        self,
        *,
        tenant_id: str,
        status: VaultFileStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[VaultFileModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = select(VaultFileModel).where(VaultFileModel.tenant_id == scoped_tenant)
        if status is not None:
            stmt = stmt.where(VaultFileModel.status == status.value)
        stmt = stmt.order_by(VaultFileModel.created_at.desc(), VaultFileModel.id.desc())
        return list(self._session.scalars(stmt.limit(limit).offset(offset)).all())

    def count_files(self, *, tenant_id: str, status: VaultFileStatus | None = None) -> int:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(func.count())
            .select_from(VaultFileModel)
            .where(VaultFileModel.tenant_id == scoped_tenant)
        )
        if status is not None:
            stmt = stmt.where(VaultFileModel.status == status.value)
        return int(self._session.scalar(stmt) or 0)

    def get_latest_versions_map(
        self, *, tenant_id: str, file_ids: list[UUID]
    ) -> dict[UUID, VaultFileVersionModel]:
        if not file_ids:
            return {}
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(VaultFileVersionModel)
            .where(
                VaultFileVersionModel.tenant_id == scoped_tenant,
                VaultFileVersionModel.file_id.in_(file_ids),
            )
            .order_by(VaultFileVersionModel.version_number.desc())
        )
        out: dict[UUID, VaultFileVersionModel] = {}
        for ver in self._session.scalars(stmt).all():
            if ver.file_id not in out:
                out[ver.file_id] = ver
        return out

    def get_version(
        self,
        *,
        tenant_id: str,
        file_id: UUID,
        version_number: int | None = None,
    ) -> VaultFileVersionModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(VaultFileVersionModel).where(
            VaultFileVersionModel.tenant_id == scoped_tenant,
            VaultFileVersionModel.file_id == file_id,
        )
        if version_number is not None:
            stmt = stmt.where(VaultFileVersionModel.version_number == version_number)
        stmt = stmt.order_by(VaultFileVersionModel.version_number.desc())
        return self._session.scalar(stmt.limit(1))

    def list_versions(
        self, *, tenant_id: str, file_id: UUID, limit: int = 50, offset: int = 0
    ) -> list[VaultFileVersionModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = (
            select(VaultFileVersionModel)
            .where(
                VaultFileVersionModel.tenant_id == scoped_tenant,
                VaultFileVersionModel.file_id == file_id,
            )
            .order_by(VaultFileVersionModel.version_number.desc())
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_versions(self, *, tenant_id: str, file_id: UUID) -> int:
        scoped_tenant = validate_tenant_id(tenant_id)
        return int(
            self._session.scalar(
                select(func.count())
                .select_from(VaultFileVersionModel)
                .where(
                    VaultFileVersionModel.tenant_id == scoped_tenant,
                    VaultFileVersionModel.file_id == file_id,
                )
            )
            or 0
        )

    def get_keys_map(
        self, *, tenant_id: str, key_ids: set[UUID]
    ) -> dict[UUID, VaultKeyReferenceModel]:
        if not key_ids:
            return {}
        scoped_tenant = validate_tenant_id(tenant_id)
        rows = self._session.scalars(
            select(VaultKeyReferenceModel).where(
                VaultKeyReferenceModel.tenant_id == scoped_tenant,
                VaultKeyReferenceModel.id.in_(key_ids),
            )
        ).all()
        return {r.id: r for r in rows}

    def list_expired_active_files(
        self, *, tenant_id: str, now: datetime, limit: int = 200
    ) -> list[VaultFileModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(VaultFileModel)
            .where(
                VaultFileModel.tenant_id == scoped_tenant,
                VaultFileModel.status == VaultFileStatus.ACTIVE.value,
                VaultFileModel.retention_expires_at.is_not(None),
                VaultFileModel.retention_expires_at <= now,
            )
            .limit(limit)
        )
        return list(self._session.scalars(stmt).all())

    def get_total_active_ciphertext_bytes(self, *, tenant_id: str) -> int:
        scoped_tenant = validate_tenant_id(tenant_id)
        total = self._session.scalar(
            select(func.coalesce(func.sum(VaultFileVersionModel.ciphertext_size_bytes), 0))
            .select_from(VaultFileVersionModel)
            .join(
                VaultFileModel,
                (VaultFileModel.tenant_id == VaultFileVersionModel.tenant_id)
                & (VaultFileModel.id == VaultFileVersionModel.file_id)
                & (VaultFileModel.current_version_number == VaultFileVersionModel.version_number),
            )
            .where(
                VaultFileModel.tenant_id == scoped_tenant,
                VaultFileModel.status == VaultFileStatus.ACTIVE.value,
            )
        )
        return int(total or 0)

    def get_posture_aggregates(self, *, tenant_id: str) -> dict[str, Any]:
        scoped_tenant = validate_tenant_id(tenant_id)
        key_rows = self._session.execute(
            select(VaultKeyReferenceModel.id, VaultKeyReferenceModel.status).where(
                VaultKeyReferenceModel.tenant_id == scoped_tenant
            )
        ).all()
        dep_counts = self.count_dependent_versions_by_key_ids(
            tenant_id=scoped_tenant, key_ids=[row.id for row in key_rows]
        )
        active_keys = sum(1 for r in key_rows if r.status == KeyStatus.ACTIVE.value)
        deprecated_keys = sum(1 for r in key_rows if r.status == KeyStatus.ROTATED.value)
        retired_keys = sum(1 for r in key_rows if r.status == KeyStatus.RETIRED.value)
        deprecated_with_deps = sum(
            1
            for r in key_rows
            if r.status == KeyStatus.ROTATED.value and dep_counts.get(r.id, 0) > 0
        )

        file_rows = self._session.execute(
            select(
                VaultFileVersionModel.protection_mode,
                func.count(VaultFileModel.id),
                func.coalesce(func.sum(VaultFileVersionModel.ciphertext_size_bytes), 0),
            )
            .select_from(VaultFileModel)
            .join(
                VaultFileVersionModel,
                (VaultFileVersionModel.tenant_id == VaultFileModel.tenant_id)
                & (VaultFileVersionModel.file_id == VaultFileModel.id)
                & (VaultFileVersionModel.version_number == VaultFileModel.current_version_number),
            )
            .where(
                VaultFileModel.tenant_id == scoped_tenant,
                VaultFileModel.status == VaultFileStatus.ACTIVE.value,
            )
            .group_by(VaultFileVersionModel.protection_mode)
        ).all()
        files_by_mode: dict[str, int] = {}
        active_files = 0
        total_ciphertext_bytes = 0
        for mode_val, cnt, byte_sum in file_rows:
            cnt_i = int(cnt or 0)
            files_by_mode[str(mode_val)] = cnt_i
            active_files += cnt_i
            total_ciphertext_bytes += int(byte_sum or 0)

        return {
            "total_keys": len(key_rows),
            "active_keys": active_keys,
            "deprecated_keys": deprecated_keys,
            "retired_keys": retired_keys,
            "deprecated_keys_with_dependents": deprecated_with_deps,
            "active_files": active_files,
            "total_ciphertext_bytes": total_ciphertext_bytes,
            "files_by_mode": files_by_mode,
        }


def build_key_summary_dict(row: VaultKeyReferenceModel, *, dep_count: int = 0) -> dict[str, Any]:
    """Helper converting key ORM model into dictionary matching Pydantic contract."""
    return {
        "key_id": row.id,
        "tenant_id": row.tenant_id,
        "key_alias": row.key_alias,
        "key_version": row.key_version,
        "is_active": row.is_active,
        "status": row.status,
        "backend_type": row.backend_type,
        "protection_mode": row.protection_mode,
        "wrap_algorithm": row.wrap_algorithm,
        "kem_algorithm": row.kem_algorithm,
        "provider_name": row.provider_name,
        "provider_version": row.provider_version,
        "external_key_uri": row.external_key_uri,
        "public_key_fingerprint_sha256": row.public_key_fingerprint_sha256,
        "dependent_version_count": dep_count,
        "created_by_actor_id": row.created_by_actor_id,
        "created_at": row.created_at,
        "retired_at": row.retired_at,
    }
