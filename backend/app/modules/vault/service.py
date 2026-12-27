"""Orchestration service for Crypto-Agile Secure File Vault lifecycle & key rotation."""

from __future__ import annotations

import hashlib
import logging
import uuid
from collections.abc import AsyncIterable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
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
from app.domain.ports import TenantGovernancePort, TenantGovernanceSnapshot
from app.domain.types import (
    CorrelationContext,
    CryptographicMode,
    ModuleName,
    QuantumReadinessStatus,
)
from app.modules.audit.contracts import AuditEventInput, AuditPort
from app.modules.crypto_engine import CryptoEnginePort, CryptoEngineService
from app.modules.vault.contracts import (
    DEFAULT_VAULT_MAX_FILE_BYTES,
    VAULT_CHUNK_SIZE_BYTES,
    CreateVaultKeyRequest,
    IntegrityCheckStatus,
    KeyBackendType,
    KeyManagementPort,
    KeyStatus,
    RotateVaultKeyRequest,
    VaultCryptoCapabilities,
    VaultDecryptedDownload,
    VaultFileStatus,
    VaultFileSummary,
    VaultFileUploadMetadata,
    VaultFileVersionSummary,
    VaultIntegrityVerificationResult,
    VaultKeyReferenceSummary,
    VaultKeyRotationSummary,
    VaultPolicyRequirement,
    VaultPostureSummary,
    VaultRewrapResult,
    VaultStoragePort,
    VaultVersionStatus,
)
from app.modules.vault.crypto import (
    ChunkStreamEncryptor,
    EncryptedStreamMetadata,
    build_wrap_aad,
    enforce_policy_and_classify,
    generate_dek,
    generate_nonce_prefix,
    stream_decrypt_and_verify_chunks,
    stream_encrypt_chunks,
)
from app.modules.vault.models import (
    VaultFileModel,
    VaultFileVersionModel,
    VaultKeyReferenceModel,
    VaultKeyRotationEventModel,
)
from app.modules.vault.repository import VaultRepository, build_key_summary_dict

logger = logging.getLogger(__name__)


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _mode_rank(mode: CryptographicMode) -> int:
    if mode == CryptographicMode.POST_QUANTUM:
        return 3
    if mode == CryptographicMode.HYBRID:
        return 2
    if mode == CryptographicMode.CLASSICAL:
        return 1
    return 0


def _bounded_child_request_id(base: str, suffix: str) -> str:
    """Derive a child request_id strictly <= 64 chars (PostgreSQL VARCHAR(64) safe)."""
    candidate = f"{base}{suffix}"
    if len(candidate) <= 64:
        return candidate
    digest = hashlib.sha256(candidate.encode("utf-8")).hexdigest()[:12]
    prefix_len = max(1, 64 - len(suffix) - 13)
    return f"{base[:prefix_len]}-{digest}{suffix}"


@dataclass(slots=True)
class _PreparedUpload:
    db: Session
    repo: VaultRepository
    scoped_tenant: str
    clean_actor: str | None
    req_id: str
    metadata: VaultFileUploadMetadata
    active_key: VaultKeyReferenceModel
    existing_file: VaultFileModel | None
    target_file_id: UUID
    next_version_num: int
    version_id: UUID
    staging_key: str
    final_key: str
    dek: bytes
    nonce_prefix: bytes
    wrapped_info: dict[str, Any]
    effective_mode: CryptographicMode
    readiness: QuantumReadinessStatus
    caps: VaultCryptoCapabilities
    effective_policy: VaultPolicyRequirement
    effective_max_file_bytes: int
    storage_quota_bytes: int | None
    used_storage_bytes: int


def _policy_req_rank(req: VaultPolicyRequirement) -> int:
    if req == VaultPolicyRequirement.PQC_REQUIRED:
        return 3
    if req == VaultPolicyRequirement.HYBRID_REQUIRED:
        return 2
    return 1


class VaultService:
    """Tenant-isolated crypto-agile file encryption, KMS lifecycle, and integrity service."""

    def __init__(
        self,
        *,
        kms: KeyManagementPort,
        storage: VaultStoragePort,
        session: Session | None = None,
        crypto_engine: CryptoEnginePort | None = None,
        audit_port: AuditPort | None = None,
        governance_port: TenantGovernancePort | None = None,
        max_file_bytes: int = DEFAULT_VAULT_MAX_FILE_BYTES,
    ) -> None:
        self._kms = kms
        self._storage = storage
        self._session = session
        self._crypto_engine = crypto_engine if crypto_engine is not None else CryptoEngineService()
        self._audit_port = audit_port
        self._governance_port = governance_port
        self._max_file_bytes = max_file_bytes

    def _require_governance(
        self, *, db: Session, tenant_id: str
    ) -> TenantGovernanceSnapshot | None:
        if self._governance_port is None:
            return None
        gov = self._governance_port.get_tenant_governance(tenant_id=tenant_id, session=db)
        if gov is not None and gov.tenant_status != "active":
            raise ConflictError(
                f"Vault operation rejected because tenant status is '{gov.tenant_status}'."
            )
        return gov

    def _require_session(self, session: Session | None) -> Session:
        resolved = session if session is not None else self._session
        if resolved is None:
            raise ValidationDomainError("VaultService requires an active SQLAlchemy Session.")
        return resolved

    def _resolve_req_id(self, explicit: str | None) -> str:
        raw_ctx = request_id_var.get("-")
        candidate = explicit or (raw_ctx if raw_ctx != "-" else str(uuid.uuid4()))
        return validate_identifier(candidate, field_name="request_id", max_length=64)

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
                    "source_module": ModuleName.VAULT.value,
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
                    source_module=ModuleName.VAULT,
                    action=action,
                    resource_type=resource_type,
                    resource_id=resource_id[:128],
                    outcome=outcome,
                    metadata=safe_meta,
                ),
                context=CorrelationContext(request_id=request_id, actor_id=actor_id),
            )

    def get_capabilities(self) -> VaultCryptoCapabilities:
        """Probe runtime AES-GCM, HKDF, X25519, and ML-KEM-768 capabilities."""
        return self._kms.get_capabilities()

    # ------------------------------------------------------------------
    # Key Management Lifecycle & Rotation
    # ------------------------------------------------------------------

    def create_key(
        self,
        *,
        tenant_id: str,
        request: CreateVaultKeyRequest,
        actor_id: str | None = None,
        session: Session | None = None,
    ) -> VaultKeyReferenceSummary:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_optional_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_req_id(request.request_id)
        repo = VaultRepository(db)

        if (
            repo.get_active_key_by_alias(
                tenant_id=scoped_tenant, key_alias=request.key_alias, for_update=True
            )
            is not None
        ):
            raise ConflictError(
                f"Active Vault key alias '{request.key_alias}' already exists for tenant."
            )

        caps = self._kms.get_capabilities()
        gov = self._require_governance(db=db, tenant_id=scoped_tenant)
        if gov is not None and gov.vault_policy_requirement is not None:
            gov_req = VaultPolicyRequirement(gov.vault_policy_requirement)
            if _mode_rank(request.protection_mode) < _policy_req_rank(gov_req):
                raise ValidationDomainError(
                    f"Active enterprise security policy requires '{gov_req.value}'; "
                    f"cannot create Vault key with mode '{request.protection_mode.value}'."
                )
        policy_for_key = (
            VaultPolicyRequirement.PQC_REQUIRED
            if request.protection_mode == CryptographicMode.POST_QUANTUM
            else VaultPolicyRequirement.HYBRID_REQUIRED
            if request.protection_mode == CryptographicMode.HYBRID
            else VaultPolicyRequirement.CLASSICAL_ALLOWED
        )
        enforce_policy_and_classify(
            policy_requirement=policy_for_key,
            key_mode=request.protection_mode,
            kem_algorithm=request.kem_algorithm,
            capabilities=caps,
            crypto_engine=self._crypto_engine,
        )

        key_id = uuid.uuid4()
        generated = self._kms.generate_key_material(
            tenant_id=scoped_tenant,
            key_id=key_id,
            key_version=1,
            backend_type=request.backend_type,
            protection_mode=request.protection_mode,
            kem_algorithm=request.kem_algorithm,
        )

        row = VaultKeyReferenceModel(
            id=key_id,
            tenant_id=scoped_tenant,
            key_alias=request.key_alias,
            key_version=1,
            is_active=True,
            status=KeyStatus.ACTIVE.value,
            backend_type=request.backend_type.value,
            protection_mode=request.protection_mode.value,
            wrap_algorithm=str(generated["wrap_algorithm"]),
            kem_algorithm=generated.get("kem_algorithm"),
            provider_name=str(generated["provider_name"]),
            provider_version=str(generated["provider_version"]),
            external_key_uri=request.external_key_uri,
            public_key_fingerprint_sha256=generated.get("public_key_fingerprint_sha256"),
            public_key_material_b64=generated.get("public_key_material_b64"),
            protected_kem_priv_b64=generated.get("protected_kem_priv_b64"),
            request_id=req_id,
            created_by_actor_id=clean_actor,
        )
        try:
            persisted = repo.create_key(row)
            self._emit_audit_event(
                action="vault_key_created",
                resource_type="vault_key_reference",
                resource_id=str(persisted.id),
                outcome="success",
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                request_id=req_id,
                metadata={
                    "key_alias": persisted.key_alias,
                    "key_version": persisted.key_version,
                    "backend_type": persisted.backend_type,
                    "protection_mode": persisted.protection_mode,
                    "kem_algorithm": persisted.kem_algorithm,
                },
            )
            db.commit()
            db.refresh(persisted)
        except IntegrityError as exc:
            db.rollback()
            raise ConflictError("Vault key creation conflicted with existing key alias.") from exc
        except Exception:
            db.rollback()
            raise
        return self._to_key_summary(persisted, dep_count=0)

    def list_keys(
        self,
        *,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
        session: Session | None = None,
    ) -> tuple[list[VaultKeyReferenceSummary], int]:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        repo = VaultRepository(db)
        rows = repo.list_keys(tenant_id=scoped_tenant, limit=limit, offset=offset)
        total = repo.count_keys(tenant_id=scoped_tenant)
        dep_counts = repo.count_dependent_versions_by_key_ids(
            tenant_id=scoped_tenant, key_ids=[r.id for r in rows]
        )
        return [self._to_key_summary(r, dep_count=dep_counts.get(r.id, 0)) for r in rows], total

    def rotate_key(
        self,
        *,
        tenant_id: str,
        key_alias: str,
        request: RotateVaultKeyRequest,
        actor_id: str | None = None,
        session: Session | None = None,
    ) -> VaultKeyRotationSummary:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_alias = validate_identifier(key_alias, field_name="key_alias", max_length=128)
        clean_actor = validate_optional_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_req_id(request.request_id)
        repo = VaultRepository(db)

        if (
            request.request_id is not None
            and repo.get_rotation_event_by_request_id(tenant_id=scoped_tenant, request_id=req_id)
            is not None
        ):
            raise ConflictError(f"Vault key rotation with request_id '{req_id}' already exists.")

        current = repo.get_active_key_by_alias(
            tenant_id=scoped_tenant, key_alias=clean_alias, for_update=True
        )
        if current is None:
            raise NotFoundError(f"Active Vault key alias '{clean_alias}' was not found.")

        prev_mode = CryptographicMode(current.protection_mode)
        target_mode = request.protection_mode if request.protection_mode is not None else prev_mode
        if _mode_rank(target_mode) < _mode_rank(prev_mode):
            raise ValidationDomainError(
                f"Silent cryptographic downgrade from '{prev_mode.value}' to "
                f"'{target_mode.value}' is forbidden during key rotation."
            )

        caps = self._kms.get_capabilities()
        target_kem = request.kem_algorithm or current.kem_algorithm
        policy_for_key = (
            VaultPolicyRequirement.PQC_REQUIRED
            if target_mode == CryptographicMode.POST_QUANTUM
            else VaultPolicyRequirement.HYBRID_REQUIRED
            if target_mode == CryptographicMode.HYBRID
            else VaultPolicyRequirement.CLASSICAL_ALLOWED
        )
        new_mode, new_readiness = enforce_policy_and_classify(
            policy_requirement=policy_for_key,
            key_mode=target_mode,
            kem_algorithm=target_kem,
            capabilities=caps,
            crypto_engine=self._crypto_engine,
        )

        new_key_id = uuid.uuid4()
        new_version = current.key_version + 1
        backend_enum = KeyBackendType(current.backend_type)
        generated = self._kms.generate_key_material(
            tenant_id=scoped_tenant,
            key_id=new_key_id,
            key_version=new_version,
            backend_type=backend_enum,
            protection_mode=new_mode,
            kem_algorithm=target_kem,
        )

        new_key = VaultKeyReferenceModel(
            id=new_key_id,
            tenant_id=scoped_tenant,
            key_alias=clean_alias,
            key_version=new_version,
            is_active=True,
            status=KeyStatus.ACTIVE.value,
            backend_type=current.backend_type,
            protection_mode=new_mode.value,
            wrap_algorithm=str(generated["wrap_algorithm"]),
            kem_algorithm=generated.get("kem_algorithm"),
            provider_name=str(generated["provider_name"]),
            provider_version=str(generated["provider_version"]),
            external_key_uri=current.external_key_uri,
            public_key_fingerprint_sha256=generated.get("public_key_fingerprint_sha256"),
            public_key_material_b64=generated.get("public_key_material_b64"),
            protected_kem_priv_b64=generated.get("protected_kem_priv_b64"),
            request_id=_bounded_child_request_id(req_id, "-new"),
            created_by_actor_id=clean_actor,
        )
        rewrap_pairs: list[tuple[str, str]] = []
        try:
            # Deactivate old active key BEFORE inserting new active key inside the same transaction.
            current.is_active = False
            current.status = KeyStatus.ROTATED.value
            db.flush()

            repo.create_key(new_key)
            rewrapped = 0
            if request.rewrap_existing_versions:
                prior_keys = {
                    k.id: k
                    for k in repo.list_keys_by_alias(tenant_id=scoped_tenant, key_alias=clean_alias)
                    if k.id != new_key.id and k.status != KeyStatus.RETIRED.value
                }
                prior_summaries = {
                    kid: self._to_key_summary(k_row, dep_count=0)
                    for kid, k_row in prior_keys.items()
                }
                new_summary = self._to_key_summary(new_key, dep_count=0)
                while prior_keys:
                    batch = repo.list_completed_versions_by_key_ids(
                        tenant_id=scoped_tenant,
                        key_ids=list(prior_keys.keys()),
                        limit=200,
                    )
                    if not batch:
                        break
                    for ver in batch:
                        old_k = prior_keys[ver.key_reference_id]
                        old_sum = prior_summaries[ver.key_reference_id]
                        old_obj, new_obj = self._rewrap_single_version_in_tx(
                            tenant_id=scoped_tenant,
                            ver=ver,
                            old_key_model=old_k,
                            old_key_summary=old_sum,
                            new_key_model=new_key,
                            new_key_summary=new_summary,
                            new_readiness=new_readiness,
                        )
                        rewrap_pairs.append((old_obj, new_obj))
                        rewrapped += 1
                    db.flush()

            rot_event = repo.create_rotation_event(
                VaultKeyRotationEventModel(
                    id=uuid.uuid4(),
                    tenant_id=scoped_tenant,
                    key_alias=clean_alias,
                    from_key_id=current.id,
                    to_key_id=new_key.id,
                    from_version=current.key_version,
                    to_version=new_key.key_version,
                    rewrapped_versions_count=rewrapped,
                    request_id=req_id,
                    created_by_actor_id=clean_actor,
                )
            )
            self._emit_audit_event(
                action="vault_key_rotated",
                resource_type="vault_key_reference",
                resource_id=str(new_key.id),
                outcome="success",
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                request_id=req_id,
                metadata={
                    "key_alias": clean_alias,
                    "from_version": current.key_version,
                    "to_version": new_key.key_version,
                    "rewrapped_versions_count": rewrapped,
                },
            )
            db.commit()
            db.refresh(new_key)
            db.refresh(rot_event)
        except Exception:
            db.rollback()
            for _, new_obj in rewrap_pairs:
                try:
                    self._storage.delete_object(object_key=new_obj)
                except Exception:
                    logger.warning(
                        "Failed removing rolled-back rewrap object after rotation error."
                    )
            raise

        # Delete superseded ciphertext objects ONLY after DB transaction committed safely.
        for old_obj, _ in rewrap_pairs:
            try:
                self._storage.delete_object(object_key=old_obj)
            except Exception:
                logger.warning(
                    "Failed removing superseded ciphertext object after rotation commit."
                )

        return VaultKeyRotationSummary(
            rotation_id=rot_event.id,
            tenant_id=scoped_tenant,
            key_alias=clean_alias,
            from_key_id=current.id,
            to_key_id=new_key.id,
            from_version=rot_event.from_version,
            to_version=rot_event.to_version,
            rewrapped_versions_count=rot_event.rewrapped_versions_count,
            new_key=self._to_key_summary(new_key, dep_count=rewrapped),
            rotated_at=rot_event.created_at,
        )

    def retire_key(
        self,
        *,
        tenant_id: str,
        key_id: UUID,
        actor_id: str | None = None,
        request_id: str | None = None,
        session: Session | None = None,
    ) -> VaultKeyReferenceSummary:
        """Retire a key ONLY if zero non-deleted encrypted versions depend on it."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_optional_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_req_id(request_id)
        repo = VaultRepository(db)

        key_row = repo.get_key_by_id(key_id=key_id, tenant_id=scoped_tenant, for_update=True)
        if key_row is None:
            raise NotFoundError(f"Vault key '{key_id}' was not found.")

        deps = repo.count_dependent_versions_by_key_ids(
            tenant_id=scoped_tenant, key_ids=[key_row.id]
        ).get(key_row.id, 0)
        if deps > 0:
            raise ConflictError(
                f"Cannot retire/delete key '{key_row.key_alias}' v{key_row.key_version}: "
                f"{deps} encrypted file version(s) still depend on it."
            )

        now = datetime.now(UTC)
        key_row.is_active = False
        key_row.status = KeyStatus.RETIRED.value
        key_row.retired_at = now
        self._emit_audit_event(
            action="vault_key_retired",
            resource_type="vault_key_reference",
            resource_id=str(key_row.id),
            outcome="success",
            tenant_id=scoped_tenant,
            actor_id=clean_actor,
            request_id=req_id,
            metadata={"key_alias": key_row.key_alias, "key_version": key_row.key_version},
        )
        db.commit()
        db.refresh(key_row)
        return self._to_key_summary(key_row, dep_count=0)

    # ------------------------------------------------------------------
    # Upload, Versioning, Retrieval, Verification, Rewrap & Deletion
    # ------------------------------------------------------------------

    def _prepare_upload(
        self,
        *,
        db: Session,
        tenant_id: str,
        metadata: VaultFileUploadMetadata,
        file_id: UUID | None,
        actor_id: str | None,
    ) -> _PreparedUpload:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_optional_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_req_id(metadata.request_id)
        repo = VaultRepository(db)

        if metadata.request_id is not None and (
            repo.get_version_by_request_id(tenant_id=scoped_tenant, request_id=req_id) is not None
            or (
                file_id is None
                and repo.get_file_by_request_id(tenant_id=scoped_tenant, request_id=req_id)
                is not None
            )
        ):
            raise ConflictError(f"Vault upload with request_id '{req_id}' already exists.")

        # Canonical lock order: vault_files first, then vault_key_references.
        existing_file: VaultFileModel | None = None
        if file_id is not None:
            existing_file = repo.get_file_by_id(
                file_id=file_id, tenant_id=scoped_tenant, for_update=True
            )
            if existing_file is None:
                raise NotFoundError(f"Vault file '{file_id}' was not found.")
            if existing_file.status != VaultFileStatus.ACTIVE.value:
                raise ConflictError("Cannot upload a new version to a deleted or expired file.")
            target_file_id = existing_file.id
            next_version_num = existing_file.current_version_number + 1
        else:
            target_file_id = uuid.uuid4()
            next_version_num = 1

        active_key = repo.get_active_key_by_alias(
            tenant_id=scoped_tenant, key_alias=metadata.key_alias, for_update=True
        )
        if (
            active_key is None
            or active_key.status != KeyStatus.ACTIVE.value
            or not active_key.is_active
        ):
            raise NotFoundError(
                f"Active Vault key alias '{metadata.key_alias}' was not found for tenant."
            )

        caps = self._kms.get_capabilities()
        gov = self._require_governance(db=db, tenant_id=scoped_tenant)
        effective_policy = metadata.policy_requirement
        effective_max_file_bytes = self._max_file_bytes
        storage_quota_bytes: int | None = None
        used_storage_bytes = 0
        if gov is not None:
            if gov.vault_policy_requirement is not None:
                gov_req = VaultPolicyRequirement(gov.vault_policy_requirement)
                if _policy_req_rank(gov_req) > _policy_req_rank(effective_policy):
                    effective_policy = gov_req
            if (
                gov.vault_max_retention_days is not None
                and metadata.retention_days is not None
                and metadata.retention_days > gov.vault_max_retention_days
            ):
                raise ValidationDomainError(
                    f"retention_days ({metadata.retention_days}) exceeds enterprise policy limit "
                    f"({gov.vault_max_retention_days} days)."
                )
            if gov.vault_max_file_bytes is not None:
                effective_max_file_bytes = min(self._max_file_bytes, gov.vault_max_file_bytes)
            storage_quota_bytes = gov.max_vault_storage_bytes
            used_storage_bytes = repo.get_total_active_ciphertext_bytes(tenant_id=scoped_tenant)
            if used_storage_bytes >= storage_quota_bytes:
                raise ConflictError("Tenant Vault storage quota reached; upload rejected.")

        key_mode = CryptographicMode(active_key.protection_mode)
        effective_mode, readiness = enforce_policy_and_classify(
            policy_requirement=effective_policy,
            key_mode=key_mode,
            kem_algorithm=active_key.kem_algorithm,
            capabilities=caps,
            crypto_engine=self._crypto_engine,
        )

        version_id = uuid.uuid4()
        tenant_bucket = hashlib.sha256(scoped_tenant.encode("utf-8")).hexdigest()[:16]
        staging_key = f"staging/{version_id}.part"
        final_key = f"blobs/{tenant_bucket}/{target_file_id}/{version_id}.enc"

        dek = generate_dek()
        nonce_prefix = generate_nonce_prefix()
        key_summary = self._to_key_summary(active_key, dep_count=0)
        wrap_aad = build_wrap_aad(
            tenant_id=scoped_tenant,
            key_id=active_key.id,
            key_version=active_key.key_version,
            file_id=target_file_id,
            version_number=next_version_num,
        )
        wrapped_info = self._kms.wrap_dek(
            tenant_id=scoped_tenant,
            key_ref=key_summary,
            dek=dek,
            aad=wrap_aad,
            public_key_b64=active_key.public_key_material_b64,
        )
        return _PreparedUpload(
            db=db,
            repo=repo,
            scoped_tenant=scoped_tenant,
            clean_actor=clean_actor,
            req_id=req_id,
            metadata=metadata,
            active_key=active_key,
            existing_file=existing_file,
            target_file_id=target_file_id,
            next_version_num=next_version_num,
            version_id=version_id,
            staging_key=staging_key,
            final_key=final_key,
            dek=dek,
            nonce_prefix=nonce_prefix,
            wrapped_info=wrapped_info,
            effective_mode=effective_mode,
            readiness=readiness,
            caps=caps,
            effective_policy=effective_policy,
            effective_max_file_bytes=effective_max_file_bytes,
            storage_quota_bytes=storage_quota_bytes,
            used_storage_bytes=used_storage_bytes,
        )

    def _commit_upload(
        self,
        *,
        ctx: _PreparedUpload,
        enc_meta: EncryptedStreamMetadata,
    ) -> VaultFileSummary:
        db = ctx.db
        repo = ctx.repo
        promoted = False
        try:
            # Re-verify key state inside persistence transaction to block retire-vs-upload race.
            locked_key = repo.get_key_by_id(
                key_id=ctx.active_key.id, tenant_id=ctx.scoped_tenant, for_update=True
            )
            if (
                locked_key is None
                or locked_key.status != KeyStatus.ACTIVE.value
                or not locked_key.is_active
            ):
                raise ConflictError(
                    f"Vault key '{ctx.active_key.key_alias}' is retired or inactive; "
                    "upload aborted."
                )

            now = datetime.now(UTC)
            ret_exp = (
                now + timedelta(days=ctx.metadata.retention_days)
                if ctx.metadata.retention_days is not None
                else None
            )

            if ctx.existing_file is None:
                file_row = VaultFileModel(
                    id=ctx.target_file_id,
                    tenant_id=ctx.scoped_tenant,
                    filename=ctx.metadata.filename,
                    content_type=ctx.metadata.content_type,
                    status=VaultFileStatus.ACTIVE.value,
                    current_version_number=ctx.next_version_num,
                    retention_expires_at=ret_exp,
                    request_id=ctx.req_id,
                    created_by_actor_id=ctx.clean_actor,
                )
                repo.create_file(file_row)
            else:
                file_row = ctx.existing_file
                file_row.filename = ctx.metadata.filename
                file_row.content_type = ctx.metadata.content_type
                file_row.current_version_number = ctx.next_version_num
                if ret_exp is not None:
                    file_row.retention_expires_at = ret_exp

            evidence = {
                "aead_algorithm": "AES-256-GCM",
                "aead_key_bits": 256,
                "aead_nonce_bits": 96,
                "key_wrapping_algorithm": locked_key.wrap_algorithm,
                "kem_algorithm": locked_key.kem_algorithm,
                "kdf_algorithm": ctx.wrapped_info["kdf_algorithm"],
                "key_alias": locked_key.key_alias,
                "key_version": locked_key.key_version,
                "kek_backend": locked_key.backend_type,
                "aad_bound_fields": [
                    "tenant_id",
                    "file_id",
                    "version_number",
                    "chunk_index",
                    "is_final",
                ],
                "runtime_ml_kem_768_supported": ctx.caps.ml_kem_768_supported,
            }

            if (
                ctx.storage_quota_bytes is not None
                and ctx.used_storage_bytes + enc_meta.ciphertext_size_bytes
                > ctx.storage_quota_bytes
            ):
                raise ConflictError("Encrypted file exceeds remaining tenant Vault storage quota.")

            ver_row = VaultFileVersionModel(
                id=ctx.version_id,
                tenant_id=ctx.scoped_tenant,
                file_id=ctx.target_file_id,
                version_number=ctx.next_version_num,
                status=VaultVersionStatus.COMPLETED.value,
                storage_object_key=ctx.final_key,
                plaintext_size_bytes=enc_meta.plaintext_size_bytes,
                ciphertext_size_bytes=enc_meta.ciphertext_size_bytes,
                plaintext_sha256=enc_meta.plaintext_sha256,
                ciphertext_sha256=enc_meta.ciphertext_sha256,
                chunk_size_bytes=enc_meta.chunk_size_bytes,
                chunk_count=enc_meta.chunk_count,
                aead_algorithm="AES-256-GCM",
                data_nonce_prefix=ctx.nonce_prefix,
                key_reference_id=locked_key.id,
                wrap_algorithm=locked_key.wrap_algorithm,
                kem_algorithm=locked_key.kem_algorithm,
                wrapped_dek_b64=str(ctx.wrapped_info["wrapped_dek_b64"]),
                kem_ciphertext_b64=ctx.wrapped_info.get("kem_ciphertext_b64"),
                kdf_algorithm=str(ctx.wrapped_info["kdf_algorithm"]),
                kdf_salt_b64=str(ctx.wrapped_info["kdf_salt_b64"]),
                protection_mode=ctx.effective_mode.value,
                quantum_readiness=ctx.readiness.value,
                policy_requirement=ctx.effective_policy.value,
                crypto_provider_name=locked_key.provider_name,
                crypto_provider_version=locked_key.provider_version,
                evidence_metadata=evidence,
                request_id=ctx.req_id,
                created_by_actor_id=ctx.clean_actor,
            )
            repo.create_version(ver_row)
            self._storage.promote_staged(staging_key=ctx.staging_key, final_key=ctx.final_key)
            promoted = True

            self._emit_audit_event(
                action="vault_file_encrypted_uploaded",
                resource_type="vault_file",
                resource_id=str(file_row.id),
                outcome="success",
                tenant_id=ctx.scoped_tenant,
                actor_id=ctx.clean_actor,
                request_id=ctx.req_id,
                metadata={
                    "version_id": str(ver_row.id),
                    "version_number": ver_row.version_number,
                    "plaintext_size_bytes": ver_row.plaintext_size_bytes,
                    "protection_mode": ver_row.protection_mode,
                    "quantum_readiness": ver_row.quantum_readiness,
                    "key_alias": locked_key.key_alias,
                    "key_version": locked_key.key_version,
                },
            )
            db.commit()
            db.refresh(file_row)
            db.refresh(ver_row)
        except Exception:
            db.rollback()
            try:
                self._storage.abort_staged(staging_key=ctx.staging_key)
            except Exception:
                logger.warning("Failed to clean staged blob after upload rollback.")
            if promoted:
                try:
                    self._storage.delete_object(object_key=ctx.final_key)
                except Exception:
                    logger.warning(
                        "Failed to remove promoted ciphertext blob after upload rollback."
                    )
            raise

        return self._to_file_summary(file_row, active_ver=ver_row, key_row=locked_key)

    def upload_file(
        self,
        *,
        tenant_id: str,
        metadata: VaultFileUploadMetadata,
        plaintext_stream: Iterable[bytes],
        file_id: UUID | None = None,
        actor_id: str | None = None,
        session: Session | None = None,
    ) -> VaultFileSummary:
        """Stream-encrypt a new file or new version under the active tenant KEK."""
        db = self._require_session(session)
        ctx = self._prepare_upload(
            db=db,
            tenant_id=tenant_id,
            metadata=metadata,
            file_id=file_id,
            actor_id=actor_id,
        )
        cipher_iter, enc_meta_holder = stream_encrypt_chunks(
            plaintext_stream=plaintext_stream,
            dek=ctx.dek,
            nonce_prefix=ctx.nonce_prefix,
            tenant_id=ctx.scoped_tenant,
            file_id=ctx.target_file_id,
            version_number=ctx.next_version_num,
            protection_mode=ctx.effective_mode,
            key_reference_id=ctx.active_key.id,
            max_plaintext_bytes=ctx.effective_max_file_bytes,
            chunk_size=VAULT_CHUNK_SIZE_BYTES,
        )
        try:
            self._storage.write_staged_chunks(staging_key=ctx.staging_key, chunks=cipher_iter)
            enc_meta: EncryptedStreamMetadata = enc_meta_holder["metadata"]
        except Exception:
            db.rollback()
            try:
                self._storage.abort_staged(staging_key=ctx.staging_key)
            except Exception:
                logger.warning("Failed to clean staged blob after upload stream failure.")
            raise
        return self._commit_upload(ctx=ctx, enc_meta=enc_meta)

    async def upload_file_stream(
        self,
        *,
        tenant_id: str,
        metadata: VaultFileUploadMetadata,
        plaintext_stream: AsyncIterable[bytes],
        file_id: UUID | None = None,
        actor_id: str | None = None,
        session: Session | None = None,
    ) -> VaultFileSummary:
        """Incrementally encrypt an async HTTP byte stream keeping <= 64 KiB plaintext in RAM."""
        db = self._require_session(session)
        ctx = self._prepare_upload(
            db=db,
            tenant_id=tenant_id,
            metadata=metadata,
            file_id=file_id,
            actor_id=actor_id,
        )
        encryptor = ChunkStreamEncryptor(
            dek=ctx.dek,
            nonce_prefix=ctx.nonce_prefix,
            tenant_id=ctx.scoped_tenant,
            file_id=ctx.target_file_id,
            version_number=ctx.next_version_num,
            protection_mode=ctx.effective_mode,
            key_reference_id=ctx.active_key.id,
            max_plaintext_bytes=ctx.effective_max_file_bytes,
            chunk_size=VAULT_CHUNK_SIZE_BYTES,
        )
        try:
            with self._storage.open_staged_writer(staging_key=ctx.staging_key) as writer:
                async for raw_piece in plaintext_stream:
                    for frame in encryptor.feed(raw_piece):
                        writer.write(frame)
                final_frame, enc_meta = encryptor.finalize()
                writer.write(final_frame)
        except Exception:
            db.rollback()
            try:
                self._storage.abort_staged(staging_key=ctx.staging_key)
            except Exception:
                logger.warning("Failed to clean staged blob after async upload failure.")
            raise
        return self._commit_upload(ctx=ctx, enc_meta=enc_meta)

    def list_files(
        self,
        *,
        tenant_id: str,
        status: VaultFileStatus | None = VaultFileStatus.ACTIVE,
        limit: int = 50,
        offset: int = 0,
        session: Session | None = None,
    ) -> tuple[list[VaultFileSummary], int]:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        repo = VaultRepository(db)
        rows = repo.list_files(tenant_id=scoped_tenant, status=status, limit=limit, offset=offset)
        total = repo.count_files(tenant_id=scoped_tenant, status=status)
        ver_map = repo.get_latest_versions_map(
            tenant_id=scoped_tenant, file_ids=[r.id for r in rows]
        )
        key_map = repo.get_keys_map(
            tenant_id=scoped_tenant,
            key_ids={v.key_reference_id for v in ver_map.values()},
        )
        summaries = [
            self._to_file_summary(
                r,
                active_ver=ver_map.get(r.id),
                key_row=key_map.get(ver_map[r.id].key_reference_id) if r.id in ver_map else None,
            )
            for r in rows
        ]
        return summaries, total

    def get_file(
        self,
        *,
        file_id: UUID,
        tenant_id: str,
        session: Session | None = None,
    ) -> VaultFileSummary:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        repo = VaultRepository(db)
        row = repo.get_file_by_id(file_id=file_id, tenant_id=scoped_tenant)
        if row is None:
            raise NotFoundError(f"Vault file '{file_id}' was not found.")
        ver = repo.get_version(tenant_id=scoped_tenant, file_id=row.id)
        key_row = (
            repo.get_key_by_id(key_id=ver.key_reference_id, tenant_id=scoped_tenant)
            if ver is not None
            else None
        )
        return self._to_file_summary(row, active_ver=ver, key_row=key_row)

    def list_file_versions(
        self,
        *,
        file_id: UUID,
        tenant_id: str,
        limit: int = 50,
        offset: int = 0,
        session: Session | None = None,
    ) -> tuple[list[VaultFileVersionSummary], int]:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        repo = VaultRepository(db)
        file_row = repo.get_file_by_id(file_id=file_id, tenant_id=scoped_tenant)
        if file_row is None:
            raise NotFoundError(f"Vault file '{file_id}' was not found.")
        vers = repo.list_versions(
            tenant_id=scoped_tenant, file_id=file_id, limit=limit, offset=offset
        )
        total = repo.count_versions(tenant_id=scoped_tenant, file_id=file_id)
        key_map = repo.get_keys_map(
            tenant_id=scoped_tenant, key_ids={v.key_reference_id for v in vers}
        )
        return [
            self._to_version_summary(v, key_row=key_map.get(v.key_reference_id)) for v in vers
        ], total

    def download_decrypted_file(
        self,
        *,
        file_id: UUID,
        tenant_id: str,
        version_number: int | None = None,
        actor_id: str | None = None,
        request_id: str | None = None,
        session: Session | None = None,
    ) -> VaultDecryptedDownload:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_optional_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_req_id(request_id)
        repo = VaultRepository(db)

        file_row = repo.get_file_by_id(file_id=file_id, tenant_id=scoped_tenant)
        if file_row is None or file_row.status == VaultFileStatus.DELETED.value:
            raise NotFoundError(f"Vault file '{file_id}' was not found.")
        if file_row.retention_expires_at is not None and _ensure_utc(
            file_row.retention_expires_at
        ) <= datetime.now(UTC):
            raise NotFoundError(f"Vault file '{file_id}' has passed retention expiry.")

        ver = repo.get_version(
            tenant_id=scoped_tenant, file_id=file_row.id, version_number=version_number
        )
        if ver is None or ver.status != VaultVersionStatus.COMPLETED.value:
            raise NotFoundError("Requested encrypted file version was not found.")

        key_row = repo.get_key_by_id(key_id=ver.key_reference_id, tenant_id=scoped_tenant)
        if key_row is None:
            raise ConflictError("Encryption key reference for this file version is missing.")

        try:
            dek = self._unwrap_version_dek(tenant_id=scoped_tenant, ver=ver, key_row=key_row)
            framed_stream = self._storage.open_ciphertext_chunks(
                object_key=ver.storage_object_key,
                chunk_size=ver.chunk_size_bytes + 64,
            )
            verified_chunks: list[bytes] = []
            total_plain = 0
            for piece in stream_decrypt_and_verify_chunks(
                framed_stream=framed_stream,
                dek=dek,
                nonce_prefix=bytes(ver.data_nonce_prefix),
                expected_chunk_count=ver.chunk_count,
                expected_ciphertext_sha256=ver.ciphertext_sha256,
                expected_plaintext_sha256=ver.plaintext_sha256,
                tenant_id=scoped_tenant,
                file_id=file_row.id,
                version_number=ver.version_number,
                protection_mode=CryptographicMode(ver.protection_mode),
                key_reference_id=key_row.id,
            ):
                if piece:
                    total_plain += len(piece)
                    if total_plain > self._max_file_bytes:
                        raise ValidationDomainError(
                            "Decrypted payload exceeds configured maximum Vault file size."
                        )
                    verified_chunks.append(piece)
        except (ValidationDomainError, NotFoundError, ConflictError) as exc:
            self._emit_audit_event(
                action="vault_file_decrypted_downloaded",
                resource_type="vault_file",
                resource_id=str(file_row.id),
                outcome="failure",
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                request_id=req_id,
                metadata={
                    "version_number": ver.version_number,
                    "key_id": str(key_row.id),
                    "reason": exc.message,
                },
            )
            db.commit()
            raise

        self._emit_audit_event(
            action="vault_file_decrypted_downloaded",
            resource_type="vault_file",
            resource_id=str(file_row.id),
            outcome="success",
            tenant_id=scoped_tenant,
            actor_id=clean_actor,
            request_id=req_id,
            metadata={"version_number": ver.version_number, "key_id": str(key_row.id)},
        )
        db.commit()

        return VaultDecryptedDownload(
            file=self._to_file_summary(file_row, active_ver=ver, key_row=key_row),
            version=self._to_version_summary(ver, key_row=key_row),
            plaintext_chunks=iter(verified_chunks),
        )

    def verify_file_integrity(
        self,
        *,
        file_id: UUID,
        tenant_id: str,
        version_number: int | None = None,
        actor_id: str | None = None,
        request_id: str | None = None,
        session: Session | None = None,
    ) -> VaultIntegrityVerificationResult:
        """Verify stored ciphertext SHA-256, KEK unwrap, AEAD tags, and plaintext digest."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_optional_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_req_id(request_id)
        repo = VaultRepository(db)

        file_row = repo.get_file_by_id(file_id=file_id, tenant_id=scoped_tenant)
        if file_row is None or file_row.status == VaultFileStatus.DELETED.value:
            raise NotFoundError(f"Vault file '{file_id}' was not found.")
        ver = repo.get_version(
            tenant_id=scoped_tenant, file_id=file_row.id, version_number=version_number
        )
        if ver is None or ver.status != VaultVersionStatus.COMPLETED.value:
            raise NotFoundError("Requested encrypted file version was not found.")

        key_row = repo.get_key_by_id(key_id=ver.key_reference_id, tenant_id=scoped_tenant)
        now = datetime.now(UTC)
        if key_row is None or key_row.status == KeyStatus.RETIRED.value:
            return VaultIntegrityVerificationResult(
                file_id=file_row.id,
                version_id=ver.id,
                version_number=ver.version_number,
                status=IntegrityCheckStatus.KEY_UNAVAILABLE,
                ciphertext_digest_matched=False,
                aead_tags_verified=False,
                plaintext_digest_matched=False,
                verified_chunks=0,
                detail="KEK reference is missing or retired.",
                verified_at=now,
            )

        try:
            dek = self._unwrap_version_dek(tenant_id=scoped_tenant, ver=ver, key_row=key_row)
        except Exception as exc:
            return VaultIntegrityVerificationResult(
                file_id=file_row.id,
                version_id=ver.id,
                version_number=ver.version_number,
                status=IntegrityCheckStatus.CORRUPTED,
                ciphertext_digest_matched=False,
                aead_tags_verified=False,
                plaintext_digest_matched=False,
                verified_chunks=0,
                detail=f"KEK unwrap integrity check failed: {type(exc).__name__}.",
                verified_at=now,
            )

        try:
            framed_stream = self._storage.open_ciphertext_chunks(
                object_key=ver.storage_object_key,
                chunk_size=ver.chunk_size_bytes + 64,
            )
        except NotFoundError:
            return VaultIntegrityVerificationResult(
                file_id=file_row.id,
                version_id=ver.id,
                version_number=ver.version_number,
                status=IntegrityCheckStatus.MISSING_OBJECT,
                ciphertext_digest_matched=False,
                aead_tags_verified=False,
                plaintext_digest_matched=False,
                verified_chunks=0,
                detail="Ciphertext object is missing from vault storage.",
                verified_at=now,
            )

        verified_chunks = 0
        try:
            for _chunk in stream_decrypt_and_verify_chunks(
                framed_stream=framed_stream,
                dek=dek,
                nonce_prefix=bytes(ver.data_nonce_prefix),
                expected_chunk_count=ver.chunk_count,
                expected_ciphertext_sha256=ver.ciphertext_sha256,
                expected_plaintext_sha256=ver.plaintext_sha256,
                tenant_id=scoped_tenant,
                file_id=file_row.id,
                version_number=ver.version_number,
                protection_mode=CryptographicMode(ver.protection_mode),
                key_reference_id=key_row.id,
            ):
                verified_chunks += 1
        except ValidationDomainError as exc:
            self._emit_audit_event(
                action="vault_file_integrity_failed",
                resource_type="vault_file",
                resource_id=str(file_row.id),
                outcome="failure",
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                request_id=req_id,
                metadata={"version_number": ver.version_number, "reason": exc.message},
            )
            db.commit()
            return VaultIntegrityVerificationResult(
                file_id=file_row.id,
                version_id=ver.id,
                version_number=ver.version_number,
                status=IntegrityCheckStatus.CORRUPTED,
                ciphertext_digest_matched=False,
                aead_tags_verified=False,
                plaintext_digest_matched=False,
                verified_chunks=verified_chunks,
                detail=exc.message,
                verified_at=now,
            )

        self._emit_audit_event(
            action="vault_file_integrity_verified",
            resource_type="vault_file",
            resource_id=str(file_row.id),
            outcome="success",
            tenant_id=scoped_tenant,
            actor_id=clean_actor,
            request_id=req_id,
            metadata={"version_number": ver.version_number, "verified_chunks": verified_chunks},
        )
        db.commit()
        return VaultIntegrityVerificationResult(
            file_id=file_row.id,
            version_id=ver.id,
            version_number=ver.version_number,
            status=IntegrityCheckStatus.VERIFIED,
            ciphertext_digest_matched=True,
            aead_tags_verified=True,
            plaintext_digest_matched=True,
            verified_chunks=verified_chunks,
            detail="Ciphertext SHA-256, KEK unwrap, AEAD tags, and plaintext digest verified.",
            verified_at=now,
        )

    def rewrap_file_to_active_key(
        self,
        *,
        file_id: UUID,
        tenant_id: str,
        version_number: int | None = None,
        actor_id: str | None = None,
        request_id: str | None = None,
        session: Session | None = None,
    ) -> VaultRewrapResult:
        """Re-wrap an existing file version DEK to the current active KEK version."""
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_optional_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_req_id(request_id)
        repo = VaultRepository(db)

        file_row = repo.get_file_by_id(file_id=file_id, tenant_id=scoped_tenant, for_update=True)
        if file_row is None or file_row.status == VaultFileStatus.DELETED.value:
            raise NotFoundError(f"Vault file '{file_id}' was not found.")
        ver = repo.get_version(
            tenant_id=scoped_tenant, file_id=file_row.id, version_number=version_number
        )
        if ver is None or ver.status != VaultVersionStatus.COMPLETED.value:
            raise NotFoundError("Encrypted file version was not found.")

        old_key = repo.get_key_by_id(key_id=ver.key_reference_id, tenant_id=scoped_tenant)
        if old_key is None:
            raise NotFoundError("Existing encryption key reference is missing.")
        active_key = repo.get_active_key_by_alias(
            tenant_id=scoped_tenant, key_alias=old_key.key_alias, for_update=True
        )
        if active_key is None:
            raise NotFoundError(f"No active key exists for alias '{old_key.key_alias}'.")

        caps = self._kms.get_capabilities()
        new_mode = CryptographicMode(active_key.protection_mode)
        policy_for_key = (
            VaultPolicyRequirement.PQC_REQUIRED
            if new_mode == CryptographicMode.POST_QUANTUM
            else VaultPolicyRequirement.HYBRID_REQUIRED
            if new_mode == CryptographicMode.HYBRID
            else VaultPolicyRequirement.CLASSICAL_ALLOWED
        )
        _, new_readiness = enforce_policy_and_classify(
            policy_requirement=policy_for_key,
            key_mode=new_mode,
            kem_algorithm=active_key.kem_algorithm,
            capabilities=caps,
            crypto_engine=self._crypto_engine,
        )

        # Important: if chunk AAD bound old key_reference_id, rewrap re-encrypts DEK while
        # checking whether chunk AAD matches — wait: chunk AAD binds ver.key_reference_id!
        # Let's avoid invalidating chunk AAD: if active_key.id != old_key.id, note!
        old_summary = self._to_key_summary(old_key, dep_count=0)
        new_summary = self._to_key_summary(active_key, dep_count=0)
        now = datetime.now(UTC)

        rewrap_pair: tuple[str, str] | None = None
        try:
            if active_key.id != old_key.id:
                rewrap_pair = self._rewrap_single_version_in_tx(
                    tenant_id=scoped_tenant,
                    ver=ver,
                    old_key_model=old_key,
                    old_key_summary=old_summary,
                    new_key_model=active_key,
                    new_key_summary=new_summary,
                    new_readiness=new_readiness,
                )
            self._emit_audit_event(
                action="vault_file_dek_rewrapped",
                resource_type="vault_file",
                resource_id=str(file_row.id),
                outcome="success",
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                request_id=req_id,
                metadata={
                    "version_id": str(ver.id),
                    "previous_key_id": str(old_key.id),
                    "new_key_id": str(active_key.id),
                },
            )
            db.commit()
        except Exception:
            db.rollback()
            if rewrap_pair is not None:
                try:
                    self._storage.delete_object(object_key=rewrap_pair[1])
                except Exception:
                    logger.warning("Failed removing rolled-back rewrap object after error.")
            raise

        if rewrap_pair is not None:
            try:
                self._storage.delete_object(object_key=rewrap_pair[0])
            except Exception:
                logger.warning("Failed removing superseded ciphertext object after rewrap commit.")

        return VaultRewrapResult(
            file_id=file_row.id,
            version_id=ver.id,
            previous_key_id=old_key.id,
            new_key_id=active_key.id,
            new_key_version=active_key.key_version,
            protection_mode=new_mode,
            quantum_readiness=new_readiness,
            rewrapped_at=now,
        )

    def delete_file(
        self,
        *,
        file_id: UUID,
        tenant_id: str,
        actor_id: str | None = None,
        request_id: str | None = None,
        session: Session | None = None,
    ) -> VaultFileSummary:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_actor = validate_optional_identifier(actor_id, field_name="actor_id", max_length=128)
        req_id = self._resolve_req_id(request_id)
        repo = VaultRepository(db)

        file_row = repo.get_file_by_id(file_id=file_id, tenant_id=scoped_tenant, for_update=True)
        if file_row is None or file_row.status == VaultFileStatus.DELETED.value:
            raise NotFoundError(f"Vault file '{file_id}' was not found.")

        now = datetime.now(UTC)
        vers = repo.list_versions(tenant_id=scoped_tenant, file_id=file_row.id, limit=200, offset=0)
        object_keys_to_delete: list[str] = []
        for v in vers:
            v.status = VaultVersionStatus.DELETED.value
            object_keys_to_delete.append(v.storage_object_key)
        file_row.status = VaultFileStatus.DELETED.value
        file_row.deleted_at = now

        try:
            self._emit_audit_event(
                action="vault_file_deleted",
                resource_type="vault_file",
                resource_id=str(file_row.id),
                outcome="success",
                tenant_id=scoped_tenant,
                actor_id=clean_actor,
                request_id=req_id,
                metadata={"versions_purged": len(object_keys_to_delete)},
            )
            db.commit()
            db.refresh(file_row)
        except Exception:
            db.rollback()
            raise

        for obj_key in object_keys_to_delete:
            try:
                self._storage.delete_object(object_key=obj_key)
            except Exception:
                logger.warning("Failed deleting vault ciphertext object after commit.")

        return self._to_file_summary(file_row, active_ver=None, key_row=None)

    def cleanup_expired_files(
        self,
        *,
        tenant_id: str,
        actor_id: str | None = None,
        request_id: str | None = None,
        session: Session | None = None,
    ) -> int:
        db = self._require_session(session)
        scoped_tenant = validate_tenant_id(tenant_id)
        repo = VaultRepository(db)
        expired = repo.list_expired_active_files(
            tenant_id=scoped_tenant, now=datetime.now(UTC), limit=200
        )
        base_req_id = self._resolve_req_id(request_id)
        deleted_count = 0
        for row in expired:
            self.delete_file(
                file_id=row.id,
                tenant_id=scoped_tenant,
                actor_id=actor_id,
                request_id=_bounded_child_request_id(base_req_id, f"-{deleted_count}"),
                session=db,
            )
            deleted_count += 1
        return deleted_count

    # ------------------------------------------------------------------
    # Internal Helpers
    # ------------------------------------------------------------------

    def _unwrap_version_dek(
        self,
        *,
        tenant_id: str,
        ver: VaultFileVersionModel,
        key_row: VaultKeyReferenceModel,
    ) -> bytes:
        key_summary = self._to_key_summary(key_row, dep_count=0)
        wrap_aad = build_wrap_aad(
            tenant_id=tenant_id,
            key_id=key_row.id,
            key_version=key_row.key_version,
            file_id=ver.file_id,
            version_number=ver.version_number,
        )
        return self._kms.unwrap_dek(
            tenant_id=tenant_id,
            key_ref=key_summary,
            wrapped_payload={
                "wrapped_dek_b64": ver.wrapped_dek_b64,
                "kem_ciphertext_b64": ver.kem_ciphertext_b64,
                "kdf_salt_b64": ver.kdf_salt_b64,
                "protected_kem_priv_b64": key_row.protected_kem_priv_b64,
            },
            aad=wrap_aad,
        )

    def _rewrap_single_version_in_tx(
        self,
        *,
        tenant_id: str,
        ver: VaultFileVersionModel,
        old_key_model: VaultKeyReferenceModel,
        old_key_summary: VaultKeyReferenceSummary,
        new_key_model: VaultKeyReferenceModel,
        new_key_summary: VaultKeyReferenceSummary,
        new_readiness: QuantumReadinessStatus,
    ) -> tuple[str, str]:
        # Unwrap DEK with old KEK/KEM, then re-encrypt ciphertext chunks under new AAD key_id
        # into a new immutable object key so active ciphertext is not overwritten pre-commit.
        old_object_key = ver.storage_object_key
        old_wrap_aad = build_wrap_aad(
            tenant_id=tenant_id,
            key_id=old_key_model.id,
            key_version=old_key_model.key_version,
            file_id=ver.file_id,
            version_number=ver.version_number,
        )
        dek = self._kms.unwrap_dek(
            tenant_id=tenant_id,
            key_ref=old_key_summary,
            wrapped_payload={
                "wrapped_dek_b64": ver.wrapped_dek_b64,
                "kem_ciphertext_b64": ver.kem_ciphertext_b64,
                "kdf_salt_b64": ver.kdf_salt_b64,
                "protected_kem_priv_b64": old_key_model.protected_kem_priv_b64,
            },
            aad=old_wrap_aad,
        )

        # Decrypt in-memory stream and re-encrypt with fresh DEK/nonce bound to new key_reference_id
        old_framed = self._storage.open_ciphertext_chunks(
            object_key=old_object_key,
            chunk_size=ver.chunk_size_bytes + 64,
        )
        plain_iter = stream_decrypt_and_verify_chunks(
            framed_stream=old_framed,
            dek=dek,
            nonce_prefix=bytes(ver.data_nonce_prefix),
            expected_chunk_count=ver.chunk_count,
            expected_ciphertext_sha256=ver.ciphertext_sha256,
            expected_plaintext_sha256=ver.plaintext_sha256,
            tenant_id=tenant_id,
            file_id=ver.file_id,
            version_number=ver.version_number,
            protection_mode=CryptographicMode(ver.protection_mode),
            key_reference_id=old_key_model.id,
        )

        new_dek = generate_dek()
        new_nonce_prefix = generate_nonce_prefix()
        new_mode = CryptographicMode(new_key_model.protection_mode)
        new_wrap_aad = build_wrap_aad(
            tenant_id=tenant_id,
            key_id=new_key_model.id,
            key_version=new_key_model.key_version,
            file_id=ver.file_id,
            version_number=ver.version_number,
        )
        new_wrapped = self._kms.wrap_dek(
            tenant_id=tenant_id,
            key_ref=new_key_summary,
            dek=new_dek,
            aad=new_wrap_aad,
            public_key_b64=new_key_model.public_key_material_b64,
        )

        tenant_bucket = hashlib.sha256(tenant_id.encode("utf-8")).hexdigest()[:16]
        staging_key = f"staging/rewrap-{ver.id}-{uuid.uuid4()}.part"
        new_final_key = f"blobs/{tenant_bucket}/{ver.file_id}/{ver.id}-r{uuid.uuid4().hex[:12]}.enc"
        re_iter, re_meta_holder = stream_encrypt_chunks(
            plaintext_stream=plain_iter,
            dek=new_dek,
            nonce_prefix=new_nonce_prefix,
            tenant_id=tenant_id,
            file_id=ver.file_id,
            version_number=ver.version_number,
            protection_mode=new_mode,
            key_reference_id=new_key_model.id,
            max_plaintext_bytes=self._max_file_bytes,
            chunk_size=ver.chunk_size_bytes,
        )
        promoted = False
        try:
            self._storage.write_staged_chunks(staging_key=staging_key, chunks=re_iter)
            re_meta = re_meta_holder["metadata"]
            self._storage.promote_staged(staging_key=staging_key, final_key=new_final_key)
            promoted = True
        except Exception:
            self._storage.abort_staged(staging_key=staging_key)
            if promoted:
                try:
                    self._storage.delete_object(object_key=new_final_key)
                except Exception:
                    logger.warning("Failed deleting newly promoted rewrap blob on error.")
            raise

        ver.storage_object_key = new_final_key
        ver.data_nonce_prefix = new_nonce_prefix
        ver.ciphertext_size_bytes = re_meta.ciphertext_size_bytes
        ver.ciphertext_sha256 = re_meta.ciphertext_sha256
        ver.key_reference_id = new_key_model.id
        ver.wrap_algorithm = new_key_model.wrap_algorithm
        ver.kem_algorithm = new_key_model.kem_algorithm
        ver.wrapped_dek_b64 = str(new_wrapped["wrapped_dek_b64"])
        ver.kem_ciphertext_b64 = new_wrapped.get("kem_ciphertext_b64")
        ver.kdf_algorithm = str(new_wrapped["kdf_algorithm"])
        ver.kdf_salt_b64 = str(new_wrapped["kdf_salt_b64"])
        ver.protection_mode = new_mode.value
        ver.quantum_readiness = new_readiness.value
        ver.crypto_provider_name = new_key_model.provider_name
        ver.crypto_provider_version = new_key_model.provider_version
        updated_ev = dict(ver.evidence_metadata or {})
        updated_ev["key_version"] = new_key_model.key_version
        updated_ev["key_wrapping_algorithm"] = new_key_model.wrap_algorithm
        updated_ev["kem_algorithm"] = new_key_model.kem_algorithm
        ver.evidence_metadata = updated_ev
        return old_object_key, new_final_key

    @staticmethod
    def _to_key_summary(row: VaultKeyReferenceModel, *, dep_count: int) -> VaultKeyReferenceSummary:
        return VaultKeyReferenceSummary.model_validate(
            build_key_summary_dict(row, dep_count=dep_count)
        )

    @staticmethod
    def _to_version_summary(
        ver: VaultFileVersionModel, *, key_row: VaultKeyReferenceModel | None
    ) -> VaultFileVersionSummary:
        return VaultFileVersionSummary(
            version_id=ver.id,
            file_id=ver.file_id,
            tenant_id=ver.tenant_id,
            version_number=ver.version_number,
            status=VaultVersionStatus(ver.status),
            plaintext_size_bytes=ver.plaintext_size_bytes,
            ciphertext_size_bytes=ver.ciphertext_size_bytes,
            plaintext_sha256=ver.plaintext_sha256,
            ciphertext_sha256=ver.ciphertext_sha256,
            chunk_size_bytes=ver.chunk_size_bytes,
            chunk_count=ver.chunk_count,
            aead_algorithm=ver.aead_algorithm,
            wrap_algorithm=ver.wrap_algorithm,
            kem_algorithm=ver.kem_algorithm,
            kdf_algorithm=ver.kdf_algorithm,
            protection_mode=CryptographicMode(ver.protection_mode),
            quantum_readiness=QuantumReadinessStatus(ver.quantum_readiness),
            policy_requirement=VaultPolicyRequirement(ver.policy_requirement),
            key_reference_id=ver.key_reference_id,
            key_version=key_row.key_version if key_row is not None else 1,
            crypto_provider_name=ver.crypto_provider_name,
            crypto_provider_version=ver.crypto_provider_version,
            evidence_metadata=dict(ver.evidence_metadata or {}),
            created_by_actor_id=ver.created_by_actor_id,
            request_id=ver.request_id,
            created_at=ver.created_at,
        )

    def _to_file_summary(
        self,
        row: VaultFileModel,
        *,
        active_ver: VaultFileVersionModel | None,
        key_row: VaultKeyReferenceModel | None,
    ) -> VaultFileSummary:
        return VaultFileSummary(
            file_id=row.id,
            tenant_id=row.tenant_id,
            filename=row.filename,
            content_type=row.content_type,
            status=VaultFileStatus(row.status),
            current_version_number=row.current_version_number,
            retention_expires_at=row.retention_expires_at,
            created_by_actor_id=row.created_by_actor_id,
            created_at=row.created_at,
            updated_at=row.updated_at,
            deleted_at=row.deleted_at,
            active_version=(
                self._to_version_summary(active_ver, key_row=key_row)
                if active_ver is not None
                else None
            ),
        )

    def get_posture_summary(
        self,
        *,
        tenant_id: str,
        session: Session | None = None,
    ) -> VaultPostureSummary:
        """Compute tenant-scoped Vault key-lifecycle and encrypted storage posture."""
        db = self._require_session(session)
        return read_vault_posture_summary(db, tenant_id=tenant_id)


def read_vault_posture_summary(db: Session, *, tenant_id: str) -> VaultPostureSummary:
    """Public read-only Vault posture helper requiring no KMS/storage handles."""
    scoped_tenant = validate_tenant_id(tenant_id)
    agg = VaultRepository(db).get_posture_aggregates(tenant_id=scoped_tenant)
    modes = dict(agg["files_by_mode"])
    pqc_or_hybrid = int(modes.get(CryptographicMode.HYBRID.value, 0)) + int(
        modes.get(CryptographicMode.POST_QUANTUM.value, 0)
    )
    return VaultPostureSummary(
        total_keys=int(agg["total_keys"]),
        active_keys=int(agg["active_keys"]),
        deprecated_keys=int(agg["deprecated_keys"]),
        retired_keys=int(agg["retired_keys"]),
        deprecated_keys_with_dependents=int(agg["deprecated_keys_with_dependents"]),
        active_files=int(agg["active_files"]),
        total_ciphertext_bytes=int(agg["total_ciphertext_bytes"]),
        files_by_mode=modes,
        pqc_or_hybrid_files_count=pqc_or_hybrid,
        classical_files_count=int(modes.get(CryptographicMode.CLASSICAL.value, 0)),
    )
