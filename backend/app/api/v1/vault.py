"""Versioned REST API endpoints for the Crypto-Agile Secure File Vault."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Query, Request, status
from fastapi.responses import StreamingResponse
from pydantic import ValidationError
from sqlalchemy.orm import Session

from app.api.v1.audit import build_audit_service
from app.api.v1.schemas.vault import (
    VaultCleanupResponse,
    VaultFileListResponse,
    VaultKeyListResponse,
    VaultVersionListResponse,
)
from app.core.auth import AuthenticatedPrincipal, require_permissions
from app.core.config import Settings, get_settings
from app.core.errors import ValidationDomainError
from app.core.logging import request_id_var
from app.db.session import get_db
from app.modules.administration import DatabaseTenantGovernancePort
from app.modules.vault import (
    MAX_VAULT_FILENAME_LENGTH,
    MAX_VAULT_RETENTION_DAYS,
    CreateVaultKeyRequest,
    EnvMasterKeyBackend,
    LocalFilesystemVaultStorage,
    RotateVaultKeyRequest,
    VaultCryptoCapabilities,
    VaultFileStatus,
    VaultFileSummary,
    VaultFileUploadMetadata,
    VaultIntegrityVerificationResult,
    VaultKeyReferenceSummary,
    VaultKeyRotationSummary,
    VaultPolicyRequirement,
    VaultRewrapResult,
    VaultService,
)
from app.schemas.common import ErrorResponse

router = APIRouter(
    prefix="/vault",
    tags=["secure-file-vault"],
    responses={
        401: {"model": ErrorResponse, "description": "Authentication required or invalid."},
        403: {"model": ErrorResponse, "description": "Insufficient permissions."},
    },
)


def _get_vault_service(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> VaultService:
    """Build VaultService wired to configured KEK backend, ciphertext storage, and AuditPort."""
    kms = EnvMasterKeyBackend(kek_secret=settings.vault_kek_secret)
    storage = LocalFilesystemVaultStorage(root_dir=settings.vault_storage_dir)
    return VaultService(
        kms=kms,
        storage=storage,
        governance_port=DatabaseTenantGovernancePort(),
        audit_port=build_audit_service(db, request),
        max_file_bytes=settings.vault_max_file_bytes,
    )


def _resolve_request_id(explicit: str | None) -> str:
    if explicit is not None:
        return explicit
    ctx_req = request_id_var.get("-")
    return ctx_req if ctx_req != "-" else str(uuid4())


@router.get(
    "/capabilities",
    response_model=VaultCryptoCapabilities,
    summary="Report actual probed runtime cryptographic and ML-KEM-768 provider capabilities",
)
def get_vault_capabilities(
    _principal: AuthenticatedPrincipal = Depends(require_permissions("vault:file:read")),
    service: VaultService = Depends(_get_vault_service),
) -> VaultCryptoCapabilities:
    return service.get_capabilities()


@router.post(
    "/keys",
    response_model=VaultKeyReferenceSummary,
    status_code=status.HTTP_201_CREATED,
    summary="Create a tenant-scoped Vault KEK reference",
    responses={
        409: {"model": ErrorResponse, "description": "Key alias already exists."},
        422: {"model": ErrorResponse, "description": "Unsupported cryptographic mode or policy."},
        502: {"model": ErrorResponse, "description": "Configured KMS backend unavailable."},
    },
)
def create_vault_key(
    payload: CreateVaultKeyRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("vault:key:write")),
    db: Session = Depends(get_db),
    service: VaultService = Depends(_get_vault_service),
) -> VaultKeyReferenceSummary:
    return service.create_key(
        tenant_id=principal.tenant_id,
        request=payload,
        actor_id=principal.actor_id,
        session=db,
    )


@router.get(
    "/keys",
    response_model=VaultKeyListResponse,
    summary="List Vault KEK references owned by the authenticated tenant",
)
def list_vault_keys(
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    principal: AuthenticatedPrincipal = Depends(require_permissions("vault:key:read")),
    db: Session = Depends(get_db),
    service: VaultService = Depends(_get_vault_service),
) -> VaultKeyListResponse:
    items, total = service.list_keys(
        tenant_id=principal.tenant_id,
        limit=limit,
        offset=offset,
        session=db,
    )
    return VaultKeyListResponse(items=items, total=total, limit=limit, offset=offset)


@router.post(
    "/keys/{key_alias}/rotate",
    response_model=VaultKeyRotationSummary,
    summary="Rotate an active tenant Vault KEK version safely (no silent downgrade)",
    responses={
        404: {"model": ErrorResponse, "description": "Active key alias not found."},
        422: {"model": ErrorResponse, "description": "Downgrade attempt or missing PQC provider."},
    },
)
def rotate_vault_key(
    key_alias: str,
    payload: RotateVaultKeyRequest,
    principal: AuthenticatedPrincipal = Depends(require_permissions("vault:key:write")),
    db: Session = Depends(get_db),
    service: VaultService = Depends(_get_vault_service),
) -> VaultKeyRotationSummary:
    return service.rotate_key(
        tenant_id=principal.tenant_id,
        key_alias=key_alias,
        request=payload,
        actor_id=principal.actor_id,
        session=db,
    )


@router.post(
    "/keys/{key_id}/retire",
    response_model=VaultKeyReferenceSummary,
    summary="Retire a Vault KEK reference when zero encrypted versions still depend on it",
    responses={
        404: {"model": ErrorResponse, "description": "Key reference not found."},
        409: {"model": ErrorResponse, "description": "Key still protects active file versions."},
    },
)
def retire_vault_key(
    key_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permissions("vault:key:write")),
    db: Session = Depends(get_db),
    service: VaultService = Depends(_get_vault_service),
) -> VaultKeyReferenceSummary:
    return service.retire_key(
        tenant_id=principal.tenant_id,
        key_id=key_id,
        actor_id=principal.actor_id,
        request_id=_resolve_request_id(None),
        session=db,
    )


@router.post(
    "/files",
    response_model=VaultFileSummary,
    status_code=status.HTTP_201_CREATED,
    summary="Stream-encrypt and upload a new file (or new file version when file_id provided)",
    responses={
        404: {"model": ErrorResponse, "description": "Referenced key or file not found."},
        409: {"model": ErrorResponse, "description": "Duplicate request_id or conflict."},
        422: {"model": ErrorResponse, "description": "Invalid filename, policy, or size limit."},
    },
)
async def upload_vault_file(
    request: Request,
    filename: Annotated[str, Query(min_length=1, max_length=MAX_VAULT_FILENAME_LENGTH)],
    content_type: Annotated[str, Query(min_length=1, max_length=128)] = "application/octet-stream",
    key_alias: Annotated[str, Query(min_length=1, max_length=128)] = "default-vault-kek",
    policy_requirement: Annotated[
        VaultPolicyRequirement, Query()
    ] = VaultPolicyRequirement.CLASSICAL_ALLOWED,
    retention_days: Annotated[int | None, Query(ge=1, le=MAX_VAULT_RETENTION_DAYS)] = None,
    file_id: Annotated[UUID | None, Query()] = None,
    request_id: Annotated[str | None, Query(min_length=1, max_length=64)] = None,
    principal: AuthenticatedPrincipal = Depends(require_permissions("vault:file:write")),
    db: Session = Depends(get_db),
    service: VaultService = Depends(_get_vault_service),
) -> VaultFileSummary:
    try:
        meta = VaultFileUploadMetadata(
            filename=filename,
            content_type=content_type,
            key_alias=key_alias,
            policy_requirement=policy_requirement,
            retention_days=retention_days,
            request_id=request_id,
        )
    except ValidationError as exc:
        raise ValidationDomainError(str(exc)) from exc

    return await service.upload_file_stream(
        tenant_id=principal.tenant_id,
        metadata=meta,
        plaintext_stream=request.stream(),
        file_id=file_id,
        actor_id=principal.actor_id,
        session=db,
    )


@router.get(
    "/files",
    response_model=VaultFileListResponse,
    summary="List encrypted Vault files owned by the authenticated tenant",
)
def list_vault_files(
    file_status: Annotated[VaultFileStatus | None, Query(alias="status")] = VaultFileStatus.ACTIVE,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    principal: AuthenticatedPrincipal = Depends(require_permissions("vault:file:read")),
    db: Session = Depends(get_db),
    service: VaultService = Depends(_get_vault_service),
) -> VaultFileListResponse:
    items, total = service.list_files(
        tenant_id=principal.tenant_id,
        status=file_status,
        limit=limit,
        offset=offset,
        session=db,
    )
    return VaultFileListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get(
    "/files/{file_id}",
    response_model=VaultFileSummary,
    summary="Retrieve sanitized metadata and active encryption details for a Vault file",
    responses={404: {"model": ErrorResponse, "description": "File not found for tenant."}},
)
def get_vault_file(
    file_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permissions("vault:file:read")),
    db: Session = Depends(get_db),
    service: VaultService = Depends(_get_vault_service),
) -> VaultFileSummary:
    return service.get_file(file_id=file_id, tenant_id=principal.tenant_id, session=db)


@router.get(
    "/files/{file_id}/versions",
    response_model=VaultVersionListResponse,
    summary="List immutable encrypted version history for a Vault file",
    responses={404: {"model": ErrorResponse, "description": "File not found for tenant."}},
)
def list_vault_file_versions(
    file_id: UUID,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    principal: AuthenticatedPrincipal = Depends(require_permissions("vault:file:read")),
    db: Session = Depends(get_db),
    service: VaultService = Depends(_get_vault_service),
) -> VaultVersionListResponse:
    items, total = service.list_file_versions(
        file_id=file_id,
        tenant_id=principal.tenant_id,
        limit=limit,
        offset=offset,
        session=db,
    )
    return VaultVersionListResponse(items=items, total=total, limit=limit, offset=offset)


@router.get(
    "/files/{file_id}/download",
    summary="Stream-decrypt and download a verified Vault file",
    responses={
        404: {"model": ErrorResponse, "description": "File or version not found for tenant."},
        422: {"model": ErrorResponse, "description": "Integrity or AEAD tag check failed."},
    },
)
def download_vault_file(
    file_id: UUID,
    version_number: Annotated[int | None, Query(ge=1)] = None,
    principal: AuthenticatedPrincipal = Depends(require_permissions("vault:file:read")),
    db: Session = Depends(get_db),
    service: VaultService = Depends(_get_vault_service),
) -> StreamingResponse:
    downloaded = service.download_decrypted_file(
        file_id=file_id,
        tenant_id=principal.tenant_id,
        version_number=version_number,
        actor_id=principal.actor_id,
        request_id=_resolve_request_id(None),
        session=db,
    )
    return StreamingResponse(
        downloaded.plaintext_chunks,
        media_type=downloaded.file.content_type,
        headers={
            "Content-Disposition": f'attachment; filename="{downloaded.file.filename}"',
            "X-Vault-Plaintext-SHA256": downloaded.version.plaintext_sha256,
            "X-Vault-Protection-Mode": downloaded.version.protection_mode,
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


@router.post(
    "/files/{file_id}/verify",
    response_model=VaultIntegrityVerificationResult,
    summary="Verify ciphertext SHA-256, KEK unwrap, AEAD tags, and plaintext digest",
)
def verify_vault_file_integrity(
    file_id: UUID,
    version_number: Annotated[int | None, Query(ge=1)] = None,
    principal: AuthenticatedPrincipal = Depends(require_permissions("vault:file:read")),
    db: Session = Depends(get_db),
    service: VaultService = Depends(_get_vault_service),
) -> VaultIntegrityVerificationResult:
    return service.verify_file_integrity(
        file_id=file_id,
        tenant_id=principal.tenant_id,
        version_number=version_number,
        actor_id=principal.actor_id,
        request_id=_resolve_request_id(None),
        session=db,
    )


@router.post(
    "/files/{file_id}/rewrap",
    response_model=VaultRewrapResult,
    summary="Re-wrap an existing file version DEK to the current active KEK version",
)
def rewrap_vault_file(
    file_id: UUID,
    version_number: Annotated[int | None, Query(ge=1)] = None,
    principal: AuthenticatedPrincipal = Depends(require_permissions("vault:key:write")),
    db: Session = Depends(get_db),
    service: VaultService = Depends(_get_vault_service),
) -> VaultRewrapResult:
    return service.rewrap_file_to_active_key(
        file_id=file_id,
        tenant_id=principal.tenant_id,
        version_number=version_number,
        actor_id=principal.actor_id,
        request_id=_resolve_request_id(None),
        session=db,
    )


@router.delete(
    "/files/{file_id}",
    response_model=VaultFileSummary,
    summary="Delete a Vault file and purge all encrypted ciphertext blobs",
)
def delete_vault_file(
    file_id: UUID,
    principal: AuthenticatedPrincipal = Depends(require_permissions("vault:file:write")),
    db: Session = Depends(get_db),
    service: VaultService = Depends(_get_vault_service),
) -> VaultFileSummary:
    return service.delete_file(
        file_id=file_id,
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        request_id=_resolve_request_id(None),
        session=db,
    )


@router.post(
    "/files/cleanup-expired",
    response_model=VaultCleanupResponse,
    summary="Purge retention-expired Vault files owned by the authenticated tenant",
)
def cleanup_expired_vault_files(
    principal: AuthenticatedPrincipal = Depends(require_permissions("vault:file:write")),
    db: Session = Depends(get_db),
    service: VaultService = Depends(_get_vault_service),
) -> VaultCleanupResponse:
    deleted = service.cleanup_expired_files(
        tenant_id=principal.tenant_id,
        actor_id=principal.actor_id,
        request_id=_resolve_request_id(None),
        session=db,
    )
    return VaultCleanupResponse(tenant_id=principal.tenant_id, deleted_count=deleted)
