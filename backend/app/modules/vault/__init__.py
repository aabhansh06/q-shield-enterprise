"""Enterprise Crypto-Agile Secure File Vault module.

Allowed module dependencies: crypto_engine, audit.
"""

from app.modules.vault.contracts import (
    DEFAULT_VAULT_MAX_FILE_BYTES,
    MAX_VAULT_FILENAME_LENGTH,
    MAX_VAULT_RETENTION_DAYS,
    VAULT_CHUNK_SIZE_BYTES,
    CreateVaultKeyRequest,
    IntegrityCheckStatus,
    KeyBackendType,
    KeyManagementPort,
    KeyStatus,
    PqcKemBackend,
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
    VaultPort,
    VaultPostureSummary,
    VaultRewrapResult,
    VaultStoragePort,
    VaultVersionStatus,
)
from app.modules.vault.crypto import probe_vault_crypto_capabilities
from app.modules.vault.kms import EnvMasterKeyBackend
from app.modules.vault.repository import VaultRepository
from app.modules.vault.service import VaultService, read_vault_posture_summary
from app.modules.vault.storage import LocalFilesystemVaultStorage

__all__ = [
    "DEFAULT_VAULT_MAX_FILE_BYTES",
    "MAX_VAULT_FILENAME_LENGTH",
    "MAX_VAULT_RETENTION_DAYS",
    "VAULT_CHUNK_SIZE_BYTES",
    "CreateVaultKeyRequest",
    "EnvMasterKeyBackend",
    "IntegrityCheckStatus",
    "KeyBackendType",
    "KeyManagementPort",
    "KeyStatus",
    "LocalFilesystemVaultStorage",
    "PqcKemBackend",
    "RotateVaultKeyRequest",
    "VaultCryptoCapabilities",
    "VaultDecryptedDownload",
    "VaultFileStatus",
    "VaultFileSummary",
    "VaultFileUploadMetadata",
    "VaultFileVersionSummary",
    "VaultIntegrityVerificationResult",
    "VaultKeyReferenceSummary",
    "VaultKeyRotationSummary",
    "VaultPolicyRequirement",
    "VaultPort",
    "VaultPostureSummary",
    "VaultRepository",
    "VaultRewrapResult",
    "VaultService",
    "VaultStoragePort",
    "VaultVersionStatus",
    "probe_vault_crypto_capabilities",
    "read_vault_posture_summary",
]
