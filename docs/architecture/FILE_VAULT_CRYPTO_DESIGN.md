# Enterprise Crypto-Agile Secure File Vault Design

## 1. Architecture & Module Boundary

`app.modules.vault` provides tenant-isolated envelope encryption, key-encryption key (KEK) lifecycle management, ciphertext-only object storage, and streaming integrity verification. Registered in `MODULE_BOUNDARIES` owning `vault_key_references`, `vault_key_rotation_events`, `vault_files`, and `vault_file_versions`, `vault` depends exclusively on `crypto_engine` and `audit.contracts`.

## 2. Cryptographic Envelope Design

- **Bulk Authenticated Encryption**: Streaming 64 KiB chunked `AES-256-GCM` (`cryptography` library) with a fresh CSPRNG 256-bit DEK (`os.urandom(32)`) per upload and a fresh 64-bit random nonce prefix (`os.urandom(8)`) combined with a monotonic 32-bit chunk counter (`chunk_index`).
- **Chunk & Wrap AAD Binding**: Every chunk AEAD tag binds `tenant_id`, `file_id`, `version_number`, `chunk_index`, `is_final`, `aead=AES-256-GCM`, `protection_mode`, and `key_reference_id`, preventing chunk reordering, truncation, extension, or cross-tenant splice attacks. DEK wrapping binds `(tenant_id, key_id, key_version, file_id, version_number)`.
- **Runtime PQC Probing & Anti-Downgrade**: `probe_vault_crypto_capabilities()` probes actual runtime libraries (`cryptography` / `OpenSSL` / optional `PqcKemBackend` for `ML-KEM-768` & hybrid `X25519MLKEM768`). In this runtime (`cryptography 51.0.1` + OpenSSL `3.0.18`), `ML-KEM-768` is accurately reported unavailable (`ml_kem_768_supported=False`). Requests or policies specifying `hybrid_required` or `pqc_required` fail closed cleanly without silent downgrade, and classical-wrapped `AES-256-GCM` is strictly classified `quantum_vulnerable` via `CryptoEnginePort`.

## 3. Key Management & Storage Lifecycle

- **KEK / DEK Separation**: `KeyManagementPort` (`EnvMasterKeyBackend`) derives per-tenant KEKs via `HKDF-SHA256` from `QSHIELD_VAULT_KEK_SECRET`, failing closed if unconfigured or below 32 bytes. External KMS backends (`aws_kms`, `hashicorp_vault`, `pkcs11_hsm`) fail closed cleanly until configured. Raw DEKs and private/master keys are never persisted in DB tables.
- **Rotation & Dependent-Key Protection**: Key rotation preserves older `ROTATED` key versions for legitimate historical decryption, supports transactional DEK rewrap across active versions, and enforces `ON DELETE RESTRICT` + explicit dependency checks before retiring keys.
- **Ciphertext-Only Storage**: `LocalFilesystemVaultStorage` resolves canonical paths under `QSHIELD_VAULT_STORAGE_DIR`, rejects path traversal/malicious filenames, stages ciphertext frames in `.staging/`, atomically promotes on commit, and removes staged fragments immediately on error/abort without ever writing plaintext to disk.
