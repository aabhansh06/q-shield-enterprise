#!/usr/bin/env bash
# Coordinated PostgreSQL 16 + Secure File Vault ciphertext backup with SHA-256 manifest and AES-256-CBC encryption.
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKUP_ROOT="${QSHIELD_BACKUP_DIR:-/var/backups/qshield}"
RETENTION_DAYS="${QSHIELD_BACKUP_RETENTION_DAYS:-30}"
ENVIRONMENT="${QSHIELD_ENVIRONMENT:-production}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"

: "${QSHIELD_DATABASE_URL:?QSHIELD_DATABASE_URL must be set}"
: "${QSHIELD_VAULT_STORAGE_DIR:?QSHIELD_VAULT_STORAGE_DIR must be set}"
: "${QSHIELD_BACKUP_ENCRYPTION_KEY:?QSHIELD_BACKUP_ENCRYPTION_KEY must be set (min 32 chars; never commit)}"

if [ "${#QSHIELD_BACKUP_ENCRYPTION_KEY}" -lt 32 ]; then
  echo "QSHIELD_BACKUP_ENCRYPTION_KEY must be at least 32 characters." >&2
  exit 1
fi

if [ ! -d "${QSHIELD_VAULT_STORAGE_DIR}" ]; then
  echo "Vault ciphertext directory not found: ${QSHIELD_VAULT_STORAGE_DIR}" >&2
  exit 1
fi

mkdir -p "${BACKUP_ROOT}"
chmod 700 "${BACKUP_ROOT}"

WORK_DIR="$(mktemp -d "${BACKUP_ROOT}/.staging-${TIMESTAMP}-XXXXXX")"
PASS_FILE="${WORK_DIR}/.passphrase"
cleanup() {
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

printf '%s' "${QSHIELD_BACKUP_ENCRYPTION_KEY}" > "${PASS_FILE}"
chmod 600 "${PASS_FILE}"

DB_DUMP="${WORK_DIR}/postgres_${TIMESTAMP}.dump"
VAULT_TAR="${WORK_DIR}/vault_${TIMESTAMP}.tar.gz"
MANIFEST="${WORK_DIR}/manifest.json"
BUNDLE_TAR="${WORK_DIR}/qshield_bundle_${TIMESTAMP}.tar.gz"
ENCRYPTED_OUT="${BACKUP_ROOT}/qshield_backup_${TIMESTAMP}.tar.gz.enc"
CHECKSUM_OUT="${ENCRYPTED_OUT}.sha256"

# Custom format allows selective restore; credentials supplied via DSN (avoid printing DSN in logs)
pg_dump --format=custom --no-owner --no-privileges --file="${DB_DUMP}" "${QSHIELD_DATABASE_URL}"

tar -C "${QSHIELD_VAULT_STORAGE_DIR}" -czf "${VAULT_TAR}" .

ALEMBIC_REV="$(alembic -c "${SCRIPT_DIR}/../../backend/alembic.ini" current 2>/dev/null | head -n 1 || echo "unknown")"
python3 "${SCRIPT_DIR}/backup_manifest.py" create \
  --db-dump "${DB_DUMP}" \
  --vault-archive "${VAULT_TAR}" \
  --manifest "${MANIFEST}" \
  --environment "${ENVIRONMENT}" \
  --alembic-revision "${ALEMBIC_REV}"

tar -C "${WORK_DIR}" -czf "${BUNDLE_TAR}" \
  "$(basename "${DB_DUMP}")" \
  "$(basename "${VAULT_TAR}")" \
  "manifest.json"

openssl enc -aes-256-cbc -pbkdf2 -iter 600000 -salt \
  -in "${BUNDLE_TAR}" \
  -out "${ENCRYPTED_OUT}" \
  -pass "file:${PASS_FILE}"

chmod 600 "${ENCRYPTED_OUT}"
sha256sum "${ENCRYPTED_OUT}" > "${CHECKSUM_OUT}"
chmod 600 "${CHECKSUM_OUT}"

# Prune expired encrypted backups and checksums safely
find "${BACKUP_ROOT}" -maxdepth 1 -type f \( -name 'qshield_backup_*.tar.gz.enc' -o -name 'qshield_backup_*.tar.gz.enc.sha256' \) -mtime +"${RETENTION_DAYS}" -delete

echo "Backup completed cleanly: ${ENCRYPTED_OUT}"
