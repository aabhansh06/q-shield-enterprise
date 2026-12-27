#!/usr/bin/env bash
# Verified encrypted restore for PostgreSQL 16 + Secure File Vault ciphertext snapshots.
set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <path-to-qshield_backup_TIMESTAMP.tar.gz.enc> [--force]" >&2
  exit 1
fi

ENCRYPTED_IN="$1"
FORCE_FLAG="${2:-}"

: "${QSHIELD_DATABASE_URL:?QSHIELD_DATABASE_URL must be set to the target restore PostgreSQL DSN}"
: "${QSHIELD_VAULT_STORAGE_DIR:?QSHIELD_VAULT_STORAGE_DIR must be set to the target vault directory}"
: "${QSHIELD_BACKUP_ENCRYPTION_KEY:?QSHIELD_BACKUP_ENCRYPTION_KEY must be set}"

if [ "${FORCE_FLAG}" != "--force" ]; then
  echo "Refusing destructive restore without --force confirmation flag." >&2
  exit 1
fi

if [ ! -f "${ENCRYPTED_IN}" ]; then
  echo "Encrypted backup archive not found: ${ENCRYPTED_IN}" >&2
  exit 1
fi

if [ -f "${ENCRYPTED_IN}.sha256" ]; then
  sha256sum --check "${ENCRYPTED_IN}.sha256"
fi

WORK_DIR="$(mktemp -d)"
PASS_FILE="${WORK_DIR}/.passphrase"
cleanup() {
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

printf '%s' "${QSHIELD_BACKUP_ENCRYPTION_KEY}" > "${PASS_FILE}"
chmod 600 "${PASS_FILE}"

BUNDLE_TAR="${WORK_DIR}/bundle.tar.gz"
openssl enc -d -aes-256-cbc -pbkdf2 -iter 600000 \
  -in "${ENCRYPTED_IN}" \
  -out "${BUNDLE_TAR}" \
  -pass "file:${PASS_FILE}"

EXTRACT_DIR="${WORK_DIR}/extracted"
mkdir -p "${EXTRACT_DIR}"
tar -xzf "${BUNDLE_TAR}" -C "${EXTRACT_DIR}"

python3 "${SCRIPT_DIR}/backup_manifest.py" verify \
  --backup-dir "${EXTRACT_DIR}" \
  --manifest "${EXTRACT_DIR}/manifest.json"

DB_DUMP="$(find "${EXTRACT_DIR}" -maxdepth 1 -name 'postgres_*.dump' | head -n 1)"
VAULT_TAR="$(find "${EXTRACT_DIR}" -maxdepth 1 -name 'vault_*.tar.gz' | head -n 1)"

if [ -z "${DB_DUMP}" ] || [ -z "${VAULT_TAR}" ]; then
  echo "Verified manifest is missing expected dump or vault archive files." >&2
  exit 1
fi

pg_restore --clean --if-exists --no-owner --no-privileges --exit-on-error --dbname="${QSHIELD_DATABASE_URL}" "${DB_DUMP}"

mkdir -p "${QSHIELD_VAULT_STORAGE_DIR}"
chmod 700 "${QSHIELD_VAULT_STORAGE_DIR}"
tar -xzf "${VAULT_TAR}" -C "${QSHIELD_VAULT_STORAGE_DIR}"
find "${QSHIELD_VAULT_STORAGE_DIR}" -type d -exec chmod 700 {} +
find "${QSHIELD_VAULT_STORAGE_DIR}" -type f -exec chmod 600 {} +

echo "Database and Vault ciphertext restored and verified cleanly from ${ENCRYPTED_IN}."
