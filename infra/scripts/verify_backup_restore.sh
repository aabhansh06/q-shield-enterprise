#!/usr/bin/env bash
# Non-destructive DR verification drill against an isolated verification database & vault directory.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [ "$#" -lt 1 ]; then
  echo "Usage: $0 <path-to-encrypted-backup>" >&2
  exit 1
fi

ENCRYPTED_ARCHIVE="$1"
: "${QSHIELD_DR_VERIFY_DATABASE_URL:?Set an isolated verification database DSN}"
: "${QSHIELD_BACKUP_ENCRYPTION_KEY:?QSHIELD_BACKUP_ENCRYPTION_KEY must be set}"

TEMP_VAULT="$(mktemp -d)"
cleanup() {
  rm -rf "${TEMP_VAULT}"
}
trap cleanup EXIT

QSHIELD_DATABASE_URL="${QSHIELD_DR_VERIFY_DATABASE_URL}" \
QSHIELD_VAULT_STORAGE_DIR="${TEMP_VAULT}" \
  "${SCRIPT_DIR}/restore.sh" "${ENCRYPTED_ARCHIVE}" --force

python3 - <<'PY'
import os
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session
from app.modules.audit import SqlAlchemyAuditService

engine = create_engine(os.environ["QSHIELD_DR_VERIFY_DATABASE_URL"])
with Session(engine) as session:
    tenants = session.scalars(text("SELECT DISTINCT tenant_id FROM audit_events")).all()
    svc = SqlAlchemyAuditService(session)
    for tenant_id in tenants:
        res = svc.verify_chain(tenant_id=tenant_id)
        assert res.verified, f"DR verify failed audit hash chain for tenant={tenant_id}: {res.failure_reason}"
    print(f"DR verification succeeded cleanly across {len(tenants)} audited tenant(s).")
PY
