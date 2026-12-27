# Production Deployment & Disaster Recovery Runbook

> **Scope**: Controlled production operation of Q-Shield Enterprise as a hardened Modular Monolith (`backend` + `frontend` Nginx reverse proxy + internal PostgreSQL 16 + encrypted Vault ciphertext storage).

## 1. Mandatory Startup Security Gates (Fail-Closed)

When `QSHIELD_ENVIRONMENT=production` (and `QSHIELD_STRICT_STARTUP_VALIDATION=true`), application startup via `validate_production_startup` blocks boot unless all mandatory controls are satisfied:

1. **OIDC / RS256 Bearer Authentication**: `QSHIELD_AUTH_JWKS_URL`, `QSHIELD_AUTH_ISSUER`, and `QSHIELD_AUTH_AUDIENCE` must all be configured, with `https://` for `QSHIELD_AUTH_JWKS_URL`.
2. **Cryptographic Secrets**: `QSHIELD_SECRET_KEY` (>= 32 chars) and `QSHIELD_VAULT_KEK_SECRET` (>= 32 chars) must be provisioned outside source control via vault/KMS/environment secret injection.
3. **Vault Ciphertext Directory**: `QSHIELD_VAULT_STORAGE_DIR` must be explicitly configured. POSIX directory (`0700`) and file (`0600`) permissions are enforced on write.
4. **Transport, Logging & Network Boundaries**:
   - `QSHIELD_DEBUG=false` and `QSHIELD_DB_ECHO=false`
   - `QSHIELD_LOG_FORMAT=json`
   - `QSHIELD_TLS_LAB_ALLOW_PRIVATE_NETWORKS=false`
   - `QSHIELD_TRUSTED_HOSTS` must NOT include `*` or `testserver`
   - `QSHIELD_CORS_ALLOWED_ORIGINS` must use `https://` only and must NOT include `*`

## 2. Database & Migration Procedure

1. Ensure PostgreSQL 16 is reachable on the internal network (`qshield_data`). PostgreSQL must NOT publish port `5432` to the public host interface in production.
2. Connection pooling & timeout defaults (`app/db/session.py`):
   - `QSHIELD_DB_POOL_SIZE=10` (configurable `1..100`)
   - `QSHIELD_DB_MAX_OVERFLOW=20` (`0..100`)
   - `QSHIELD_DB_CONNECT_TIMEOUT_SECONDS=10`
   - `QSHIELD_DB_STATEMENT_TIMEOUT_MS=30000`
3. Execute Alembic migrations in the dedicated one-shot `migrate` service before starting/restarting application workers:

```bash
docker compose --env-file .env.prod -f infra/docker/docker-compose.prod.yml run --rm migrate
```

## 3. Container Stack Deployment

Build and start the production topology (`backend` UID/GID `10001`, `frontend` unprivileged Nginx `nginx-unprivileged`, `read_only: true`, `cap_drop: [ALL]`):

```bash
docker compose --env-file .env.prod -f infra/docker/docker-compose.prod.yml build
docker compose --env-file .env.prod -f infra/docker/docker-compose.prod.yml up -d
```

Verify readiness before routing ingress traffic:
- `GET /health` -> `200 OK`
- `GET /api/v1/health/live` -> `200 OK`
- `GET /api/v1/health/ready` -> `200 OK` (`database: ok`)
- `GET /api/v1/health/modules` -> `200 OK` across all modular monolith contexts

> **TLS Termination Note**: `infra/nginx/nginx.conf` listens on unprivileged port `8080` and sets `Strict-Transport-Security` via backend/upstream HTTPS ingress. Place a TLS 1.3 load balancer/reverse proxy in front of port `8080` or terminate TLS 1.3 on Nginx using mounted read-only certificates. Only enable `QSHIELD_PROXY_HEADERS_ENABLED=true` when `QSHIELD_TRUSTED_PROXY_IPS` lists the exact proxy hop IP(s).

## 4. Observability & Prometheus Scraping

- Endpoint: `GET /api/v1/observability/metrics` (supports `?format=prometheus` default or `?format=json`).
- Authentication: Requires RS256 bearer token carrying `observability:metrics:read`.
- Emitted metrics (zero secrets, tokens, or payloads):
  - `qshield_http_requests_total`
  - `qshield_http_request_duration_seconds` (histogram)
  - `qshield_rate_limited_total`
  - `qshield_audit_events_total`
  - `qshield_audit_failures_total`
  - `qshield_module_operations_total`
- Scrape template: [infra/monitoring/prometheus.yml](../../infra/monitoring/prometheus.yml)

## 5. Centralized Audit Trail & Trust Boundary Model

- All 8 application modules wire `SqlAlchemyAuditService` (`app.modules.audit`) sharing the caller transaction so failed/rolled-back writes never leave orphan audit events.
- PostgreSQL serializes per-tenant sequence allocation with `pg_advisory_xact_lock`.
- Each record computes a deterministic SHA-256 `integrity_hash_sha256` chaining over `tenant_id`, `sequence_number`, UTC timestamp, module, action, resource, outcome, actor, request ID, redacted metadata, and `previous_event_hash_sha256`.
- Verification endpoint: `GET /api/v1/audit/verify` (permission `audit:chain:verify`).
- **Explicit Trust Assumption**: In-database hash chaining detects application-layer mutation, row deletion, or partial field tampering. However, a malicious or compromised **privileged DBA** holding direct write access to PostgreSQL could rewrite an entire suffix chain. For forensic non-repudiation against privileged DBA compromise, periodically anchor `(tenant_id, last_sequence, head_hash_sha256)` to an external WORM object lock store or append-only SIEM outside PostgreSQL's administrative boundary.

## 6. Backup, Recovery & DR Targets (Coordinated DB + Vault)

Vault database metadata (`vault_files`, `vault_file_versions`) MUST stay synchronized with ciphertext blobs in `QSHIELD_VAULT_STORAGE_DIR`.

- **Backup**: Run [infra/scripts/backup.sh](../../infra/scripts/backup.sh) via scheduled systemd/cron timer.
  - Captures `pg_dump --format=custom` + `tar` of Vault ciphertext blobs + SHA-256 `manifest.json` (`infra/scripts/backup_manifest.py`).
  - Encrypts bundle using OpenSSL AES-256-CBC with PBKDF2-HMAC-SHA256 (`600000` iterations) and key `QSHIELD_BACKUP_ENCRYPTION_KEY`.
  - Prunes local archives older than `QSHIELD_BACKUP_RETENTION_DAYS` (default `30`).
- **Restore**: Run [infra/scripts/restore.sh](../../infra/scripts/restore.sh) (`--force`), which verifies archive SHA-256, decrypts, validates `manifest.json` checksums, executes `pg_restore`, restores Vault files with `0700`/`0600` permissions.
- **Automated Verification Drill**: Run [infra/scripts/verify_backup_restore.sh](../../infra/scripts/verify_backup_restore.sh) against an isolated verification database to confirm restoration and `verify_chain` across all tenants.
- **Target Operational Objectives** *(must be benchmarked on production infrastructure during DR drill before SLO commitment)*:
  - Target RPO: **<= 15 minutes** (with scheduled WAL archiving + coordinated encrypted snapshot) / **24 hours** (nightly base backup only).
  - Target RTO: **<= 60 minutes** for DB + Vault restore and readiness verification.

## 7. Incident Response & Troubleshooting

- **Emergency Session Revocation**: Use `POST /api/v1/admin/users/{user_id}/revoke-sessions` (sets `tokens_revoked_before`, rejecting prior JWT `iat` immediately).
- **HTTP 429 Surge**: Review `qshield_rate_limited_total` and verify `QSHIELD_TRUSTED_PROXY_IPS` matches upstream Nginx/LB IP before scaling limits.
- **HTTP 503 on `/api/v1/health/ready`**: Check PostgreSQL network reachability (`qshield_data`), statement timeout saturation, and pool exhaustion.
- **Audit Chain Failure (`verified=false`)**: Capture `broken_sequence` and `broken_event_id`, preserve database snapshot for forensic analysis, and alert security operations immediately.

## 8. Mandatory Pre-Cutover Release Gates

Before declaring production readiness, confirm ALL of the following in the target environment:
1. Live PostgreSQL 16 migration (`alembic upgrade head`, rollback/re-upgrade check) and live integration suite pass.
2. Production container images build cleanly (`docker build`) and pass Trivy `CRITICAL`/`HIGH` vulnerability checks.
3. Live OIDC/JWKS identity provider, KMS/KEK secret injection, and TLS 1.3 ingress verification succeed.
4. `infra/scripts/verify_backup_restore.sh` succeeds in staging against real database and Vault ciphertext volumes.
5. Browser end-to-end smoke check passes behind Nginx reverse proxy with HSTS & CSP verified.
