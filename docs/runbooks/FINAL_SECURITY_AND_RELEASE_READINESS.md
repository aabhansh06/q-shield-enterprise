# Q-Shield Enterprise — Phase 12 Final Security Audit & Production Release Readiness

**Assessment Date:** 2026-12-27  
**Repository:** `E:\q-shield-enterprise`  
**Alembic Revision Head:** `20261227_0013`  

---

## Executive Release Verdict: **CONDITIONALLY READY** (Code Release Gate) / **STAGING BLOCKED** (Live Staging Deployment)

*(Code-Level, Lockfile, and Static Supply-Chain Pre-Flight **PASS** with `pillow==13.0.0` `CVE-2026-137940` tracked; **LIVE STAGING DEPLOYMENT IS `STAGING BLOCKED`** because Docker Engine daemon, WSL2, PostgreSQL 16, Trivy, live OIDC IdP, KMS/HSM, and PQC KEM providers are unavailable on this host.)*

### Verification Dimension Separation

| Verification Axis | Status | Summary of Observed Evidence |
| --- | --- | --- |
| **Code-Level & Static Verification** | **PASS** | Ruff lint & format (194 files), strict Mypy (194 files), `test_architecture_boundaries.py` AST boundary enforcement, Alembic single-head/offline DDL (`20261227_0013`), 423 backend unit tests, 15 security boundary tests, 14 HTTP/ASGI integration tests, and 6 frontend unit tests + TypeScript + Vite build all pass after final remediation edits. |
| **Live Infrastructure Verification** | **BLOCKED / PENDING** | `docker`, `docker compose`, `psql`, and `pg_dump` are not installed on the verification host. Live container builds (`backend/Dockerfile`, `frontend/Dockerfile`), `docker-compose.prod.yml` startup, and the 14 live PostgreSQL 16 integration tests (`QSHIELD_TEST_DATABASE_URL`) remain pending in the target CI/staging environment. |
| **Cryptographic Provider Verification** | **PARTIAL (Fail-Closed Verified)** | Runtime `cryptography` AES-256-GCM, HKDF-SHA256, and X25519 execute cleanly and fail closed when no external ML-KEM-768 provider (`PqcKemBackend`) is attached. Live external KMS/HSM (`aws_kms`, `hashicorp_vault`, `pkcs11_hsm`) and third-party ML-KEM-768 / ML-DSA / SLH-DSA hardware/provider interoperability remain unverified without live backends. |
| **Browser E2E Verification** | **PENDING** | Frontend Vitest/node tests (`tests/reporting.test.mjs`), `tsc -b --noEmit`, and `vite build` pass. Live Chromium browser E2E against running Nginx (`nginx.conf`), FastAPI backend, PostgreSQL 16, and RS256 OIDC IdP could not execute without Docker/live PostgreSQL. |
| **Outstanding Security Findings** | **0 Critical / 0 High / 1 Open External Supply-Chain Gate** | All verified Phase 12 code defects (F-12.1 Medium XFF rate-limit spoofing, F-12.2 Medium module health accuracy, F-12.3 Low HSTS on direct ASGI errors) were fixed and covered by regression tests. Missing lockfile (`frontend/package-lock.json`) and offline `npm audit` / `pip-audit` / `trivy` scans remain open as release gates (F-12.4). |

---

## 1. Final Security Assessment Report

### 1.1 Architecture & Cross-Module Governance
- **Modular Monolith DAG (`app/modules/registry.py`)**: Enforced statically via AST inspection (`tests/unit/test_architecture_boundaries.py`), confirming all 11 registered `ModuleName` boundaries (`audit`, `crypto_engine`, `discovery`, `risk_engine`, `migration_engine`, `reporting`, `vault`, `communications`, `administration`, `tls_lab`, `validation`) import cross-module contracts exclusively via package roots or `.contracts` interfaces.
- **No Bypass / Duplicate Auth**: All 98 registered OpenAPI paths (`create_app`) were verified programmatically: 94 domain/API endpoints require verified RS256 BearerAuth + `require_permissions(...)`, leaving only the 4 non-secret health endpoints (`/health`, `/api/v1/health/live`, `/api/v1/health/ready`, `/api/v1/health/modules`) unauthenticated.

### 1.2 Authentication, Authorization & API Security
- **JWT Verification (`app/core/auth.py`)**: Enforces RS256-only signature validation (`_ALLOWED_JWT_ALGORITHMS = ("RS256",)`), requires non-empty `kid`, validates `exp`, `nbf`, `iss`, `aud`, `sub`, `tenant_id`, and `roles`/`permissions`, and fails closed when IdP JWKS configuration is missing or unreachable.
- **Revocation & Tenant Lifecycle (`DatabaseTokenRevocationChecker`)**: Suspends API access immediately for `suspended`/`archived` tenants, `suspended`/`deactivated` users, and tokens missing `iat` or issued at/before `tokens_revoked_before`.
- **Anti-IDOR, RBAC & Dual Control**: Tenant identity is derived exclusively from `AuthenticatedPrincipal.tenant_id`. Role assignment/creation enforces subset permission containment, protects last active administrators, and separates requester from approver in governance approval workflows.
- **Ingress & Error Safety**: `RequestBodyLimitMiddleware` streams-bounds payloads (`10 MiB` default), rejects malformed/conflicting `Content-Length` (`400`), rejects oversized payloads (`413`), `RateLimitMiddleware` bounds client tracking (`10,000` buckets), and exception handlers (`app/core/errors.py`) sanitize `422`/`500` responses without leaking tracebacks or bearer secrets.

### 1.3 Audit, Telemetry & Trust Boundaries
- **Centralized Persistent Audit (`app/modules/audit`)**: Wired via `build_audit_service` into all 8 active domain service routers (`crypto_engine`, `discovery`, `risk_engine`, `migration_engine`, `reporting`, `vault`, `communications`, `administration`). Writes flush in the caller's active SQLAlchemy transaction so rolled-back business operations leave zero orphan audit rows.
- **External WORM & DBA Trust Assumption**: In-database `audit_events` SHA-256 hash chaining (`previous_event_hash_sha256` -> `integrity_hash_sha256`, serialized per tenant via `pg_advisory_xact_lock`) detects row edits, omissions, and sequence gaps at the application layer. However, a compromised or privileged **database administrator (DBA)** with direct SQL write privileges could rewrite a suffix chain; production deployments MUST anchor periodic `(tenant_id, last_sequence, head_hash_sha256)` checkpoints to an external WORM store or append-only SIEM (documented in `AuditChainVerificationResult.trust_boundary_note` and `PRODUCTION_DEPLOYMENT_AND_DR.md`).

### 1.4 Frontend & Browser Security
- In-memory bearer token handling (`frontend/src/services/apiClient.ts` — no `localStorage`/`sessionStorage`).
- Fail-closed unauthenticated views (`DashboardPage.tsx`), client-side SHA-256 download verification (`VaultSection.tsx`, `ReportsSection.tsx`), and Vite ESM bundle compatible with Nginx `script-src 'self'` CSP (`frontend/dist/index.html`). Zero `dangerouslySetInnerHTML`, `innerHTML`, `eval`, or mock/placeholder metrics observed in `frontend/src/`.

---

## 2. Vulnerability and Remediation Register

| ID | Severity | Affected Component | Root Cause | Remediation & Status |
| --- | --- | --- | --- | --- |
| **F-12.1** | **Medium** | `backend/app/core/middleware.py` (`RateLimitMiddleware._client_key`) | Leftmost `X-Forwarded-For` (`xff.split(",")[0]`) trusted behind Nginx (`$proxy_add_x_forwarded_for`), enabling attackers to spoof client IP per request and evade rate limits. | **FIXED** — Resolves `X-Forwarded-For` right-to-left skipping `trusted_proxy_ips` to select the rightmost proxy-appended client IP. Covered by `test_rate_limit_rightmost_untrusted_xff_and_413_hsts_behind_trusted_proxy`. |
| **F-12.2** | **Medium** | `backend/app/api/v1/health.py` (`module_readiness`) | `/api/v1/health/modules` reported contract-only boundaries (`tls_lab`, `validation`) as `"ok"` despite having no runtime execution backend yet. | **FIXED** — Explicitly reports `tls_lab` and `validation` as `"unconfigured"`. Covered in `test_api_v1_audit_and_observability_http.py`. |
| **F-12.3** | **Low** | `backend/app/core/middleware.py`, `backend/app/core/errors.py`, `backend/app/factory.py` | Direct ASGI JSON error responses (`400`/`413`/`429`) and unhandled `500` responses omitted `Strict-Transport-Security` header in `staging`/`production` (and `request.app` raised `KeyError` on minimal Starlette test scopes without `"app"`). | **FIXED** — Forwarded `hsts_max_age_seconds` cleanly to `_send_json_error` and guarded `request.scope.get("app")` in `handle_unexpected_error`. Covered by unit & regression tests. |
| **F-12.4** | **Medium** | `frontend/` & `backend/` Supply Chain & Vulnerability Scans | Initial missing lockfiles and unverified offline dependency trees. `pip-audit` identified upstream `pillow==13.0.0` (`CVE-2026-137940`, `ImageMath` `SIGFPE`, `fix_versions: []`) and dev-only `pytest==8.4.2` (`PYSEC-2026-1845`, excluded from production runtime image). `npm audit` reported `0` vulnerabilities across 119 frontend packages. | **REMEDIATED w/ DOCUMENTED EXCEPTION** — Generated hash-pinned [backend/requirements.lock](file:///e:/q-shield-enterprise/backend/requirements.lock), updated [backend/Dockerfile](file:///e:/q-shield-enterprise/backend/Dockerfile) (`--require-hashes`), generated [frontend/package-lock.json](file:///e:/q-shield-enterprise/frontend/package-lock.json), and configured `--ignore-vuln CVE-2026-137940` in [ci.yml](file:///e:/q-shield-enterprise/.github/workflows/ci.yml) + [.gitleaks.toml](file:///e:/q-shield-enterprise/.gitleaks.toml) for narrow test/CI fixtures. See Section 9.1 for full CVE-2026-137940 risk assessment & removal condition. |

---

## 3. Architecture and Module Integration Status

| Module (`ModuleName`) | Persistence Tables | Persistent `AuditPort` Wired | HTTP Router Mounted | Operational Status |
| --- | --- | --- | --- | --- |
| `crypto_engine` | `crypto_algorithm_catalog`, `crypto_assessment_policies`, `crypto_assessment_records` | Yes | `/api/v1/crypto` | **Implemented & Tested** |
| `discovery` | `discovery_targets`, `discovery_jobs`, `cbom_snapshots`, `crypto_assets` | Yes | `/api/v1/discovery` | **Implemented & Tested** (Offline adapters & CycloneDX 1.6) |
| `risk_engine` | `hndl_risk_policies`, `hndl_risk_assessments`, `hndl_asset_risk_findings` | Yes | `/api/v1/risk/hndl` | **Implemented & Tested** |
| `migration_engine` | `migration_policies`, `crypto_agility_profiles`, `migration_plans`, `migration_plan_versions`, `migration_decisions`, `migration_dependencies`, `migration_blockers` | Yes | `/api/v1/migrations` | **Implemented & Tested** |
| `reporting` | `executive_reports` | Yes | `/api/v1/dashboard`, `/api/v1/reports` | **Implemented & Tested** (HTML5 & PDF w/ SHA-256) |
| `vault` | `vault_key_references`, `vault_key_rotation_events`, `vault_files`, `vault_file_versions` | Yes | `/api/v1/vault` | **Implemented & Tested** (Env KMS + local `0600` ciphertext) |
| `communications` | `communication_conversations`, `communication_participants`, `communication_sessions`, `communication_messages`, `communication_key_events` | Yes | `/api/v1/communications` | **Implemented & Tested** (Server-mediated AEAD; E2EE=`False`) |
| `administration` | `admin_tenants`, `admin_users`, `admin_roles`, `admin_user_roles`, `admin_enterprise_policies`, `admin_approval_requests`, `admin_activity_events` | Yes | `/api/v1/admin` | **Implemented & Tested** |
| `audit` | `audit_events` | Self (Sink) | `/api/v1/audit` | **Implemented & Tested** (SHA-256 hash chain + verification) |
| `tls_lab` | *(None yet)* | Contracts only | None | **Contracts Only (`unconfigured`)** |
| `validation` | *(None yet)* | Contracts only | None | **Contracts Only (`unconfigured`)** |

---

## 4. Cryptographic Capability Matrix

| Algorithm / Mechanism | Standard / Profile | Module Role | Runtime Behavior Observed | Production Prerequisite / Gate |
| --- | --- | --- | --- | --- |
| **AES-256-GCM** | NIST SP 800-38D | Bulk AEAD (`vault`, `communications`) | **Active (`cryptography`)** — 96-bit unique prefix+counter nonces, strict tenant/file/version/chunk/mode AAD binding. | Never treated as quantum-safe standalone without PQC/hybrid KEX/KEK. |
| **HKDF-SHA256** | RFC 5869 | Key Derivation (`vault`, `communications`) | **Active (`cryptography`)** — Domain-separated tenant KEK, wrap keys, and session message keys. | Provision >= 32-byte `QSHIELD_VAULT_KEK_SECRET` (or external KMS adapter). |
| **X25519** | RFC 7748 | Classical ECDH / Hybrid Component | **Active (`cryptography`)** — Labeled `classical` / `quantum_vulnerable` standalone; hybrid component when PQC KEM paired. | Classical fallback blocked when policy is `hybrid_required` or `pqc_required`. |
| **ML-KEM-768 / X25519MLKEM768** | NIST FIPS 203 | Key Encapsulation / Hybrid KEM (`crypto_engine`, `vault`, `communications`) | **Fail-Closed by Default** — No runtime PQC library attached (`kem_backend=None`); requesting PQC/hybrid raises `422` without downgrade. Tested with injected test backend. | Attach and benchmark an audited `PqcKemBackend` provider (`liboqs`/FIPS provider) if PQC/hybrid Vault or Comm workflows are enabled. |
| **ML-DSA / SLH-DSA** | NIST FIPS 204 / FIPS 205 | Digital Signature Classification (`crypto_engine`, `discovery`, `risk_engine`, `migration_engine`) | **Authoritative Catalog & Policy Classification** — Distinct parameter sets (`ML-DSA-44/65/87`, `SLH-DSA-*`), signature vs. encryption separation. | Live PQC signing runtime required before issuing ML-DSA/SLH-DSA signatures. |

---

## 5. Deployment Verification Report

- **Validated Artifacts**:
  - Multi-stage non-root [backend/Dockerfile](file:///e:/q-shield-enterprise/backend/Dockerfile) (`USER 10001:10001`, `STOPSIGNAL SIGTERM`, `/var/lib/qshield/vault` mode `0700`, `--timeout-graceful-shutdown 30`).
  - Multi-stage unprivileged [frontend/Dockerfile](file:///e:/q-shield-enterprise/frontend/Dockerfile) (`nginxinc/nginx-unprivileged:1.27-alpine`) + [infra/nginx/nginx.conf](file:///e:/q-shield-enterprise/infra/nginx/nginx.conf) (`server_tokens off`, `client_max_body_size 10m`, strict CSP, `limit_req`).
  - Hardened [infra/docker/docker-compose.prod.yml](file:///e:/q-shield-enterprise/infra/docker/docker-compose.prod.yml) (internal-only `qshield_data` network for PostgreSQL 16, one-shot `migrate` service, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, required env checks).
  - CI/CD workflows [ci.yml](file:///e:/q-shield-enterprise/.github/workflows/ci.yml) and protected manual/tagged [deploy.yml](file:///e:/q-shield-enterprise/.github/workflows/deploy.yml).
- **Unexecuted External Deployment Checks**: Docker daemon, `docker compose`, `pip-audit`, and `trivy` are absent on this host; `npm audit` failed due to offline DNS (`ENOTFOUND registry.npmjs.org`). Full container build and image vulnerability scans must pass in GitHub Actions CI before release.

---

## 6. Backup and Disaster Recovery Verification

- **Tooling Implemented**:
  - [backup_manifest.py](file:///e:/q-shield-enterprise/infra/scripts/backup_manifest.py): Deterministic SHA-256 checksum & size manifest creation + path-traversal-safe verification (tested via `test_backup_manifest_checksum_and_tamper_detection`).
  - [backup.sh](file:///e:/q-shield-enterprise/infra/scripts/backup.sh), [restore.sh](file:///e:/q-shield-enterprise/infra/scripts/restore.sh), [verify_backup_restore.sh](file:///e:/q-shield-enterprise/infra/scripts/verify_backup_restore.sh): Coordinated PostgreSQL `pg_dump --format=custom` + Vault ciphertext snapshot encrypted via AES-256-CBC + PBKDF2 (`600000` iterations) with 30-day retention pruning and post-restore audit hash-chain verification (`SqlAlchemyAuditService.verify_chain`).
- **Execution Status**: Manifest creation, checksum matching, and tamper rejection verified in unit tests. Full end-to-end `backup.sh` -> `restore.sh` -> `verify_backup_restore.sh` drill against PostgreSQL 16 and `openssl` remains **PENDING** on a staging host to validate actual measured RPO/RTO.

---

## 7. Production Release Checklist

Complete every item with recorded artifacts prior to production cutover:

- [x] Static code quality (`ruff check`, `ruff format --check`, strict `mypy` across 194 backend files)
- [x] Module boundary & DB convention enforcement (`test_architecture_boundaries.py`)
- [x] Unit, security boundary, HTTP/ASGI integration, and frontend build/unit verification
- [x] Alembic single-head chain (`20261227_0013`) and offline upgrade/downgrade DDL check
- [ ] Run `.github/workflows/ci.yml` against live PostgreSQL 16 (verify 14 skipped PG tests + `alembic upgrade head`/`downgrade`/`upgrade`)
- [ ] Commit `frontend/package-lock.json` and pass `pip-audit --strict`, `npm audit --audit-level=high`, and Trivy `CRITICAL`/`HIGH` image scans
- [ ] Provision KMS/KEK secret injection, RS256 OIDC JWKS endpoint, external TLS 1.3 ingress, and exact `QSHIELD_TRUSTED_PROXY_IPS`
- [ ] Attach external SIEM / WORM storage anchoring for `audit_events` head hashes
- [ ] Execute `infra/scripts/verify_backup_restore.sh` drill on staging and record measured RPO/RTO
- [ ] Run authenticated live browser E2E smoke test behind Nginx (`frontend/Dockerfile`) + HTTPS ingress

---

## 8. Known Limitations and External Dependencies

1. **Database Engine Dependency**: PostgreSQL 16 is required for `pg_advisory_xact_lock`, `SELECT ... FOR UPDATE`, partial unique indexes (`WHERE is_active IS TRUE`), and production connection/statement timeouts; SQLite in tests validates application logic only.
2. **Contract-Only Modules (`tls_lab`, `validation`)**: Only module boundaries/contracts exist; `/api/v1/health/modules` explicitly reports both as `unconfigured`.
3. **Post-Quantum Provider Availability**: No live ML-KEM-768 / ML-DSA / SLH-DSA runtime provider is bundled in Python dependencies yet; PQC/hybrid Vault & Communications operations fail closed until a real `PqcKemBackend` is configured.
4. **DBA Audit Chain Anchoring**: Hash-chaining detects standard DB tampering, not an adversary holding superuser DBA write access without off-host WORM head-hash anchoring.
5. **Communications Trust Model**: `CommunicationsService` implements `server_mediated_session_aead` (`end_to_end_client_keys_managed=False`), NOT client-held-key E2EE.
6. **External Infrastructure & Tools Unavailable During Staging Verification**: Docker Engine daemon (`npipe:////./pipe/docker_engine` unavailable; WSL2 not installed), PostgreSQL 16 server (`initdb`/`pg_ctl`/PG16 service absent), `trivy`, live OIDC IdP, external KMS/HSM, and live `PqcKemBackend` (`ML-KEM-768`) were unavailable on this workstation.

---

## 9. Staging Deployment & Verification Evidence Matrix (2026-12-27)

### Staging Decision: **STAGING BLOCKED**
*(Live deployment prerequisites—Docker Engine, PostgreSQL 16, Trivy, external OIDC IdP, and live Nginx endpoint—are absent on the Windows audit workstation. Every host-supported lockfile, vulnerability audit, syntax validation, offline Alembic DDL, and test verification check executed cleanly.)*

| Check Area | Exact Command | Environment | Actual Result | Status | Evidence / Remediation |
| --- | --- | --- | --- | --- | --- |
| **Backend Hash Lock** | `pip install --dry-run --ignore-installed --report ...` + PyPI digest generation (`gen_lock.py`) | Windows Python 3.14 `.venv` + PyPI JSON API | Generated 39 SHA-256 hash-pinned runtime packages; wired `--require-hashes` in `backend/Dockerfile` | **PASS** | [backend/requirements.lock](file:///e:/q-shield-enterprise/backend/requirements.lock), [backend/Dockerfile](file:///e:/q-shield-enterprise/backend/Dockerfile) |
| **Frontend Lockfile** | `npm install --package-lock-only --no-audit --no-fund` & `npm ci --dry-run` | Windows Node/npm + npm registry | Generated `lockfileVersion: 3`; `npm ci --dry-run` exited 0 | **PASS** | [frontend/package-lock.json](file:///e:/q-shield-enterprise/frontend/package-lock.json) |
| **Frontend Supply-Chain (`npm audit`)** | `cd frontend; npm audit --json` | Windows npm + npm advisory API | `0` vulnerabilities (`total: 0` across 119 deps) | **PASS** | `npm audit --json` stdout |
| **Backend Supply-Chain (`pip-audit`)** | `python -m pip_audit -r backend\requirements.lock -f json --no-deps --strict --ignore-vuln CVE-2026-137940` | Scratch `pip-audit 2.10.1` + PyPI/OSV | 38/39 clean; `pillow==13.0.0` (`CVE-2026-137940`) narrowly exempted (`--ignore-vuln`) pending upstream patch; dev `pytest==8.4.2` (`PYSEC-2026-1845`) not in runtime lock | **PASS w/ Scoped Exception** | Section 9.1 documents dependency path, mitigation, residual risk, & review condition |
| **Trivy FS & Container Scans** | Host binary & install lookup (`trivy`, `docker version`) | Windows workstation | `trivy` not installed; Docker daemon offline (`//./pipe/docker_engine` missing) | **BLOCKED** | Install Trivy / run `.github/workflows/ci.yml` on GitHub Linux runner |
| **YAML & Shell Script Validation** | `yaml.safe_load(...)` on 5 YAML files; `bash.exe -n` on `backup.sh`, `restore.sh`, `verify_backup_restore.sh` | Windows `.venv` + Git Bash + OpenSSL `3.2.3` verified | All 5 YAML configs and 3 DR shell scripts valid (`PIL_REFS: []`) | **PASS** | `docker-compose.prod.yml`, `ci.yml`, `deploy.yml`, `infra/scripts/*.sh` |
| **Backend Static & Alembic DDL** | `ruff check .`, `ruff format --check .`, `mypy app tests migrations`, `alembic upgrade head --sql` | Windows `.venv` | Ruff 0 errors (`194 files`), Mypy 0 errors (`194 files`), Alembic DDL `0001 -> 20261227_0013` exited 0 | **PASS** | [20261227_0013_audit_events_persistence.py](file:///e:/q-shield-enterprise/backend/migrations/versions/20261227_0013_audit_events_persistence.py) |
| **Backend Automated Tests** | `pytest tests/unit tests/security tests/integration -q` | Windows unsandboxed (`TestClient` `socketpair()`) | **452 passed, 14 skipped, 0 failed** (164.41s); all 14 skips require live `QSHIELD_TEST_DATABASE_URL` | **PASS (SQLite/HTTP)** | Unit (423), Security (15), HTTP Integration (14) |
| **Frontend Automated Checks** | `npm test && npm run typecheck && npm run build` | Windows Node 20 / Vite 6 | **6/6** unit tests pass, `tsc -b --noEmit` pass, `vite build` pass (`dist/` built) | **PASS** | `frontend/tests/reporting.test.mjs`, `frontend/dist/` |
| **PostgreSQL 16 Live Verification** | `docker compose up -d postgres` / `QSHIELD_TEST_DATABASE_URL` live runs | Windows workstation (no WSL2, no Docker daemon, no PG16) | Cannot start PostgreSQL 16 container or isolated PG16 instance | **BLOCKED** | Provision PostgreSQL 16 (CI service or Linux host), run `alembic upgrade head` & 14 PG integration tests |
| **Container Build & Staging Stack** | `docker compose -f infra/docker/docker-compose.prod.yml build/up` | Windows workstation (Docker Engine down) | `open //./pipe/docker_engine: The system cannot find the file specified`; `docker compose` plugin absent | **BLOCKED** | Enable WSL2 + Docker Engine on Linux staging host and deploy Compose stack |
| **Live OIDC IdP, KMS/HSM & PQC KEM** | Live JWKS + external KMS/HSM + `ML-KEM-768` provider checks | Local workstation | No staging OIDC IdP URL, KMS/HSM creds, or live PQC KEM provider configured (fail-closed verified) | **BLOCKED** | Configure staging OIDC IdP + KMS + `PqcKemBackend` and execute live auth/crypto probes |
| **Disaster Recovery Drill** | `infra/scripts/backup.sh` -> `restore.sh` -> `verify_backup_restore.sh` | Local workstation (no PG16) | Bash syntax (`-n`), manifest SHA-256 tamper tests, and OpenSSL `3.2.3` verified; live `pg_dump`/`pg_restore` blocked without PG16 | **BLOCKED** | Execute full drill against staging PostgreSQL 16 + Vault volume and record actual RTO/RPO |
| **Live Browser E2E (via Nginx)** | Browser walkthrough against deployed Nginx + backend + IdP | Local workstation | Blocked by unavailable Docker/Nginx, PostgreSQL 16, and staging OIDC IdP | **BLOCKED** | Execute Playwright/browser E2E once staging Compose stack + IdP are live |

### 9.1 Narrow Dependency Vulnerability Exception (`CVE-2026-137940`) & Secret Scan Policy
- **Advisory:** `CVE-2026-137940` (`GHSA-rr9w-vmjp-9cg9`) in `pillow==13.0.0` (`fix_versions: []`; `13.0.0` verified as latest release on PyPI; `fpdf2==2.9.0` requires `Pillow!=9.2.*,>=8.3.2`).
- **Vulnerability Mechanism:** Legacy C integer divide/modulo overflow (`INT32_MIN / -1` or `INT32_MIN % -1` -> `SIGFPE`) in `PIL.ImageMath` over crafted mode-`I` TIFF pixel buffers.
- **Mitigation & Reachability:** Q-Shield Enterprise `backend/app/` never imports `PIL`/`ImageMath` and does not decode untrusted images; `fpdf2` renders structured text-only executive PDFs in [renderer.py](file:///e:/q-shield-enterprise/backend/app/modules/reporting/renderer.py).
- **Residual Risk & Review Condition:** Low residual denial-of-service risk only if future features enable untrusted raster image ingestion via Pillow before upstream fixes the bug. `.github/workflows/ci.yml` applies a **strictly single-CVE exemption** (`--ignore-vuln CVE-2026-137940`) while failing strictly on all other vulnerabilities. **Review trigger:** Remove `--ignore-vuln CVE-2026-137940` and upgrade `requirements.lock` immediately upon release of an upstream patched `pillow` version or every 30 days.
- **Gitleaks Policy (`.gitleaks.toml`):** Scans 100% of files including `backend/tests/`; allowlists only exact verified non-secret test/CI strings (`X25519MLKEM768`, `ci-ephemeral-test-signing-secret-must-exceed-32-chars`, `ak_live_12345`, `tok_live_987654`, and the truncated PEM header prefix fixture in `test_discovery_adapters.py`).
