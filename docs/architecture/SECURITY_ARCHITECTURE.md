# Security Architecture — Q-Shield Enterprise

## 1. Security Posture & Design Principles

Q-Shield Enterprise is a security assessment platform; a compromise or false assurance in the platform undermines trust in the enterprise cryptographic inventory and migration decisions it supports. Accordingly, the foundation enforces:

- **Fail-Closed Defaults**: Missing secrets, invalid environment settings, or unreachable database dependencies cause explicit startup failure or `503 Service Unavailable` readiness status rather than silent fallback.
- **No Fake Security Claims**: Readiness probes execute real database checks (`SELECT 1`). No placeholder scan endpoints or fabricated quantum-safety ratings are exposed.
- **Least Privilege & Deny-by-Default**: CORS origins default to empty (`[]`), private network probing in `tls_lab` defaults to disabled (`tls_lab_allow_private_networks = False`), and production debug mode is rejected at startup.
- **Defense in Depth**: Strict Pydantic validation at all ingress boundaries, SQLAlchemy parameterized queries, secure HTTP headers, structured redacting logging, and sanitized error responses.

## 2. Trust Boundaries

```text
[Untrusted User / Browser]
         |
         |  TB-1: Public / Corporate TLS Ingress (Reverse Proxy / Nginx)
         v
[React SPA] ---> [FastAPI API Gateway (/api/v1)]
                        |
                        |  TB-2: Schema Validation, Request-ID, AuthN/AuthZ (future)
                        v
             [Domain Modules (Modular Monolith)]
               |          |                |
      TB-3: DB |          | TB-4: Secrets  | TB-5: Outbound Network Egress
               v          v                v
        [PostgreSQL]  [Vault / KMS / HSM]  [TLS Lab / Discovery Targets]
```

| Boundary | Description | Controls Required |
| --- | --- | --- |
| **TB-1: Client -> Reverse Proxy -> API** | Untrusted HTTP clients and browsers | TLS termination at proxy, strict CORS allowlist, security response headers (`nosniff`, `DENY`, `no-referrer`, `no-store`), reverse-proxy & ASGI request body size caps (`QSHIELD_MAX_REQUEST_BODY_BYTES`, default 10 MiB; matching reverse-proxy limit such as Nginx `client_max_body_size 10m;`), rate limits. |
| **TB-2: API -> Domain Modules** | Request payloads & headers crossing into business logic | Pydantic v2 strict validation, `X-Request-ID` format validation, centralized exception mapping, future RBAC enforcement per module operation. |
| **TB-3: Backend -> PostgreSQL** | Persistent state and audit logs | Parameterized SQLAlchemy queries, dedicated DB role, TLS-encrypted DB connections in staging/production, no credentials in code or logs. |
| **TB-4: Backend -> Secret & Key Sources** | `QSHIELD_SECRET_KEY`, `QSHIELD_DATABASE_URL`, KEM decapsulation keys, signing keys | Loaded exclusively from Vault/KMS/HSM (production) or environment secrets (dev), wrapped in `SecretStr`, validated for strength in non-dev environments, never serialized or logged. |
| **TB-5: `tls_lab` / `discovery` -> Targets** | Outbound TCP/TLS probes to external or lab hosts | SSRF protection: block loopback, link-local (`169.254.0.0/16`), RFC1918 private ranges, and non-global IPs by default; explicit target allowlisting, strict timeouts, and provider capability verification before implementation. |

## 3. Trust Assumptions & Non-Assumptions

### Explicit Assumptions
1. The host OS / container runtime protects process environment variables and mounted secret files from unprivileged local users.
2. In staging and production, a TLS-terminating reverse proxy (e.g., Nginx) sits in front of Uvicorn/FastAPI and strips/overwrites untrusted proxy forwarding headers.
3. PostgreSQL is operated on an isolated network segment accessible only to authorized application hosts.

### Explicit Non-Assumptions (Do Not Trust)
1. **Do NOT trust target hosts probed by `tls_lab` or `discovery`**: Malicious targets may return oversized certificates, slowloris streams, invalid ASN.1, stripped/downgraded TLS extensions, or DNS responses resolving to internal metadata IPs (`169.254.169.254`).
2. **Do NOT trust local TLS or crypto runtimes without capability probing**: Do not assume OpenSSL, Python `ssl`, or peer endpoints support `ML-KEM`, `X25519MLKEM768`, `ML-DSA`, or `SLH-DSA`; verify and record actual provider capabilities and versions.
3. **Do NOT trust `X-Request-ID` or client headers**: Arbitrary header values can attempt CRLF log injection or XSS; headers are strictly regex-validated before adoption.
4. **Do NOT trust development defaults in production**: `Settings` validators fail startup if `debug=True`, wildcard CORS (`*`), or weak placeholder secrets are configured in `staging` or `production`.

## 4. Threat Model Highlights (STRIDE)

| Threat | Target | Architectural Mitigation |
| --- | --- | --- |
| **Information Disclosure** | Logs & API error responses | `SensitiveDataFilter` redacts passwords, tokens, bearer headers, PEM keys, and URL credentials. Global error handlers return generic error messages + `request_id` on 500s; stack traces are never sent to clients. |
| **Log Injection / Forgery** | Application logs | `X-Request-ID` is regex-restricted (`^[A-Za-z0-9._-]{1,64}$`), and log formatter strips control characters / uses JSON encoding. |
| **SSRF (Server-Side Request Forgery)** | `tls_lab` & `discovery` | `validate_probe_target()` rejects non-global, private, loopback, link-local, multicast, and reserved IP literals by default (`tls_lab_allow_private_networks=False`). DNS-rebinding protections (resolving and pinning validated IPs before connect) are mandatory when outbound sockets are added. |
| **Cryptographic Downgrade Attack** | `tls_lab` & `validation` | Probes expecting `hybrid` or `post_quantum` negotiation must never silently accept `classical` fallback without surfacing `downgrade_observed=True`, `downgrade_reason`, and emitting an explicit validation/audit finding. |
| **Key Isolation Failure / Key Leakage** | `crypto_engine` & `audit` | Private signing keys (`ML-DSA`, `SLH-DSA`), KEM decapsulation keys (`ML-KEM`), and symmetric keys remain isolated inside KMS/Vault/HSM boundaries in production; raw key material is never embedded in code, DB rows, CBOM payloads, or logs. |
| **AEAD Nonce Misuse** | `crypto_engine` (`AES-256-GCM`) | 96-bit GCM nonces must be strictly unique per `(key, message)` using CSPRNG/counter discipline with key rotation limits; nonces must never be reused or derived deterministically from untrusted inputs. |
| **KDF Misuse / KEM Confusion** | `crypto_engine` | `ML-KEM` shared secrets must never be used directly as AES keys or for bulk encryption; keys must be derived through an approved KDF with explicit context/domain separation labels, keeping key establishment, KDF, AEAD, and signatures strictly separate. |
| **Unverified TLS Provider Capability** | `tls_lab` | TLS Laboratory must explicitly query and record `tls_provider_name` and `tls_provider_version` and report unsupported groups accurately rather than assuming PQC/hybrid support or fabricating negotiation telemetry. |
| **Configuration Drift / Hardcoded Secrets** | `config.py`, `alembic.ini`, `docker-compose.yml` | Required env vars (`QSHIELD_DATABASE_URL`, `QSHIELD_SECRET_KEY`), `SecretStr` wrapping, weak-secret blocklist, PostgreSQL-only DSN enforcement, and declarative policies in `crypto_engine`. |
| **Cross-Module Privilege Bypass** | Module internals | Modules may only invoke `.contracts` / declared public module facades. AST boundary tests prevent direct cross-module table/repository imports. |
| **Tenant Cross-Pollination / Mass Assignment in HNDL Risk** | `risk_engine` DB & REST API | `tenant_id` is derived exclusively from verified RS256 JWT claims, request DTOs enforce `extra="forbid"`, and PostgreSQL composite foreign keys (`(tenant_id, policy_id)`, `(tenant_id, snapshot_id)`, `(tenant_id, asset_id)`) reject cross-tenant links at the DB boundary. |
| **Unsafe Migration Plan Tampering / Provider Forgery** | `migration_engine` DB & REST API | `tenant_id` comes solely from verified JWT claims, `migration_plans` / `migration_plan_versions` / `migration_decisions` enforce composite tenant FKs (`ON DELETE RESTRICT`) and enum CHECK constraints, `AlgorithmAgilityRule` blocks `ML-KEM`/signature confusion and classical downgrade targets, AEAD KEM chains trust only authoritative Crypto Engine evaluations (never forged Discovery readiness), live staleness verification gates `APPROVED`/`EXECUTING`/`COMPLETED`, material plan refreshes invalidate prior approval, and blocker resolution rejects non-waivable cryptographic blockers. |
| **Report Injection / Cross-Tenant Report Tampering** | `reporting` DB, renderer & REST API | `tenant_id` derives solely from verified JWT claims; `executive_reports` enforces composite tenant FKs (`ON DELETE RESTRICT`), length-64 SHA-256 checksums, and request-ID uniqueness; HTML5 rendering escapes all dynamic values; `ensure_no_secret_patterns` blocks keys/tokens/URL credentials; downloads re-verify SHA-256 integrity before streaming bytes; expired reports fail closed and emit audit events on generation, download, and cleanup. |
| **Vault Ciphertext Tampering / Nonce & Key Misuse** | `vault` crypto, KMS, storage & REST API | Unique random 256-bit DEKs and 64-bit random stream prefixes + 32-bit counters prevent AES-GCM nonce reuse; chunk AAD binds tenant, file, version, chunk index, final-frame bit, mode, and KEK ID; filenames reject path traversal and OS device names; ciphertext-only atomic staging prevents plaintext disk leakage; composite `ON DELETE RESTRICT` blocks deleting keys still protecting encrypted versions; unconfigured KEK secrets and unavailable PQC/hybrid KEM backends fail closed. |
| **Audit Tampering** | `audit` module | Append-only event model design; `audit` does not expose update/delete contracts for historical audit records. |

## 5. Secure Logging & Error Handling Specification

### Logging
- Default format is single-line JSON (`timestamp`, `level`, `logger`, `request_id`, `message`).
- Every log record passes through `SensitiveDataFilter`, scrubbing:
  - Dictionary keys matching secret/credential/token/password/dsn patterns
  - Embedded credentials in URLs (`scheme://user:password@host`)
  - Bearer tokens and PEM private key headers
  - Control characters (`\r`, `\n`, `\x00`) to prevent log forging

### Error Handling
- Domain/application exceptions inherit from `AppError` with explicit `code`, `status_code`, and safe client-facing `message`.
- Unhandled exceptions map to HTTP `500` with `code="INTERNAL_ERROR"` and `request_id`, while full details are logged server-side only.
- Request validation errors (`422`) return structured field-level messages without echoing sensitive input values when avoidable.
