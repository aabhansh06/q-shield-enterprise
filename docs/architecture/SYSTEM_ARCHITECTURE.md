# System Architecture — Q-Shield Enterprise

## 1. Architectural Style

Q-Shield Enterprise is structured as a **Modular Monolith**. A single FastAPI backend process hosts six cohesive domain modules, backed by a single PostgreSQL database and served to a React/TypeScript/Vite frontend over a versioned REST API (`/api/v1`).

This design intentionally excludes microservices and Kubernetes at this stage to preserve transactional consistency, reduce operational surface area, and allow domain boundaries to mature cleanly.

## 2. High-Level Component Diagram

```text
+-------------------------------------------------------------------+
|                  Frontend (React + TypeScript + Vite)             |
|   features/{discovery, crypto, tls, validation, audit}            |
+---------------------------------+---------------------------------+
                                  | HTTPS / JSON (/api/v1)
                                  v
+-------------------------------------------------------------------+
|               Backend API & Core (FastAPI + Pydantic v2)          |
|  - Security Headers & Request-ID Middleware                       |
|  - Global Exception Mapping (RFC-style ErrorResponse)             |
|  - Versioned Router (/api/v1)                                     |
+---------------------------------+---------------------------------+
                                  |
        +-------------------------+-------------------------+
        |                         |                         |
        v                         v                         v
+---------------+       +-------------------+       +---------------+
|   discovery   |       |   crypto_engine   |       |    tls_lab    |
+-------+-------+       +---------+---------+       +-------+-------+
        |                         ^                         |
        |                         |                         |
        +------------+------------+------------+------------+
                     |                         |
                     v                         v
             +---------------+         +---------------+
             |  validation   |-------->|     audit     |
             +---------------+         +---------------+
                                               |
+----------------------------------------------+--------------------+
|             Persistence Layer (SQLAlchemy 2.x + Alembic)          |
|                         PostgreSQL                                |
+-------------------------------------------------------------------+
```

## 3. Module Boundaries

Every domain module resides in `backend/app/modules/<module_name>/` and exposes its public API exclusively through `contracts.py` (immutable Pydantic DTOs, `Protocol` service ports, and domain exceptions) and `__init__.py`.

### 3.1 Cryptographic Discovery and CBOM (`app.modules.discovery`)
- **Responsibility**: Discover cryptographic artifacts (X.509 certificates, key configs, cipher inventories, dependency/library metadata) and build versioned Cryptography Bill of Materials (CBOM) records.
- **Owns**: Scan target definitions, discovery jobs, CBOM snapshots, discovered asset records.
- **Allowed Dependencies**: `app.core`, `app.db`, `app.domain`, `crypto_engine.contracts`, `audit.contracts`.
- **Forbidden Dependencies**: Direct access to `tls_lab` network probing internals or `validation` internal tables. Must not execute signing/encryption keys or emit speculative quantum-safety ratings without `crypto_engine` evaluation.

### 3.2 Cryptographic Engine (`app.modules.crypto_engine`)
- **Responsibility**: Authoritative catalog of `classical`, `hybrid`, and `post_quantum` primitives, declarative PQC migration policies, algorithm/OID/parameter-set normalization, and cryptographic risk-classification rules.
- **Owns**: Algorithm registry metadata, declarative migration policy definitions, risk-classification rules.
- **Allowed Dependencies**: `app.core`, `app.db`, `app.domain`, `audit.contracts`.
- **Forbidden Dependencies**: Must remain independent of `discovery`, `tls_lab`, and `validation` (pure core cryptographic domain). Must never hardcode policy thresholds or algorithm selections in application branches.

### 3.3 TLS Laboratory (`app.modules.tls_lab`)
- **Responsibility**: Execute controlled, SSRF-guarded TLS handshake observation and hybrid/PQC negotiation experiments against authorized targets, verify runtime TLS provider capabilities, capture negotiated cipher/KEM/certificate-signature telemetry, and detect fallback/downgrade behavior.
- **Owns**: Authorized target allowlists, lab experiment runs, handshake telemetry records.
- **Allowed Dependencies**: `app.core`, `app.db`, `app.domain`, `crypto_engine.contracts`, `audit.contracts`.
- **Forbidden Dependencies**: Must never assume any TLS peer or local library/provider supports PQC without probing; must never expose unvalidated arbitrary outbound network probing; all target URIs/IPs must pass SSRF/egress policy checks before socket creation.

### 3.4 Security Validation (`app.modules.validation`)
- **Responsibility**: Evaluate CBOM inventories, PKI certificate profiles, and TLS Lab observations against declarative `crypto_engine` policies, verify parameter sets and interoperability evidence, detect regressions or silent downgrade exposures, and produce verifiable validation findings.
- **Owns**: Validation suites, finding records, remediation recommendations, sign-off states.
- **Allowed Dependencies**: `app.core`, `app.db`, `app.domain`, `discovery.contracts`, `crypto_engine.contracts`, `tls_lab.contracts`, `audit.contracts`.
- **Forbidden Dependencies**: Direct ORM joins or mutations on tables owned by `discovery`, `crypto_engine`, or `tls_lab`.

### 3.5 Audit and Compliance (`app.modules.audit`)
- **Responsibility**: Record immutable, append-only audit events for security-relevant actions, maintain evidence integrity hashes (using approved signature/hash primitives), and map verified validation outcomes to compliance frameworks.
- **Owns**: Append-only audit event log, evidence bundles, compliance framework mappings.
- **Allowed Dependencies**: `app.core`, `app.db`, `app.domain`.
- **Forbidden Dependencies**: Must **not** depend on `discovery`, `crypto_engine`, `risk_engine`, `tls_lab`, or `validation`. Other modules push events into `audit` via `audit.contracts` to avoid circular dependencies.

### 3.6 HNDL Risk Assessment Engine (`app.modules.risk_engine`)
- **Responsibility**: Evaluate Discovery CBOM snapshots and individual assets for Harvest-Now-Decrypt-Later (HNDL) confidentiality exposure, delegation-backed PQC vulnerability, business impact, migration urgency, and assessment confidence under versioned tenant policies and authoritative NIST standards provenance (`NIST FIPS 203/204/205`, `NIST IR 8547`, `NIST FIPS 197`). See [HNDL Risk Methodology](HNDL_RISK_METHODOLOGY.md).
- **Owns**: `hndl_risk_policies`, `hndl_risk_assessments`, `hndl_asset_risk_findings`.
- **Allowed Dependencies**: `app.core`, `app.db`, `app.domain`, `discovery` public contracts/facade, `crypto_engine` public port/contracts, `audit.contracts`.
- **Forbidden Dependencies**: Must never access internal SQLAlchemy models/repositories of `discovery` or `crypto_engine` directly; must never hardcode quantum arrival timelines or fabricate break probabilities.

### 3.7 PQC Migration Planning & Crypto Agility Engine (`app.modules.migration_engine`)
- **Responsibility**: Transform CBOM inventories, authoritative Crypto Engine classifications, HNDL risk findings, and attested crypto-agility capability profiles into policy-driven PQC migration decisions, evidence-backed dependency graphs, blockers, multi-stage roadmaps, bounded comparisons, and immutable plan versions. See [PQC Migration Methodology](PQC_MIGRATION_METHODOLOGY.md).
- **Owns**: `migration_policies`, `crypto_agility_profiles`, `migration_plans`, `migration_plan_versions`, `migration_decisions`, `migration_dependencies`, `migration_blockers`.
- **Allowed Dependencies**: `app.core`, `app.db`, `app.domain`, `discovery`, `crypto_engine`, `risk_engine`, `audit.contracts`.
- **Forbidden Dependencies**: Must never execute untrusted cryptographic providers dynamically, propagate unverified Discovery readiness into AEAD chain retention, or bypass Crypto Engine/HNDL classification rules.

### 3.8 Enterprise Security Dashboard & Executive Reporting (`app.modules.reporting`)
- **Responsibility**: Aggregate deduplicated tenant-scoped posture metrics across latest CBOM snapshots per target, latest completed HNDL risk assessments, and active PQC migration plans; generate, SHA-256 hash, persist, verify, and clean up downloadable HTML5 and PDF executive reports. See [Reporting and Dashboard Methodology](REPORTING_AND_DASHBOARD.md).
- **Owns**: `executive_reports`.
- **Allowed Dependencies**: `app.core`, `app.db`, `app.domain`, `discovery`, `crypto_engine`, `risk_engine`, `migration_engine`, `audit.contracts`.
- **Forbidden Dependencies**: Must never independently classify cryptographic algorithms, recompute HNDL risk scores, access internal database tables of upstream modules directly, or emit synthetic/mock posture telemetry.

### 3.9 Crypto-Agile Secure File Vault (`app.modules.vault`)
- **Responsibility**: Encrypt tenant files using streaming chunked `AES-256-GCM` envelope encryption with unique random DEKs, KEK separation (`KeyManagementPort`), pluggable `ML-KEM-768` / hybrid `X25519MLKEM768` capability probing, anti-downgrade policy enforcement, key rotation/rewrap, and ciphertext-only storage. See [Secure File Vault Design](FILE_VAULT_CRYPTO_DESIGN.md).
- **Owns**: `vault_key_references`, `vault_key_rotation_events`, `vault_files`, `vault_file_versions`.
- **Allowed Dependencies**: `app.core`, `app.db`, `app.domain`, `crypto_engine`, `audit.contracts`.
- **Forbidden Dependencies**: Must never store plaintext on disk, persist raw DEKs/master secrets in DB, classify `AES-256-GCM` alone as quantum-safe, or silently downgrade a PQC/hybrid policy requirement.

## 4. Cryptographic Primitive Boundaries & Responsibilities

Q-Shield Enterprise enforces strict separation across approved cryptographic roles (and never uses custom algorithms):

| Primitive / Standard | Role | Permitted Responsibility | Explicit Boundary / Prohibition |
| --- | --- | --- | --- |
| **ML-KEM (FIPS 203)** | `kem` | Key encapsulation (`ML-KEM-512`, `ML-KEM-768`, `ML-KEM-1024`) to establish shared secrets. | Never used for direct bulk data encryption or digital signatures; shared secrets must pass through an approved KDF. |
| **X25519** | `key_agreement` | Classical ECDH component in hybrid key establishment (e.g., `X25519MLKEM768`) or explicit classical baselines. | Never classified as `post_quantum` or quantum-safe on its own. |
| **KDF (HKDF / SP 800-56C / TLS 1.3 Key Schedule)** | `kdf` | Derives domain-separated symmetric keys and IVs from KEM/hybrid shared secrets. | Never bypassed by feeding raw KEM shared secrets directly into symmetric ciphers. |
| **AES-256-GCM** | `symmetric_aead` | Bulk data confidentiality and integrity using KDF-derived 256-bit keys, strict AAD, and strictly unique nonces. | Symmetric encryption never makes a system quantum-safe if keys are established or wrapped with quantum-vulnerable asymmetric algorithms. |
| **ML-DSA (FIPS 204)** | `digital_signature` | Lattice-based authentication, artifact signing, and certificate signatures (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`). | Never used for encryption or key establishment. |
| **SLH-DSA (FIPS 205)** | `digital_signature` | Stateless hash-based signatures (`SLH-DSA-SHA2-*`, `SLH-DSA-SHAKE-*`) for conservative, long-lived trust anchors and audit evidence. | Never used for encryption or key establishment. |

## 5. TLS Hybrid Key Exchange vs. PQC Certificates and PKI Migration

The architecture models and evaluates **ephemeral key exchange** independently from **certificate/PKI identity migration**:

- **TLS Hybrid Key Exchange (`tls_lab`)**:
  - Concerns ephemeral session confidentiality against Harvest-Now-Decrypt-Later (HNDL) threats (e.g., negotiating `X25519MLKEM768` vs `X25519` fallback in TLS 1.3).
  - Evaluated per handshake probe via negotiated TLS version, cipher suite, key-exchange group, provider capability, and observed fallback/downgrade behavior.
- **PQC Certificates and PKI Migration (`discovery` + `crypto_engine` + `validation`)**:
  - Concerns long-lived authentication and trust chains: X.509 subject public keys, certificate signature algorithms (`ML-DSA`, `SLH-DSA`, composite/hybrid, or classical RSA/ECDSA), intermediate/root CA trust anchors, and CA/HSM/client compatibility.
  - A TLS endpoint using hybrid key exchange (`X25519MLKEM768`) with a classical ECDSA/RSA certificate must be classified accurately (hybrid key exchange, classical authentication) rather than conflated as fully post-quantum PKI.

## 6. Cryptographic Evidence Metadata & Anti-Downgrade Requirements

- **Mandatory Evidence Metadata**: Every cryptographic assessment, CBOM asset, and TLS Lab observation must record canonical algorithm identifiers, FIPS parameter sets, OID or IANA code points where applicable, explicit cryptographic mode (`classical`, `hybrid`, `post_quantum`, `unknown`), and the underlying library/provider name and version.
- **Anti-Downgrade Requirement**: Transitions or probes expecting `hybrid` or `post_quantum` negotiation must never silently fall back to `classical` cryptography. When a peer or middlebox does not support PQC/hybrid, the platform must either fail closed per policy or record an explicit `downgrade_observed` finding and audit event.

## 7. Layering & Dependency Rules

1. **API Layer (`app/api/v1/`)**: HTTP routing, request/response serialization, auth/authz dependencies, and wiring to module services. No SQL queries or business logic in routers.
2. **Core Layer (`app/core/`)**: Environment configuration (`config.py`), structured redacting logger (`logging.py`), error hierarchy and handlers (`errors.py`), HTTP security middleware (`middleware.py`), and network/input safety guards (`security.py`).
3. **Database Layer (`app/db/`)**: SQLAlchemy 2.x `Base` with deterministic constraint naming conventions (`base.py`) and engine/session factory lifecycle (`session.py`).
4. **Shared Kernel (`app/domain/`, `app/schemas/`)**: Minimal shared value objects, module identifiers, cryptographic mode/role enums, and standard API envelopes (`ErrorResponse`, `HealthResponse`).
5. **Boundary Enforcement**: Automated static AST tests in `backend/tests/unit/test_architecture_boundaries.py` fail CI if any module imports non-public submodules of another module or violates the declared dependency DAG.

## 8. Database Session & Transaction Architecture

- **No Import-Time Side Effects**: `create_db_engine(settings)` and `create_session_factory(engine)` are initialized during FastAPI application lifespan startup and stored on `app.state`.
- **Request-Scoped Sessions**: The `get_db` dependency yields a single `Session` per HTTP request with `autocommit=False` and `autoflush=False`. Unhandled exceptions trigger `session.rollback()`, and `session.close()` is guaranteed in `finally`.
- **Explicit Commits**: Write operations commit explicitly at the use-case/service boundary rather than inside low-level repositories, enabling atomic multi-step writes (such as domain state + audit log insertion) within one transaction.
- **Migrations**: Managed exclusively via Alembic (`backend/migrations/`), configured programmatically from `QSHIELD_DATABASE_URL`. `Base.metadata.create_all()` is never used in production.

## 9. API Versioning Strategy

- All domain endpoints are mounted under `/api/v1`.
- Root `/health` is retained only as a minimal unversioned load-balancer liveness probe; detailed operational probes live at `/api/v1/health/live` and `/api/v1/health/ready`.
- Breaking schema changes require a new version prefix (`/api/v2`) rather than mutating `/api/v1` contracts in place.
