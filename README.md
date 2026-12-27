# Q-Shield Enterprise

Q-Shield Enterprise is a Quantum-Safe Security Assessment and Migration Platform designed as a **Modular Monolith**. It provides an architectural foundation for cryptographic discovery (CBOM), post-quantum cryptographic (PQC) analysis, controlled TLS handshake experimentation, security validation, and tamper-evident compliance auditing.

> **Current Status — Enterprise Modular Monolith Implementation (Environment Release Gates Pending)**
> All core platform modules (Crypto Engine, Discovery & CBOM, HNDL Risk Engine, PQC Migration & Agility, Executive Reporting, Secure File Vault, Secure Communications, Enterprise Administration, and Centralized Hash-Chained Audit) and production deployment configurations are implemented in the repository. External environment verification gates (live PostgreSQL 16 execution, container build & scan in Docker, live OIDC/JWKS + KMS integration, backup/restore drill, and end-to-end browser QA) must pass in the target environment before production cutover.

## Technology Stack

- **Backend**: Python 3.12+, FastAPI, Pydantic v2, Pydantic Settings
- **Database & Migrations**: PostgreSQL, SQLAlchemy 2.x, Alembic
- **Frontend**: React, TypeScript, Vite
- **Testing & Quality**: Pytest, Hypothesis, HTTPX, Ruff, Mypy

## Modular Monolith Architecture

All business capabilities run in a single deployable backend process with strictly enforced module boundaries under `backend/app/modules/`:

| Module | Package | Responsibility |
| --- | --- | --- |
| Cryptographic Discovery & CBOM | `app.modules.discovery` | Inventory cryptographic assets and produce Cryptography Bill of Materials (CBOM) records. |
| Cryptographic Engine | `app.modules.crypto_engine` | Algorithm metadata, PQC/hybrid policy evaluation, and key-lifecycle abstractions. |
| HNDL Risk Engine | `app.modules.risk_engine` | Evidence-backed Harvest-Now-Decrypt-Later risk scoring, versioned policies, and historical comparison. |
| PQC Migration & Agility | `app.modules.migration_engine` | Policy-driven PQC transition plans, dependency graphs, blockers, and crypto-agility capability profiles. |
| Dashboard & Executive Reporting | `app.modules.reporting` | Unified tenant posture analytics, trends, and SHA-256 verified HTML/PDF executive reports. |
| Crypto-Agile Secure File Vault | `app.modules.vault` | Chunked AES-256-GCM envelope encryption, KEK rotation/rewrap, runtime PQC capability gating, and ciphertext-only storage. |
| Communications Engine | `app.modules.communications` | Tenant-scoped encrypted messaging with HKDF domain separation, AES-256-GCM, and runtime PQC capability probing. |
| Enterprise Administration | `app.modules.administration` | Tenant/user lifecycle, least-privilege RBAC, session revocation, dual-control approvals, and governance quotas. |
| TLS Laboratory | `app.modules.tls_lab` | Controlled, SSRF-guarded TLS/PQC handshake inspection and benchmark experiments. |
| Security Validation | `app.modules.validation` | Verification of cryptographic claims, migration regressions, and policy conformance. |
| Audit & Compliance | `app.modules.audit` | Persistent tenant-isolated, SHA-256 hash-chained `audit_events` persistence, secret redaction, and chain verification API. |

Cross-module communication is restricted to explicit `.contracts` interfaces (`Protocol` ports and immutable Pydantic DTOs). Direct imports of another module's internal models, services, or database tables are prohibited and enforced by static AST tests.

## Repository Structure

```text
q-shield-enterprise/
├── backend/
│   ├── app/
│   │   ├── api/v1/          # Versioned HTTP API composition
│   │   ├── core/            # Config, secure logging, error handling, middleware
│   │   ├── db/              # SQLAlchemy 2.x Base, engine/session lifecycle
│   │   ├── domain/          # Shared kernel value types and enums
│   │   ├── modules/         # Bounded contexts (discovery, crypto_engine, risk_engine, migration_engine, reporting, tls_lab, validation, audit)
│   │   ├── adapters/        # External integration ports (future)
│   │   ├── models/          # Cross-cutting persistence helpers (if needed)
│   │   ├── schemas/         # Shared API envelopes (errors, health)
│   │   ├── services/        # Application-level orchestration helpers
│   │   └── workers/         # In-process/async job runner boundary (future)
│   ├── migrations/          # Alembic database migrations
│   └── tests/               # unit, security, integration, fixtures
├── frontend/                # React + TypeScript + Vite feature-sliced UI
├── docs/
│   ├── adr/                 # Architecture Decision Records
│   ├── architecture/        # System & Security Architecture documentation
│   └── runbooks/            # Developer setup & operational runbooks
├── infra/
│   ├── docker/              # Local & hardened production Docker Compose topologies
│   ├── monitoring/          # Prometheus scrape config template
│   ├── nginx/               # Reverse-proxy & security header config
│   └── scripts/             # Encrypted PostgreSQL + Vault backup/restore & manifest scripts
└── .env.example             # Environment variable template (no secrets)
```

## Documentation

- [System Architecture](docs/architecture/SYSTEM_ARCHITECTURE.md)
- [Security Architecture](docs/architecture/SECURITY_ARCHITECTURE.md)
- [HNDL Risk Methodology](docs/architecture/HNDL_RISK_METHODOLOGY.md)
- [PQC Migration Methodology](docs/architecture/PQC_MIGRATION_METHODOLOGY.md)
- [Reporting and Dashboard Methodology](docs/architecture/REPORTING_AND_DASHBOARD.md)
- [Secure File Vault Design](docs/architecture/FILE_VAULT_CRYPTO_DESIGN.md)
- [ADR 0001: Technology Selection](docs/adr/0001-technology-selection.md)
- [Development Setup Runbook](docs/runbooks/DEVELOPMENT_SETUP.md)
- [Production Deployment & Disaster Recovery Runbook](docs/runbooks/PRODUCTION_DEPLOYMENT_AND_DR.md)
- [Phase 12 Final Security Audit & Release Readiness](docs/runbooks/FINAL_SECURITY_AND_RELEASE_READINESS.md)

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
