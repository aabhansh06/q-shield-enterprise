# ADR 0001: Technology Selection and Modular Monolith Architecture

- **Status**: Accepted
- **Date**: 2026-12-14
- **Decision Makers**: Software Architecture & Application Security Engineering

## Context

Q-Shield Enterprise requires strong type safety, verifiable security boundaries, structured cryptographic/TLS telemetry persistence, interactive analyst workflows, and rapid iteration without premature distributed-systems complexity.

## Decisions

### 1. Architecture Style: Modular Monolith (No Microservices or Kubernetes at Stage 1)

We adopt a **Modular Monolith** deployed as a single backend service and a single frontend SPA, backed by PostgreSQL.

- **Reasons**:
  - Clear domain boundaries (`discovery`, `crypto_engine`, `tls_lab`, `validation`, `audit`) can be enforced via Python package interfaces and AST boundary tests without network RPC overhead, distributed transactions, or eventual-consistency hazards.
  - Security auditing and transactional integrity (for example, recording an audit event alongside a validation decision in a single PostgreSQL transaction) are straightforward and reliable.
  - Avoids operational overhead of service meshes, distributed tracing infrastructure, and Kubernetes manifests before domain models stabilize.
- **Reversibility**: Each module communicates only through explicit `.contracts` protocols and DTOs. If scaling isolation (for example, isolating `tls_lab` active network probing into a dedicated worker container) is later required, the contract boundary can be backed by a queue or RPC adapter without rewriting domain logic.

### 2. Backend Stack: Python 3.12+, FastAPI, Pydantic v2

- **Reasons**:
  - Python 3.12+ provides modern typing (`type` statements, `Self`, `override`, improved `typing` ergonomics) and strong ecosystem support for cryptography, TLS analysis, and automated testing.
  - FastAPI + Pydantic v2 enforce strict schema validation at trust boundaries (HTTP inputs, configuration, cross-module DTOs) and generate OpenAPI specifications automatically.

### 3. Persistence: PostgreSQL + SQLAlchemy 2.x + Alembic

- **Reasons**:
  - PostgreSQL offers strong ACID guarantees, JSONB support for flexible CBOM/evidence payloads alongside normalized relational integrity, row-level locking, and mature security features (TLS connections, SCRAM-SHA-256, role isolation).
  - SQLAlchemy 2.x (`DeclarativeBase`, typed `Mapped` columns) provides explicit session/transaction control without hidden autocommit magic.
  - Alembic provides deterministic, reviewable schema migrations using explicit constraint naming conventions.
  - SQLite is intentionally **not** used as the application database to prevent dialect drift (for example, JSONB, locking, constraint enforcement) between local development and production.

### 4. Frontend Stack: React + TypeScript + Vite

- **Reasons**:
  - Strict TypeScript ensures API contract alignment with backend Pydantic schemas.
  - Vite provides fast builds and clean static asset output suitable for serving behind a reverse proxy.
  - Feature directories mirror backend modules (`audit`, `crypto`, `discovery`, `tls`, `validation`).

### 5. Testing Stack: Pytest + Hypothesis + Integration Tests

- **Reasons**:
  - Pytest provides clean fixture scoping for unit, security, and integration suites.
  - Hypothesis enables property-based testing of security-critical invariants (configuration validation, log redaction, header/input sanitization, network target allow/deny rules).

## Consequences

- Cross-module coupling is forbidden except through published `.contracts` modules and shared kernel types in `app.domain`.
- Local development requires PostgreSQL (provided via `infra/docker/docker-compose.yml`).
- All runtime secrets and environment-specific settings must be supplied via validated environment variables; no default credentials exist in source control.
