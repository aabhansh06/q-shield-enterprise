# PQC Migration Planning & Crypto Agility Methodology — Q-Shield Enterprise

> **Methodology Version**: `pqc-migration-v1.0.0`
> **Module**: `backend/app/modules/migration_engine` (`ModuleName.MIGRATION_ENGINE`)
> **Alembic Schema Revision**: `20261217_0008` (`down_revision = "20261217_0007"`, parent chain from `20261216_0006`)

---

## 1. Purpose & Module Boundaries

The **PQC Migration Planning & Crypto Agility Engine** transforms Discovery CBOM inventories and HNDL risk assessments into evidence-backed, tenant-scoped PQC transition plans without altering live configurations automatically or inventing provider support, completion dates, or cost estimates.

- **Upstream Inputs**: `app.modules.discovery` (CBOM snapshots, assets, CycloneDX 1.6 dependencies), `app.modules.crypto_engine` (authoritative primitive classification), `app.modules.risk_engine` (HNDL exposure, severity, confidentiality lifetime, NIST provenance), `app.modules.audit.contracts` (`AuditPort`).
- **Owned Persistence**: `migration_policies`, `crypto_agility_profiles`, `migration_plans`, `migration_plan_versions`, `migration_decisions`, `migration_dependencies`, `migration_blockers`.

---

## 2. Policy-Driven Migration Decisions

Every cryptographic asset is re-evaluated via `CryptoEnginePort.assess_algorithm(...)` and combined with `CryptoAgilityProfileConfig` rules, provider capability attestations, dependency chains, and HNDL findings into one of six policy-driven `MigrationDecisionType` outcomes:

1. `migrate_to_pqc` — Transition quantum-vulnerable classical primitives directly to FIPS 203 (`ML-KEM-768`), FIPS 204 (`ML-DSA-65`), or FIPS 205 (`SLH-DSA-SHA2-128s` for root/long-lived anchors).
2. `hybrid_transition` — Transition classical key agreement (`X25519` or TLS configurations per policy) to `X25519MLKEM768` hybrid key exchange with mandatory anti-downgrade controls.
3. `retain_with_justification` — Keep approved `ML-KEM`, `ML-DSA`, `SLH-DSA`, compliant hybrid `X25519MLKEM768` (with anti-downgrade verification), or `AES-256-GCM` strictly paired with verified PQC/hybrid key establishment.
4. `replace_or_upgrade` — Upgrade undersized symmetric keys (< 256 bits) to `AES-256-GCM` paired with FIPS 203 key establishment.
5. `mitigate_and_reassess` — Resolve missing key-establishment chains on symmetric AEAD ciphers (`PQC-3`) before claiming quantum safety.
6. `manual_review` — Fail-closed decision whenever primitive metadata is `UNKNOWN`, conflicting, inferred from dependency manifests without runtime verification, or lacks conclusive evidence.

### Strict Primitive Prohibitions
- `AlgorithmAgilityRule` validates at schema construction that `ML-KEM` (FIPS 203) is never assigned as a digital signature or symmetric AEAD replacement, `ML-DSA` / `SLH-DSA` (FIPS 204/205) are never assigned for key establishment or bulk encryption, classical/weak primitives cannot be assigned as migration targets, and quantum-vulnerable classical algorithms cannot be marked `approved`.
- `AES-256-GCM` key-establishment chain analysis relies solely on authoritative `CryptoEnginePort` evaluations (never untrusted Discovery/CBOM `readiness` attributes) and excludes ambiguous dependency edges; forged or conflicting KEM claims fail closed so paired `AES-256-GCM` cannot receive `retain_with_justification`.
- Root CA (`SLH-DSA`) vs. leaf/intermediate (`ML-DSA`) classification relies on X.509 `BasicConstraints` (`CA:TRUE`/`CA:FALSE`) and subject/issuer evidence rather than filesystem path substrings, defaulting ambiguous CA evidence to `manual_review`.

---

## 3. Crypto Agility Framework

`CryptoAgilityProfileConfig` separates **declarative organizational lifecycle state** (`approved`, `hybrid_transition_only`, `deprecated`, `restricted`, `prohibited`, `unclassified`) and **attested provider capabilities** (`ProviderCapabilityDeclaration`) from cryptographic primitive classification:

- Never executes dynamic code loading or probes untrusted runtime libraries.
- Evaluates longest-prefix rules deterministically and enforces `minimum_key_size_bits`, `minimum_rsa_transition_bits`, `require_hybrid_before_pure_pqc_tls`, `require_anti_downgrade_controls`, and `disallow_unverified_providers`.
- `PROHIBITED` and `RESTRICTED` primitives emit `PROHIBITED_OR_DEPRECATED_PRIMITIVE` blockers and cannot receive `retain_with_justification`; attested TLS providers are verified against the active target (`X25519MLKEM768`, `supported_tls_named_groups`, `supported_signature_schemes`) rather than emitting false mismatches.

---

## 4. Evidence-Backed Dependency Graph & Migration Stages

`MigrationDependencyAnalyzer` builds a structured graph (`MigrationDependencyGraph`) connecting workloads, libraries/providers, KMS references, TLS configurations, X.509 certificate issuers, and primitives **strictly via explicit evidence** (`cbom_document.dependencies`, `provides`, `workload_refs`, exact `tls_config` `source_location`, unambiguous `cert_issuer == cert_subject`, `kms_key_ref`).

- Never merges unrelated components sharing filename prefixes or `#fragment` CBOM roots.
- Flags duplicate `bom-ref`, unresolved CBOM edges, and multi-candidate certificate issuers explicitly in `ambiguities` + `AMBIGUOUS_DEPENDENCY` blockers.
- Orders foundational shared components earlier via topological wave calculation (`wave_order`).

Supported configurable stages (`MigrationStage`):
`DISCOVERY_VALIDATION` -> `INVENTORY_AND_CLASSIFICATION` -> `DEPENDENCY_ANALYSIS` -> `CRYPTO_AGILITY_PREPARATION` -> `HYBRID_TRANSITION` -> `PQC_MIGRATION` -> `INTEROPERABILITY_VALIDATION` -> `PRODUCTION_READINESS_REVIEW` -> `COMPLETED`.

---

## 5. Versioning, State Machine & Staleness Detection

- **Immutable Plan Versions**: `migration_plan_versions` freezes `policy_snapshot`, `agility_profile_snapshot`, `roadmap_summary`, `dependency_summary`, decisions, edges, and blockers per version (`v1`, `v2`, ...) with tenant-scoped composite FKs and enum CHECK constraints.
- **Controlled State Transitions**: `VALID_PLAN_TRANSITIONS` enforces authorized lifecycle transitions; `transition_plan_status()` performs a live staleness check before `APPROVED`, `EXECUTING`, or `COMPLETED`; `REASSESSMENT_REQUIRED` can only return to `IN_REVIEW` via `refresh_plan()`; and refreshing an `APPROVED`, `EXECUTING`, or `COMPLETED` plan under materially changed inputs invalidates prior sign-off back to `IN_REVIEW`.
- **Blocker Resolution & Completion Gate**: `COMPLETED` is blocked if any `CRITICAL` or `HIGH` blocker remains unresolved (`is_resolved=False`). Eligible non-algorithmic blockers (`missing_provider_capability`, `unverified_pki_issuer`, `ambiguous_dependency`, `tls_downgrade_or_group_incompatibility`, `external_migration_constraint`) can be resolved explicitly via `POST /plans/{plan_id}/blockers/{blocker_id}/resolve` with non-empty rationale and `resolution_evidence_refs`, while cryptographic-truth blockers (`unknown_or_conflicting_evidence`, `symmetric_kem_chain_missing`, `prohibited_or_deprecated_primitive`, `stale_source_evidence`) require evidence remediation and `refresh_plan()`.
- **Bounded Responses & Historical Diffs**: `POST /assess` enforces inline bounding with explicit `*_truncated` flags; `/dependencies` and `/compare` support bounded pagination (`limit`/`offset`); and `compare_plan_versions()` preserves duplicate logical identities via deterministic sorted buckets and full snapshot config comparison.

---

## 6. REST API Endpoints (`/api/v1/migrations/*`)

All endpoints require RS256 Bearer JWT authentication (`get_current_principal`) and explicit RBAC permissions (`migration:policy:write`, `migration:policy:read`, `migration:plan:write`, `migration:plan:read`, `migration:plan:update`), deriving `tenant_id` solely from verified JWT claims:

- `POST/GET /policies`, `GET /policies/{policy_id}`
- `POST/GET /agility-profiles`, `GET /agility-profiles/{profile_id}`
- `POST /assess`, `POST/GET /plans`, `GET /plans/compare`, `GET /plans/{plan_id}`
- `POST /plans/{plan_id}/transition`, `POST /plans/{plan_id}/refresh`, `POST /plans/{plan_id}/check-staleness`
- `GET /plans/{plan_id}/versions`, `/decisions`, `/dependencies`, `/blockers`, `POST /plans/{plan_id}/blockers/{blocker_id}/resolve`

---

## 7. Verification Scope & Production Readiness Gate

Unit tests, forged-KEM chain tests, crypto-agility/lifecycle tests, RBAC/OpenAPI security checks, SQLite foreign-key/CHECK tests, Ruff, strict Mypy, and Alembic `20261217_0008` offline DDL checks verify domain & modular architecture invariants. Live PostgreSQL 16 migration/concurrency execution and live Uvicorn HTTP socket integration remain required before any production-readiness claim.
