# HNDL Risk Assessment Engine Methodology & Architecture — Q-Shield Enterprise

> **Methodology Version**: `hndl-risk-v1.0.0`
> **Module**: `backend/app/modules/risk_engine` (`ModuleName.RISK_ENGINE`)
> **Alembic Schema Revision**: `20261216_0006` (`down_revision = "20261216_0005"`)

---

## 1. Purpose & Core Principles

The **Harvest Now, Decrypt Later (HNDL) Risk Assessment Engine** evaluates discovered cryptographic assets from versioned CBOM snapshots to quantify passive traffic-harvesting exposure, prioritize post-quantum cryptography (PQC) migration urgency, and track risk posture changes across assessments.

### Mandatory Epistemic & Security Boundaries

1. **No Fabricated Predictions**: The engine never invents quantum-computer arrival dates, Mosca-style certainty timelines, or empirical break probabilities.
2. **Standards vs. Policy Separation**: Official NIST standards and transition guidance are recorded with verifiable identifiers and publication dates in `standards.py` (`StandardsReference`), strictly separated from organizational policy thresholds and scoring weights (`HndlRiskPolicyConfig`).
3. **Delegated Classification**: `HndlAssessmentEngine` never duplicates cryptographic algorithm parsing or quantum-safety tables. Every asset is re-evaluated via `CryptoEnginePort.assess_algorithm(...)` before scoring.
4. **Fail-Closed Uncertainty**: Unrecognized (`UNKNOWN`), unverified symmetric, inferred manifest, or conflicting assets never collapse to `LOW` or `INFO` severity (`allow_unknown_as_low_risk: Literal[False] = False`).
5. **PQC-3 Enforcement**: Symmetric AEAD ciphers (`AES-256-GCM`) are never classified quantum-safe unless linked key establishment / wrapping provenance on the workload is verified as post-quantum or hybrid.

---

## 2. Authoritative Standards & Guidance Provenance

Each persisted assessment and finding records exact applicable `StandardsReference` entries from `STANDARDS_CATALOG`:

| Source ID | Basis Type | Status / Publication Date | Reference URL | Role in HNDL Assessment |
| --- | --- | --- | --- | --- |
| `NIST-FIPS-203` | `mandatory_standard` | Final FIPS (2024-08-13) | https://csrc.nist.gov/pubs/fips/203/final | PQC key encapsulation (`ML-KEM-512/768/1024`) remediating HNDL ciphertext capture; never direct bulk encryption. |
| `NIST-FIPS-204` | `mandatory_standard` | Final FIPS (2024-08-13) | https://csrc.nist.gov/pubs/fips/204/final | Primary PQC digital signature standard (`ML-DSA-44/65/87`) for PKI & artifact authentication. |
| `NIST-FIPS-205` | `mandatory_standard` | Final FIPS (2024-08-13) | https://csrc.nist.gov/pubs/fips/205/final | Conservative stateless hash-based signatures (`SLH-DSA`) for root CAs and long-lived trust anchors. |
| `NIST-IR-8547` | `transition_guidance` | Final NIST IR (2026-10-27) | https://csrc.nist.gov/publications/detail/nist/ir/8547/final | Federal PQC transition milestones (2030 deprecation / 2035 disallowance guidance; organizational reference only). |
| `NIST-FIPS-197` | `mandatory_standard` | Updated FIPS (2023-05-09) | https://csrc.nist.gov/pubs/fips/197/upd1/final | Symmetric AES block cipher specification (confidentiality depends on KEM security). |

---

## 3. Five Independent Risk Dimensions

Rather than collapsing disparate risks into a single opaque integer, every `HndlAssetFinding` emits **five bounded (0–100) dimensions**, qualitative levels, confidence indicators, and contributing factors (`observed`, `inferred`, `assumed`, `missing`, `conflicting`):

1. **`cryptographic_quantum_vulnerability`**: Derived from `CryptoEnginePort` readiness (`QUANTUM_VULNERABLE=90.0`, `HYBRID=30.0`, `QUANTUM_SAFE=10.0`, `UNKNOWN` governed by `unknown_crypto_floor_score=65.0`) and adjusted for symmetric key-establishment chain provenance (`symmetric_unverified_kem_floor_score=60.0` minimum when unverified).
2. **`hndl_data_exposure`**: Combines policy `DataSensitivityTier` tables (`PUBLIC`..`CRITICAL_REGULATED`) with organization-supplied `confidentiality_lifetime_years` vs `expected_migration_years`. Explicitly classifies confidentiality evaluation status as:
   - `"exposed"` — relies on quantum-vulnerable PKC and confidentiality lifetime >= migration horizon.
   - `"mitigated"` — protected by `ML-KEM` or `HYBRID` key exchange (anti-downgrade controls noted), or short-lived lifetime below urgency threshold.
   - `"non_confidentiality"` — digital signature/certificate authentication assets (`DIGITAL_SIGNATURE_PKI`), modeled separately from passive ciphertext harvesting.
   - `"indeterminate"` — missing lifetime, sensitivity, or KEM chain provenance (`unknown_lifetime_floor_score=55.0`; never fabricated).
   - `"conflicting"` — contradictory evidence (e.g., `PUBLIC` sensitivity paired with >= 10y confidentiality lifetime, or context denying vulnerable KEM when classical key agreement is observed).
3. **`business_impact`**: Weighted combination of organizational `AssetCriticalityTier` (default weight `0.60`) and `ExternalExposureLevel` (default weight `0.40`).
4. **`migration_urgency`**: Policy-weighted prioritization (`0.40 * quantum_vulnerability + 0.35 * hndl_data_exposure + 0.25 * business_impact`) plus bounded adjustments for documented `migration_constraints`, governed by monotonic `SeverityThresholds` (`CRITICAL >= 80`, `HIGH >= 60`, `MEDIUM >= 35`, `LOW >= 15`, `INFO < 15`). Unknown/missing/conflicting evidence enforces a `MEDIUM` severity floor.
5. **`assessment_confidence`**: Starts at `100.0` and deducts deterministic penalties for inferred manifest assets (`inferred_confidence_penalty=20.0`), missing business/crypto fields (`missing_context_confidence_penalty=25.0`), and conflicting evidence (`conflict_confidence_penalty=25.0`). Mapped to `HIGH` (>= 80), `MEDIUM` (>= 55), `LOW` (>= 30), or `INSUFFICIENT_EVIDENCE` (< 30).

---

## 4. Exposure Categories

`HndlAssessmentEngine` partitions assets into five distinct `HndlExposureCategory` tracks:

- `key_establishment_confidentiality` — Asymmetric KEM / ECDH / hybrid key exchange directly protecting captured session secrets (`X25519`, `X25519MLKEM768`, `ML-KEM-*`, `RSA` key transport).
- `symmetric_encryption_chain` — AEAD ciphers (`AES-256-GCM`) linked to explicit `workload_refs` or exact `source_location` KEM observations (`build_workload_kem_map`, including same-snapshot siblings during single-asset evaluation), never bleeding across `#fragment` CBOM boundaries and failing closed when unlinked or contradicted.
- `digital_signature_pki` — X.509 certificates and digital signatures (`ECDSA`, `Ed25519`, `RSASSA-PSS`, `ML-DSA`, `SLH-DSA`), preserving standalone certificate unverified-issuer warnings; excluded from `long_lived_exposed_count` and encrypted-data HNDL exposure guidance (`non_confidentiality`).
- `cryptographic_library_dependency` — Inferred software packages (`is_inferred=True`), capturing capability presence without claiming runtime cipher negotiation.
- `unknown_exposure` — Incomplete or unrecognized primitives failing closed with investigation guidance.

---

## 5. Persistence, Concurrency & Historical Traceability

Owned database tables (`hndl_risk_policies`, `hndl_risk_assessments`, `hndl_asset_risk_findings`) enforce defense-in-depth at PostgreSQL level:

- **Active Policy Uniqueness**: Partial unique index `uq_hndl_risk_policies_active_tenant_name` guarantees at most one `is_active = TRUE` row per `(tenant_id, policy_name)`, updated atomically under `SELECT ... FOR UPDATE` with nested savepoint rollback protection.
- **Immutable Policy Snapshots**: Each `hndl_risk_assessments` row freezes the exact `policy_snapshot` JSONB evaluated during that run, preventing later policy updates from mutating historical findings.
- **Tenant-Scoped Composite Foreign Keys**: Foreign keys bind `(tenant_id, policy_id) -> hndl_risk_policies`, `(tenant_id, snapshot_id) -> cbom_snapshots`, `(tenant_id, target_asset_id) -> crypto_assets`, `(tenant_id, parent_assessment_id) -> hndl_risk_assessments`, and `(tenant_id, asset_id) -> crypto_assets` with `ON DELETE RESTRICT`, preventing cross-tenant references even if service checks were bypassed.
- **Reassessment & Diffs**: `reassess()` preserves `default_context` and per-asset `asset_contexts` overrides (updating only explicitly overridden assets), validates all override IDs against the target scope, links child assessments via `parent_assessment_id`, and emits `hndl_assessment_reassessed` / `hndl_risk_status_changed` inside the same database transaction before commit. `compare_assessments()` matches by `asset_id` within the same snapshot and by deterministic logical identity (`source_type`, `source_location`, `asset_type`, `normalized_algorithm`, `primitive_role`, stable `bom_ref`/fingerprint/OID) across distinct snapshots, flagging ambiguous duplicate identities explicitly without guessing.
- **Operational Bounds & Query Efficiency**: Finding persistence assigns primary keys/timestamps in-memory without N+1 `db.refresh()` round-trips; creation/reassessment APIs return compact bounded summaries (`findings=()`), inline retrieval is capped at `MAX_HNDL_INLINE_FINDINGS = 200` (with `/assessments/{id}/findings` for paginated browsing), `MAX_HNDL_ASSET_CONTEXTS = 5_000` matches `MAX_HNDL_SNAPSHOT_ASSETS = 5,000`, and `list_all_for_assessment()` reads findings via a single indexed query rather than multi-page `OFFSET` scans. Snapshot asset discovery loading uses existing 200-item `DiscoveryService.list_assets` pages and synchronous in-request evaluation within a 5,000-asset cap.

---

## 6. REST API Endpoints (`/api/v1/risk/hndl/*`)

All endpoints require verified RS256 Bearer JWT authentication (`get_current_principal`) and explicit least-privilege RBAC permissions; `tenant_id` is derived exclusively from JWT claims.

| Method & Path | Permission | Purpose |
| --- | --- | --- |
| `POST /api/v1/risk/hndl/policies` | `risk:policy:write` | Persist an immutable versioned HNDL risk policy |
| `GET /api/v1/risk/hndl/policies` | `risk:policy:read` | List tenant policy versions (`limit` 1..200) |
| `GET /api/v1/risk/hndl/policies/{policy_id}` | `risk:policy:read` | Retrieve one policy version (cross-tenant -> 404) |
| `POST /api/v1/risk/hndl/assessments` | `risk:assess:write` | Assess a tenant CBOM snapshot or single asset (`request_id` idempotent) |
| `GET /api/v1/risk/hndl/assessments` | `risk:assess:read` | List tenant assessments with status/snapshot/policy filters |
| `GET /api/v1/risk/hndl/assessments/compare` | `risk:assess:read` | Compare baseline vs target assessment findings & dimension deltas |
| `GET /api/v1/risk/hndl/assessments/{assessment_id}` | `risk:assess:read` | Retrieve assessment metadata and optional findings |
| `GET /api/v1/risk/hndl/assessments/{assessment_id}/findings` | `risk:assess:read` | Paginated findings filtered by severity, category, confidence, readiness |
| `GET /api/v1/risk/hndl/assessments/{assessment_id}/summary` | `risk:assess:read` | Non-collapsed dimension averages/maxima and priority guidance |
| `POST /api/v1/risk/hndl/assessments/{assessment_id}/reassess` | `risk:assess:reassess` | Reassess historical run under new policy/context preserving lineage |

---

## 7. Verification Scope & Production Readiness Statement

- Static analysis (Ruff lint/format, strict Mypy), Alembic offline DDL generation (`20261216_0005` & `20261216_0006`), architectural AST boundary checks, domain/scoring unit tests, SQLite foreign-key/CHECK persistence unit tests, and FastAPI handler/RBAC/OpenAPI tests verify code correctness and domain invariants.
- **Not yet verified in live infrastructure**: PostgreSQL 16 live migration execution (`QSHIELD_TEST_DATABASE_URL`) and live Uvicorn HTTP socket end-to-end integration were unavailable in the current Windows sandbox environment (`docker` / `psql` absent and sandbox socket restrictions). Full live PostgreSQL 16 verification and staging deployment checks remain mandatory before claiming production readiness.
