# Enterprise Security Dashboard & Executive Risk Reporting Methodology

## 1. Purpose and Scope

`app.modules.reporting` provides unified, tenant-scoped executive dashboards, cross-module risk/migration analytics, and immutable downloadable executive reports (`HTML5` and `PDF`) built strictly from persisted Q-Shield Enterprise telemetry across:

- Cryptographic Discovery & CBOM (`app.modules.discovery`)
- Cryptographic Engine (`app.modules.crypto_engine`)
- Harvest-Now-Decrypt-Later Risk Engine (`app.modules.risk_engine`)
- PQC Migration Planning & Crypto Agility Engine (`app.modules.migration_engine`)
- Audit & Compliance (`app.modules.audit`)

## 2. Anti-Duplication & Aggregation Semantics

To prevent inflated metrics and inconsistent posture claims:

1. **No Duplicate Cryptographic Classification or HNDL Scoring**: `reporting` delegates all cryptographic readiness, mode (`classical` / `hybrid` / `post_quantum` / `unknown`), and HNDL risk scores to `discovery` + `crypto_engine` + `risk_engine`.
2. **Latest Snapshot Per Target**: Active KPIs select only the highest `snapshot_version` CBOM snapshot per target, deduplicating assets by `asset_id` across snapshots. Superseded snapshots are excluded from active counts.
3. **Latest Completed Assessment Per Active Snapshot**: Risk analytics select only the newest `completed` HNDL assessment per active snapshot. Superseded assessments and assessments attached to historical snapshots are tracked separately in `stale_assessments_count`.
4. **Bounded Telemetry Collection**: Collection uses deterministic internal pagination (`200` items per page) capped at `MAX_REPORTING_SNAPSHOT_ASSETS = 5,000` unique assets per aggregation cycle, preventing unbounded memory growth.

## 3. Explicit Data Availability & Staleness Guarantees

- `ok`: Authorized targets/assets/assessments are present and queried cleanly.
- `empty`: Tenant has no persisted snapshots/assessments/plans yet (never replaced with synthetic placeholder numbers; percentages report `Unavailable` / `null`).
- `partial`: One or more upstream modules failed during telemetry collection while others succeeded; `module_availability` and `data_warnings` expose exact degraded modules.
- `unavailable`: All upstream telemetry queries failed safely without exposing raw stack traces.
- **Stale Plans (`stale_plans_count`)**: Migration plans flagged `reassessment_required`, in status `REASSESSMENT_REQUIRED`, or pinned to superseded snapshots or superseded HNDL assessments are explicitly reported.

## 4. Verified HTML5 & PDF Report Rendering & Retention

- **Supported Formats**: `html` (self-contained HTML5 with strict `html.escape(..., quote=True)` encoding on every dynamic field) and `pdf` (generated via `fpdf2`).
- **Secret Protection**: All titles and rendered fields pass through `ensure_no_secret_patterns` (`app.core.sanitization`), rejecting embedded private-key headers, bearer tokens, and credential patterns prior to persistence or rendering.
- **Size & Row Limits**: Tables are capped at `MAX_REPORT_TABLE_ROWS = 100` rows per section and rendered payloads are capped at `MAX_REPORT_BYTES = 5 MiB`.
- **Cryptographic Integrity**: Every report computes a SHA-256 hex digest at persistence time (`content_sha256`). Downloads re-verify `sha256(rendered_content) == content_sha256` before streaming bytes, returning HTTP `409 Conflict` if corrupted and exposing `X-Report-SHA256`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`.
- **Retention & Cleanup**: Reports carry configurable retention (`1..3650` days). Expired reports fail closed on download (`404 Not Found`) and can be purged cleanly per tenant via `POST /api/v1/reports/cleanup`.

## 5. REST API & RBAC Summary

- `GET /api/v1/dashboard/summary` — `reporting:dashboard:read`
- `GET /api/v1/dashboard/analytics/assets` — `reporting:dashboard:read`
- `GET /api/v1/dashboard/analytics/risk` — `reporting:dashboard:read`
- `GET /api/v1/dashboard/analytics/migration` — `reporting:dashboard:read`
- `GET /api/v1/dashboard/trends` — `reporting:dashboard:read`
- `POST /api/v1/reports` — `reporting:report:write`
- `GET /api/v1/reports` — `reporting:report:read`
- `GET /api/v1/reports/{report_id}` — `reporting:report:read`
- `GET /api/v1/reports/{report_id}/download` — `reporting:report:read`
- `POST /api/v1/reports/cleanup` — `reporting:report:write`
