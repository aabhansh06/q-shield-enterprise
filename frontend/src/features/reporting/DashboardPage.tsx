import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  ApiClientError,
  fetchAssetAnalytics,
  fetchDashboardSummary,
  fetchDashboardTrends,
  fetchMigrationAnalytics,
  fetchReadiness,
  fetchRiskAnalytics,
  getAuthToken,
  listExecutiveReports,
  setAuthToken,
} from "../../services/apiClient";
import type {
  AssetAnalyticsResponse,
  DashboardSummaryResponse,
  DashboardTrendsResponse,
  ExecutiveReportSummary,
  MigrationAnalyticsResponse,
  ReadinessResponse,
  RiskAnalyticsResponse,
  RiskSeverity,
} from "../../types/api";
import { DonutBreakdownChart, HorizontalBarChart, TrendSparkChart } from "./Charts";
import { ReportsSection } from "./ReportsSection";
import { VaultSection } from "../vault/VaultSection";
import { CommunicationsSection } from "../communications/CommunicationsSection";
import { AdministrationSection } from "../administration/AdministrationSection";

type DashboardTab =
  | "overview"
  | "inventory"
  | "risk"
  | "migration"
  | "reports"
  | "vault"
  | "communications"
  | "administration";

type LoadState =
  | { kind: "loading" }
  | { kind: "unauthenticated"; message: string }
  | { kind: "error"; message: string }
  | {
      kind: "ready";
      summary: DashboardSummaryResponse;
      assets: AssetAnalyticsResponse | null;
      risk: RiskAnalyticsResponse | null;
      migration: MigrationAnalyticsResponse | null;
      trends: DashboardTrendsResponse | null;
    };

function fmtPct(value: number | null | undefined): string {
  if (value === null || value === undefined) {
    return "Unavailable";
  }
  return `${value.toFixed(1)}%`;
}

function severityPillClass(sev: RiskSeverity | string): string {
  const s = sev.toLowerCase();
  if (s === "critical") return "pill pill-critical";
  if (s === "high") return "pill pill-high";
  if (s === "medium") return "pill pill-medium";
  if (s === "low") return "pill pill-low";
  return "pill pill-neutral";
}

export function DashboardPage() {
  const [activeTab, setActiveTab] = useState<DashboardTab>("overview");
  const [tokenInput, setTokenInput] = useState<string>("");
  const [hasSessionToken, setHasSessionToken] = useState<boolean>(Boolean(getAuthToken()));
  const [tokenEpoch, setTokenEpoch] = useState<number>(0);
  const [readiness, setReadiness] = useState<ReadinessResponse | null>(null);
  const [loadState, setLoadState] = useState<LoadState>({ kind: "loading" });
  const [reports, setReports] = useState<ExecutiveReportSummary[]>([]);
  const [totalReports, setTotalReports] = useState<number>(0);
  const [reportsLoading, setReportsLoading] = useState<boolean>(false);

  const loadReports = useCallback(async () => {
    setReportsLoading(true);
    try {
      const resp = await listExecutiveReports(20, 0);
      setReports(resp.items);
      setTotalReports(resp.total);
    } catch {
      setReports([]);
      setTotalReports(0);
    } finally {
      setReportsLoading(false);
    }
  }, []);

  const loadAll = useCallback(async () => {
    setLoadState({ kind: "loading" });
    try {
      const health = await fetchReadiness().catch(() => null);
      setReadiness(health);

      const summary = await fetchDashboardSummary();
      const [assets, risk, migration, trends] = await Promise.all([
        fetchAssetAnalytics(50, 0).catch(() => null),
        fetchRiskAnalytics(50, 0).catch(() => null),
        fetchMigrationAnalytics(50, 0).catch(() => null),
        fetchDashboardTrends(90, 50, 0).catch(() => null),
      ]);
      setLoadState({ kind: "ready", summary, assets, risk, migration, trends });
      await loadReports();
    } catch (err: unknown) {
      if (err instanceof ApiClientError && (err.status === 401 || err.status === 403)) {
        setLoadState({
          kind: "unauthenticated",
          message: `${err.code}: ${err.message}`,
        });
        return;
      }
      const message =
        err instanceof ApiClientError
          ? `${err.code}: ${err.message}`
          : "Unable to load Enterprise Security Dashboard telemetry.";
      setLoadState({ kind: "error", message });
    }
  }, [loadReports]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  function handleApplyToken(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setAuthToken(tokenInput);
    setHasSessionToken(Boolean(getAuthToken()));
    setTokenEpoch((n) => n + 1);
    setTokenInput("");
    void loadAll();
  }

  function handleClearToken() {
    setAuthToken(null);
    setHasSessionToken(false);
    setTokenEpoch((n) => n + 1);
    void loadAll();
  }

  return (
    <div className="app-shell">
      <aside className="sidebar" aria-label="Primary Navigation">
        <div className="brand-header">
          <div className="brand-mark" aria-hidden="true">
            Q
          </div>
          <div>
            <div className="brand-name">Q-Shield Enterprise</div>
            <div className="brand-sub">PQC &amp; HNDL Risk Command</div>
          </div>
        </div>

        <nav className="nav-list">
          {(
            [
              ["overview", "Dashboard Overview"],
              ["inventory", "Cryptographic Inventory"],
              ["risk", "HNDL Risk Exposure"],
              ["migration", "PQC Migration & Agility"],
              ["reports", "Executive Reports"],
              ["vault", "Secure File Vault"],
              ["communications", "Secure Communications"],
              ["administration", "Enterprise Administration"],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              className={`nav-btn ${activeTab === id ? "nav-btn-active" : ""}`}
              onClick={() => setActiveTab(id)}
            >
              {label}
            </button>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div className="sidebar-status-row">
            <span>API Readiness</span>
            <span className={`pill ${readiness?.status === "ready" ? "pill-ok" : "pill-neutral"}`}>
              {readiness ? readiness.status : "unknown"}
            </span>
          </div>
          {loadState.kind === "ready" ? (
            <div className="sidebar-status-row">
              <span>Tenant Scope</span>
              <span className="mono">{loadState.summary.tenant_id}</span>
            </div>
          ) : null}
          <div className="sidebar-status-row">
            <span>Auth Session</span>
            <span className={`pill ${hasSessionToken ? "pill-ok" : "pill-medium"}`}>
              {hasSessionToken ? "Bearer JWT Set" : "No Token"}
            </span>
          </div>
        </div>
      </aside>

      <main className="main-content">
        <header className="top-bar">
          <div>
            <h1 className="page-title">Enterprise Quantum Security Dashboard</h1>
            <p className="page-subtitle">
              Real-time cryptographic inventory, HNDL exposure, and PQC migration posture
            </p>
          </div>
          <div className="top-bar-actions">
            <form className="token-form" onSubmit={handleApplyToken}>
              <input
                type="password"
                aria-label="Bearer JWT Token"
                placeholder="Paste verified RS256 Bearer JWT..."
                value={tokenInput}
                onChange={(e) => setTokenInput(e.target.value)}
              />
              <button type="submit" className="btn-secondary">
                Set Token
              </button>
              {hasSessionToken ? (
                <button type="button" className="btn-secondary" onClick={handleClearToken}>
                  Clear
                </button>
              ) : null}
            </form>
            <button
              type="button"
              className="btn-primary"
              onClick={() => {
                setTokenEpoch((n) => n + 1);
                void loadAll();
              }}
            >
              Refresh
            </button>
          </div>
        </header>

        {activeTab === "vault" ? (
          <VaultSection refreshNonce={tokenEpoch} />
        ) : activeTab === "communications" ? (
          <CommunicationsSection refreshNonce={tokenEpoch} />
        ) : activeTab === "administration" ? (
          <AdministrationSection refreshNonce={tokenEpoch} />
        ) : (
          <>
            {loadState.kind === "loading" ? (
              <section className="panel-card" role="status" aria-busy="true">
                <h2>Loading Tenant Telemetry...</h2>
                <p className="muted-note">
                  Aggregating latest CBOM snapshots, HNDL risk assessments, and PQC migration plans.
                </p>
              </section>
            ) : null}

            {loadState.kind === "unauthenticated" ? (
              <section className="panel-card" role="alert">
                <h2>Authentication Required (Fail-Closed)</h2>
                <p>{loadState.message}</p>
                <p className="muted-note">
                  Provide a signed RS256 Bearer JWT carrying{" "}
                  <code>reporting:dashboard:read</code> and <code>reporting:report:read</code>{" "}
                  permissions to load tenant posture telemetry. No hardcoded or sample metrics are
                  rendered without verified backend authorization.
                </p>
              </section>
            ) : null}

            {loadState.kind === "error" ? (
              <section className="panel-card banner-error" role="alert">
                <h2>Dashboard Telemetry Error</h2>
                <p>{loadState.message}</p>
                <button type="button" className="btn-secondary" onClick={() => void loadAll()}>
                  Retry Load
                </button>
              </section>
            ) : null}

            {loadState.kind === "ready" ? (
              <ReadyDashboardContent
                activeTab={activeTab}
                summary={loadState.summary}
                assets={loadState.assets}
                risk={loadState.risk}
                migration={loadState.migration}
                trends={loadState.trends}
                reports={reports}
                totalReports={totalReports}
                reportsLoading={reportsLoading}
                onRefreshReports={loadReports}
                onNavigateTab={setActiveTab}
              />
            ) : null}
          </>
        )}
      </main>
    </div>
  );
}

interface ReadyDashboardContentProps {
  activeTab: DashboardTab;
  summary: DashboardSummaryResponse;
  assets: AssetAnalyticsResponse | null;
  risk: RiskAnalyticsResponse | null;
  migration: MigrationAnalyticsResponse | null;
  trends: DashboardTrendsResponse | null;
  reports: ExecutiveReportSummary[];
  totalReports: number;
  reportsLoading: boolean;
  onRefreshReports: () => Promise<void>;
  onNavigateTab?: (tab: DashboardTab) => void;
}

export function ReadyDashboardContent({
  activeTab,
  summary,
  assets,
  risk,
  migration,
  trends,
  reports,
  totalReports,
  reportsLoading,
  onRefreshReports,
  onNavigateTab,
}: ReadyDashboardContentProps) {
  const modeSlices = [
    { key: "classical", label: "Classical (Vulnerable)", value: summary.classical_count, color: "#dc2626" },
    { key: "hybrid", label: "Hybrid PQC", value: summary.hybrid_count, color: "#2563eb" },
    { key: "pqc", label: "Post-Quantum (NIST)", value: summary.pqc_count, color: "#059669" },
    { key: "unknown", label: "Unknown / Unclassified", value: summary.unknown_count, color: "#64748b" },
  ];

  const severitySlices = [
    { key: "critical", label: "Critical", value: summary.hndl_severity_distribution.critical ?? 0, color: "#dc2626" },
    { key: "high", label: "High", value: summary.hndl_severity_distribution.high ?? 0, color: "#ea580c" },
    { key: "medium", label: "Medium", value: summary.hndl_severity_distribution.medium ?? 0, color: "#d97706" },
    { key: "low", label: "Low", value: summary.hndl_severity_distribution.low ?? 0, color: "#2563eb" },
    { key: "info", label: "Info", value: summary.hndl_severity_distribution.info ?? 0, color: "#059669" },
  ];

  return (
    <div className="section-stack">
      {summary.data_status === "partial" || summary.data_status === "unavailable" ? (
        <div className="banner banner-warn" role="status">
          <strong>Telemetry Status: {summary.data_status.toUpperCase()}.</strong>{" "}
          {Object.entries(summary.module_availability)
            .map(([mod, st]) => `${mod}=${st}`)
            .join(" | ")}
        </div>
      ) : null}

      {summary.data_warnings.length > 0 ? (
        <div className="banner banner-warn" role="status">
          <strong>Data Completeness &amp; Staleness Notices:</strong>
          <ul className="compact-list">
            {summary.data_warnings.map((w, idx) => (
              <li key={idx}>{w}</li>
            ))}
          </ul>
        </div>
      ) : null}

      {summary.data_status === "empty" && activeTab !== "reports" ? (
        <section className="panel-card" role="status">
          <h2>No Tenant Cryptographic Data Persisted Yet</h2>
          <p className="muted-note">
            Register an authorized Discovery target and ingest an offline CBOM, X.509 certificate,
            TLS configuration, or dependency manifest via <code>/api/v1/discovery</code> to
            populate dashboard KPIs.
          </p>
        </section>
      ) : null}

      {activeTab === "overview" ? (
        <>
          <section className="kpi-grid" aria-label="Key Security Metrics">
            <article className="kpi-card">
              <div className="kpi-label">Unique Discovered Assets</div>
              <div className="kpi-value">{summary.total_discovered_assets.toLocaleString()}</div>
              <div className="kpi-meta">
                {summary.unique_targets_count} targets | {summary.active_snapshots_count} active snapshots
              </div>
            </article>
            <article className="kpi-card">
              <div className="kpi-label">Quantum-Vulnerable Exposure</div>
              <div className="kpi-value kpi-danger">
                {summary.quantum_vulnerable_count.toLocaleString()}
              </div>
              <div className="kpi-meta">
                PQC: {summary.pqc_count} | Hybrid: {summary.hybrid_count} | Unknown: {summary.unknown_count}
              </div>
            </article>
            <article className="kpi-card">
              <div className="kpi-label">Critical / High HNDL Findings</div>
              <div className="kpi-value kpi-warn">
                {summary.critical_high_findings_count.toLocaleString()}
              </div>
              <div className="kpi-meta">
                Assessment Coverage: {fmtPct(summary.assessment_coverage_percent)}
              </div>
            </article>
            <article className="kpi-card">
              <div className="kpi-label">Migration Completion</div>
              <div className="kpi-value">{fmtPct(summary.migration_completion_percent)}</div>
              <div className="kpi-meta">
                Open Blockers: {summary.open_blockers_count} | Stale Plans: {summary.stale_plans_count}
              </div>
            </article>
            <article className="kpi-card">
              <div className="kpi-label">Evidence Completeness</div>
              <div className="kpi-value">{fmtPct(summary.evidence_completeness_percent)}</div>
              <div className="kpi-meta">
                Incomplete Assets: {summary.incomplete_evidence_assets_count} | Stale HNDL:{" "}
                {summary.stale_assessments_count}
              </div>
            </article>
            <article className="kpi-card">
              <div className="kpi-label">Provider PQC Readiness</div>
              <div className="kpi-value">
                {summary.provider_readiness_verified_count.toLocaleString()}
              </div>
              <div className="kpi-meta">
                Verified decisions | {summary.provider_capability_gaps_count} gaps |{" "}
                {summary.provider_readiness_unverified_count} unverified
              </div>
            </article>
          </section>

          <section className="kpi-grid" aria-label="Cross-Module Platform Posture">
            <article className="kpi-card">
              <div className="kpi-label">
                Secure File Vault ({summary.module_availability.vault ?? "unavailable"})
              </div>
              {summary.vault_summary ? (
                <>
                  <div className="kpi-value">
                    {summary.vault_summary.active_files.toLocaleString()} Files
                  </div>
                  <div className="kpi-meta">
                    Active KEKs: {summary.vault_summary.active_keys} | PQC/Hybrid Files:{" "}
                    {summary.vault_summary.pqc_or_hybrid_files_count} | Deprecated w/ Deps:{" "}
                    {summary.vault_summary.deprecated_keys_with_dependents}
                  </div>
                </>
              ) : (
                <div className="kpi-meta">Vault telemetry unavailable in current view.</div>
              )}
              {onNavigateTab ? (
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={() => onNavigateTab("vault")}
                >
                  Open Vault
                </button>
              ) : null}
            </article>

            <article className="kpi-card">
              <div className="kpi-label">
                Secure Communications ({summary.module_availability.communications ?? "unavailable"})
              </div>
              {summary.communications_summary ? (
                <>
                  <div className="kpi-value">
                    {summary.communications_summary.active_sessions.toLocaleString()} Sessions
                  </div>
                  <div className="kpi-meta">
                    Active Threads: {summary.communications_summary.active_conversations} |
                    Revoked: {summary.communications_summary.revoked_sessions} | ML-KEM-768:{" "}
                    {summary.communications_summary.ml_kem_768_supported ? "Probed" : "Unavailable"}
                  </div>
                </>
              ) : (
                <div className="kpi-meta">Communications telemetry unavailable.</div>
              )}
              {onNavigateTab ? (
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={() => onNavigateTab("communications")}
                >
                  Open Communications
                </button>
              ) : null}
            </article>

            <article className="kpi-card">
              <div className="kpi-label">
                Enterprise Governance ({summary.module_availability.administration ?? "unavailable"})
              </div>
              {summary.governance_summary ? (
                <>
                  <div className="kpi-value">
                    {summary.governance_summary.tenant_registered
                      ? summary.governance_summary.tenant_status.toUpperCase()
                      : "UNREGISTERED"}
                  </div>
                  <div className="kpi-meta">
                    Active Users: {summary.governance_summary.active_users} | Policy Min Mode:{" "}
                    {summary.governance_summary.minimum_protection_mode ?? "Unset"} | Pending
                    Approvals: {summary.governance_summary.pending_approvals_count}
                  </div>
                </>
              ) : (
                <div className="kpi-meta">Administration governance telemetry unavailable.</div>
              )}
              {onNavigateTab ? (
                <button
                  type="button"
                  className="btn-secondary"
                  onClick={() => onNavigateTab("administration")}
                >
                  Open Governance
                </button>
              ) : null}
            </article>
          </section>

          <div className="two-col-grid">
            <DonutBreakdownChart
              title="Cryptographic Mode Distribution"
              subtitle="Deduplicated across the latest CBOM snapshot per target"
              centerLabel="Assets"
              slices={modeSlices}
            />
            <DonutBreakdownChart
              title="HNDL Risk Severity Distribution"
              subtitle="Latest completed HNDL risk assessment per active snapshot"
              centerLabel="Findings"
              slices={severitySlices}
            />
          </div>

          <div className="two-col-grid">
            <HorizontalBarChart
              title="Top Observed Cryptographic Algorithms"
              subtitle="Authoritative Crypto Engine mode & readiness classifications"
              items={(assets?.top_algorithms ?? []).slice(0, 8).map((alg) => ({
                label: alg.normalized_algorithm,
                badge: `${alg.cryptographic_mode} / ${alg.readiness}`,
                value: alg.count,
                color:
                  alg.readiness === "quantum_vulnerable"
                    ? "#dc2626"
                    : alg.readiness === "hybrid"
                      ? "#2563eb"
                      : alg.readiness === "quantum_safe"
                        ? "#059669"
                        : "#64748b",
              }))}
            />
            <TrendSparkChart points={trends?.points ?? []} />
          </div>

          <details className="panel-card">
            <summary className="panel-title">
              Explainable Metric Definitions &amp; Authoritative Sources ({summary.metric_definitions.length})
            </summary>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Metric Key</th>
                  <th>Definition</th>
                  <th>Authoritative Source</th>
                </tr>
              </thead>
              <tbody>
                {summary.metric_definitions.map((def) => (
                  <tr key={def.metric_key}>
                    <td className="mono">{def.metric_key}</td>
                    <td>{def.definition}</td>
                    <td className="mono">{def.authoritative_source}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </details>
        </>
      ) : null}

      {activeTab === "inventory" ? (
        <div className="section-stack">
          <HorizontalBarChart
            title="Asset Type Breakdown"
            subtitle="Deduplicated cryptographic components by Discovery asset_type"
            items={Object.entries(assets?.by_asset_type ?? {}).map(([k, v]) => ({
              label: k,
              value: v,
              color: "#1e40af",
            }))}
          />
          <section className="panel-card">
            <h2 className="panel-title">
              High-Priority Quantum-Vulnerable Assets ({assets?.total_high_priority_assets ?? 0})
            </h2>
            {!assets || assets.high_priority_assets.length === 0 ? (
              <div className="chart-empty">No high-priority assets found in active snapshots.</div>
            ) : (
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Algorithm</th>
                      <th>Role</th>
                      <th>Mode / Readiness</th>
                      <th>Source Location</th>
                      <th>Provider</th>
                    </tr>
                  </thead>
                  <tbody>
                    {assets.high_priority_assets.map((asset) => (
                      <tr key={asset.asset_id}>
                        <td>
                          <span className={severityPillClass(asset.severity)}>{asset.severity}</span>
                        </td>
                        <td>
                          <strong>{asset.normalized_algorithm}</strong>
                        </td>
                        <td>{asset.primitive_role}</td>
                        <td>
                          {asset.cryptographic_mode} / {asset.readiness}
                        </td>
                        <td className="mono">{asset.source_location}</td>
                        <td>{asset.provider_name ?? "Unspecified"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      ) : null}

      {activeTab === "risk" ? (
        <div className="section-stack">
          <HorizontalBarChart
            title="HNDL Exposure Categories"
            subtitle="Findings segmented by Harvest-Now-Decrypt-Later exposure classification"
            items={Object.entries(risk?.by_exposure_category ?? {}).map(([k, v]) => ({
              label: k,
              value: v,
              color: "#ea580c",
            }))}
          />
          <section className="panel-card">
            <h2 className="panel-title">
              Critical &amp; High HNDL Findings ({risk?.total_critical_findings ?? 0})
            </h2>
            {!risk || risk.critical_findings.length === 0 ? (
              <div className="chart-empty">No critical or high HNDL risk findings in scope.</div>
            ) : (
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Algorithm</th>
                      <th>Location</th>
                      <th>Urgency</th>
                      <th>Confidence</th>
                      <th>Evidence Gaps</th>
                    </tr>
                  </thead>
                  <tbody>
                    {risk.critical_findings.map((f, idx) => (
                      <tr key={f.finding_id ?? `${f.asset_id}-${idx}`}>
                        <td>
                          <span className={severityPillClass(f.overall_severity)}>
                            {f.overall_severity}
                          </span>
                        </td>
                        <td>
                          <strong>{f.normalized_algorithm}</strong>
                        </td>
                        <td className="mono">{f.source_location}</td>
                        <td>{f.migration_urgency_score.toFixed(1)}</td>
                        <td>{f.confidence_level}</td>
                        <td>
                          {f.has_missing_evidence || f.has_conflicting_evidence
                            ? "Incomplete / Conflicting"
                            : "Complete"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      ) : null}

      {activeTab === "migration" ? (
        <div className="section-stack">
          <HorizontalBarChart
            title="Migration Decisions Breakdown"
            subtitle="Aggregate PQC remediation strategy decisions across tenant plans"
            items={Object.entries(migration?.decisions_by_type ?? {}).map(([k, v]) => ({
              label: k,
              value: v,
              color: "#0f766e",
            }))}
          />
          <section className="panel-card">
            <h2 className="panel-title">PQC Migration Plans ({migration?.total_plans ?? 0})</h2>
            {!migration || migration.plans.length === 0 ? (
              <div className="chart-empty">No migration plans created yet.</div>
            ) : (
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Plan Name</th>
                      <th>Version</th>
                      <th>Status</th>
                      <th>Stage</th>
                      <th>Assets</th>
                      <th>Blockers</th>
                      <th>Reassessment</th>
                    </tr>
                  </thead>
                  <tbody>
                    {migration.plans.map((p) => (
                      <tr key={p.plan_id}>
                        <td>
                          <strong>{p.plan_name}</strong>
                        </td>
                        <td>v{p.current_version}</td>
                        <td>{p.status}</td>
                        <td>{p.current_stage}</td>
                        <td>{p.total_assets_in_scope}</td>
                        <td>{p.blocker_count}</td>
                        <td>
                          <span
                            className={`pill ${p.reassessment_required ? "pill-high" : "pill-ok"}`}
                          >
                            {p.reassessment_required ? "Required" : "Current"}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="panel-card">
            <h2 className="panel-title">
              Open Migration Blockers ({migration?.open_blockers_total ?? 0})
            </h2>
            {!migration || migration.open_blockers.length === 0 ? (
              <div className="chart-empty">No open migration blockers recorded.</div>
            ) : (
              <div className="table-scroll">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Plan</th>
                      <th>Category</th>
                      <th>Blocker</th>
                      <th>Resolution Criteria</th>
                    </tr>
                  </thead>
                  <tbody>
                    {migration.open_blockers.map((b, idx) => (
                      <tr key={b.blocker_id ?? `${b.plan_id}-${b.blocker_key}-${idx}`}>
                        <td>
                          <span className={severityPillClass(b.severity)}>{b.severity}</span>
                        </td>
                        <td>{b.plan_name}</td>
                        <td>{b.category}</td>
                        <td>{b.title}</td>
                        <td>{b.resolution_criteria}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      ) : null}

      {activeTab === "reports" ? (
        <ReportsSection
          reports={reports}
          totalReports={totalReports}
          loading={reportsLoading}
          onRefreshReports={onRefreshReports}
        />
      ) : null}
    </div>
  );
}
