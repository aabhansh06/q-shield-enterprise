import { useState, type FormEvent } from "react";
import {
  ApiClientError,
  cleanupExpiredReports,
  createExecutiveReport,
  downloadExecutiveReport,
} from "../../services/apiClient";
import type {
  ExecutiveReportSummary,
  ReportFormat,
  ReportType,
} from "../../types/api";

interface ReportsSectionProps {
  reports: ExecutiveReportSummary[];
  totalReports: number;
  loading: boolean;
  onRefreshReports: () => Promise<void>;
}

export function ReportsSection({
  reports,
  totalReports,
  loading,
  onRefreshReports,
}: ReportsSectionProps) {
  const [title, setTitle] = useState("Enterprise PQC & HNDL Executive Security Report");
  const [reportType, setReportType] = useState<ReportType>("executive_posture");
  const [reportFormat, setReportFormat] = useState<ReportFormat>("pdf");
  const [retentionDays, setRetentionDays] = useState<number>(365);
  const [periodStart, setPeriodStart] = useState<string>("");
  const [periodEnd, setPeriodEnd] = useState<string>("");
  const [busy, setBusy] = useState<boolean>(false);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<{
    kind: "success" | "error";
    text: string;
  } | null>(null);

  async function handleGenerate(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setStatusMessage(null);
    try {
      const created = await createExecutiveReport({
        title: title.trim() || "Enterprise PQC & HNDL Executive Security Report",
        report_type: reportType,
        report_format: reportFormat,
        retention_days: retentionDays,
        reporting_period_start: periodStart ? new Date(periodStart).toISOString() : null,
        reporting_period_end: periodEnd ? new Date(periodEnd).toISOString() : null,
      });
      setStatusMessage({
        kind: "success",
        text: `Generated ${created.report_format.toUpperCase()} report (${created.content_size_bytes.toLocaleString()} bytes, SHA-256: ${created.content_sha256.slice(0, 12)}...).`,
      });
      await onRefreshReports();
    } catch (err: unknown) {
      const msg =
        err instanceof ApiClientError
          ? `${err.code}: ${err.message}`
          : "Failed to generate executive report.";
      setStatusMessage({ kind: "error", text: msg });
    } finally {
      setBusy(false);
    }
  }

  async function handleDownload(report: ExecutiveReportSummary) {
    setDownloadingId(report.report_id);
    setStatusMessage(null);
    try {
      const artifact = await downloadExecutiveReport(report.report_id);
      const url = URL.createObjectURL(artifact.blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = artifact.filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);

      const digestNote =
        artifact.integrityMatchesClientDigest === true
          ? "Client SHA-256 digest verified."
          : artifact.integrityMatchesClientDigest === false
            ? "WARNING: Client SHA-256 digest mismatch!"
            : "Downloaded with server SHA-256 verification.";

      setStatusMessage({
        kind: artifact.integrityMatchesClientDigest === false ? "error" : "success",
        text: `Downloaded ${artifact.filename}. ${digestNote}`,
      });
    } catch (err: unknown) {
      const msg =
        err instanceof ApiClientError
          ? `${err.code}: ${err.message}`
          : "Report download failed.";
      setStatusMessage({ kind: "error", text: msg });
    } finally {
      setDownloadingId(null);
    }
  }

  async function handleCleanup() {
    setBusy(true);
    setStatusMessage(null);
    try {
      const result = await cleanupExpiredReports();
      setStatusMessage({
        kind: "success",
        text: `Retention cleanup complete: deleted ${result.deleted_count} expired report(s).`,
      });
      await onRefreshReports();
    } catch (err: unknown) {
      const msg =
        err instanceof ApiClientError
          ? `${err.code}: ${err.message}`
          : "Report retention cleanup failed.";
      setStatusMessage({ kind: "error", text: msg });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="section-stack">
      <section className="panel-card" aria-label="Generate Executive Report">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Executive Risk Report Generator</h2>
            <p className="panel-subtitle">
              Generate immutable, SHA-256 verified HTML5 or PDF reports from persisted tenant telemetry
            </p>
          </div>
          <button
            type="button"
            className="btn-secondary"
            disabled={busy || loading}
            onClick={() => void handleCleanup()}
          >
            Purge Expired Reports
          </button>
        </div>

        <form className="report-form" onSubmit={(e) => void handleGenerate(e)}>
          <label className="form-field form-field-wide">
            <span>Report Title</span>
            <input
              type="text"
              maxLength={200}
              required
              value={title}
              onChange={(e) => setTitle(e.target.value)}
            />
          </label>

          <label className="form-field">
            <span>Report Scope</span>
            <select
              value={reportType}
              onChange={(e) => setReportType(e.target.value as ReportType)}
            >
              <option value="executive_posture">Executive Security Posture</option>
              <option value="hndl_risk_brief">HNDL Risk Brief</option>
              <option value="pqc_migration_status">PQC Migration Status</option>
            </select>
          </label>

          <label className="form-field">
            <span>Format</span>
            <select
              value={reportFormat}
              onChange={(e) => setReportFormat(e.target.value as ReportFormat)}
            >
              <option value="pdf">PDF (Print-Ready)</option>
              <option value="html">HTML5 (Escaped Portable)</option>
            </select>
          </label>

          <label className="form-field">
            <span>Retention (Days)</span>
            <input
              type="number"
              min={1}
              max={3650}
              value={retentionDays}
              onChange={(e) => setRetentionDays(Math.max(1, Number(e.target.value) || 365))}
            />
          </label>

          <label className="form-field">
            <span>Period Start (Optional)</span>
            <input
              type="date"
              value={periodStart}
              onChange={(e) => setPeriodStart(e.target.value)}
            />
          </label>

          <label className="form-field">
            <span>Period End (Optional)</span>
            <input
              type="date"
              value={periodEnd}
              onChange={(e) => setPeriodEnd(e.target.value)}
            />
          </label>

          <div className="form-actions">
            <button type="submit" className="btn-primary" disabled={busy}>
              {busy ? "Generating..." : "Generate Verified Report"}
            </button>
          </div>
        </form>

        {statusMessage ? (
          <div
            role={statusMessage.kind === "error" ? "alert" : "status"}
            className={statusMessage.kind === "error" ? "banner banner-error" : "banner banner-ok"}
          >
            {statusMessage.text}
          </div>
        ) : null}
      </section>

      <section className="panel-card" aria-label="Persisted Executive Reports History">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Generated Report History ({totalReports})</h2>
            <p className="panel-subtitle">
              All reports are tenant-isolated and re-verified against their SHA-256 checksum on download
            </p>
          </div>
          <button
            type="button"
            className="btn-secondary"
            disabled={loading}
            onClick={() => void onRefreshReports()}
          >
            Refresh List
          </button>
        </div>

        {loading ? (
          <p className="muted-note">Loading persisted executive reports...</p>
        ) : reports.length === 0 ? (
          <div className="chart-empty" role="status">
            No executive reports have been generated for this tenant yet.
          </div>
        ) : (
          <div className="table-scroll">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Title</th>
                  <th>Type</th>
                  <th>Format</th>
                  <th>SHA-256 Integrity</th>
                  <th>Size</th>
                  <th>Generated (UTC)</th>
                  <th>Retention Expiry</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {reports.map((rep) => (
                  <tr key={rep.report_id}>
                    <td>
                      <strong>{rep.title}</strong>
                      <div className="mono muted-sub">{rep.report_id.slice(0, 8)}</div>
                    </td>
                    <td>{rep.report_type}</td>
                    <td>
                      <span className="pill pill-neutral">{rep.report_format.toUpperCase()}</span>
                    </td>
                    <td>
                      <span
                        className={`pill ${rep.integrity_verified ? "pill-ok" : "pill-critical"}`}
                      >
                        {rep.integrity_verified ? "Verified" : "Integrity Mismatch"}
                      </span>
                      <div className="mono muted-sub">{rep.content_sha256.slice(0, 14)}...</div>
                    </td>
                    <td>{(rep.content_size_bytes / 1024).toFixed(1)} KiB</td>
                    <td className="mono">{new Date(rep.created_at).toISOString()}</td>
                    <td className="mono">
                      {rep.retention_expires_at
                        ? new Date(rep.retention_expires_at).toLocaleDateString()
                        : "None"}
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn-secondary"
                        disabled={!rep.integrity_verified || downloadingId === rep.report_id}
                        onClick={() => void handleDownload(rep)}
                      >
                        {downloadingId === rep.report_id ? "Downloading..." : "Download"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
