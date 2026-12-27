"""Secure HTML5 and PDF executive report rendering with SHA-256 integrity."""

from __future__ import annotations

import hashlib
import html
from datetime import datetime
from typing import Any
from uuid import UUID

from fpdf import FPDF
from fpdf.enums import WrapMode

from app.core.errors import ValidationDomainError
from app.core.sanitization import ensure_no_secret_patterns
from app.modules.reporting.contracts import (
    MAX_REPORT_BYTES,
    MAX_REPORT_TABLE_ROWS,
    AssetAnalyticsResponse,
    DashboardSummaryResponse,
    MigrationAnalyticsResponse,
    ReportFormat,
    ReportType,
    RiskAnalyticsResponse,
)


def _safe_text(value: Any, *, field_label: str = "report_content", max_len: int = 512) -> str:
    text = "" if value is None else str(value)
    cleaned = text.replace("\r", " ").replace("\n", " ").replace("\x00", "").strip()[:max_len]
    if cleaned:
        ensure_no_secret_patterns(cleaned, field_label=field_label)
    return cleaned


def _safe_pdf_text(value: Any, *, field_label: str = "report_content", max_len: int = 512) -> str:
    safe = _safe_text(value, field_label=field_label, max_len=max_len)
    # Normalize Unicode punctuation for core Helvetica PDF font compatibility.
    normalized = (
        safe.replace("\u2014", "--")
        .replace("\u2013", "-")
        .replace("\u2192", "->")
        .replace("\u2264", "<=")
        .replace("\u2265", ">=")
    )
    return normalized.encode("latin-1", errors="replace").decode("latin-1")


def _fmt_pct(value: float | None) -> str:
    return "Unavailable" if value is None else f"{value:.1f}%"


def _fmt_dt(value: datetime | None) -> str:
    return "Not specified" if value is None else value.isoformat()


class ExecutiveReportRenderer:
    """Renders sanitized, bounded executive HTML5 and PDF reports from persisted metrics."""

    def render(
        self,
        *,
        report_id: UUID,
        title: str,
        report_type: ReportType,
        report_format: ReportFormat,
        generated_at: datetime,
        period_start: datetime | None,
        period_end: datetime | None,
        summary: DashboardSummaryResponse,
        asset_analytics: AssetAnalyticsResponse,
        risk_analytics: RiskAnalyticsResponse,
        migration_analytics: MigrationAnalyticsResponse,
        source_snapshot_ids: tuple[UUID, ...],
        source_assessment_ids: tuple[UUID, ...],
        source_plan_ids: tuple[UUID, ...],
    ) -> tuple[bytes, str]:
        """Render report bytes and return ``(content_bytes, sha256_hex)``."""
        clean_title = _safe_text(title, field_label="report.title", max_len=200)
        remediation_priorities = self._build_remediation_priorities(
            risk_analytics=risk_analytics,
            migration_analytics=migration_analytics,
        )

        if report_format == ReportFormat.HTML:
            raw_bytes = self._render_html(
                report_id=report_id,
                title=clean_title,
                report_type=report_type,
                generated_at=generated_at,
                period_start=period_start,
                period_end=period_end,
                summary=summary,
                asset_analytics=asset_analytics,
                risk_analytics=risk_analytics,
                migration_analytics=migration_analytics,
                remediation_priorities=remediation_priorities,
                source_snapshot_ids=source_snapshot_ids,
                source_assessment_ids=source_assessment_ids,
                source_plan_ids=source_plan_ids,
            )
        else:
            raw_bytes = self._render_pdf(
                report_id=report_id,
                title=clean_title,
                report_type=report_type,
                generated_at=generated_at,
                period_start=period_start,
                period_end=period_end,
                summary=summary,
                asset_analytics=asset_analytics,
                risk_analytics=risk_analytics,
                migration_analytics=migration_analytics,
                remediation_priorities=remediation_priorities,
                source_snapshot_ids=source_snapshot_ids,
                source_assessment_ids=source_assessment_ids,
                source_plan_ids=source_plan_ids,
            )

        if len(raw_bytes) > MAX_REPORT_BYTES:
            raise ValidationDomainError(
                f"Generated report ({len(raw_bytes)} bytes) exceeds maximum limit "
                f"({MAX_REPORT_BYTES} bytes)."
            )
        digest = hashlib.sha256(raw_bytes).hexdigest()
        return raw_bytes, digest

    @staticmethod
    def verify_integrity(*, content_bytes: bytes, expected_sha256: str) -> bool:
        actual = hashlib.sha256(content_bytes).hexdigest()
        return actual == expected_sha256.lower()

    @staticmethod
    def _build_remediation_priorities(
        *,
        risk_analytics: RiskAnalyticsResponse,
        migration_analytics: MigrationAnalyticsResponse,
    ) -> list[dict[str, str]]:
        priorities: list[dict[str, str]] = []
        for finding in risk_analytics.critical_findings[:15]:
            priorities.append(
                {
                    "priority": finding.overall_severity.value.upper(),
                    "area": "HNDL Exposure",
                    "item": (
                        f"{finding.normalized_algorithm} @ {finding.source_location} "
                        f"(urgency {finding.migration_urgency_score:.1f})"
                    ),
                    "action": (
                        "Migrate or remediate quantum-vulnerable key establishment / evidence gaps "
                        f"(exposure={finding.exposure_category})."
                    ),
                }
            )
        for blk in migration_analytics.open_blockers[:15]:
            priorities.append(
                {
                    "priority": blk.severity.value.upper(),
                    "area": f"Migration Blocker ({blk.category})",
                    "item": f"{blk.plan_name}: {blk.title}",
                    "action": blk.resolution_criteria,
                }
            )
        return priorities[:30]

    def _render_html(
        self,
        *,
        report_id: UUID,
        title: str,
        report_type: ReportType,
        generated_at: datetime,
        period_start: datetime | None,
        period_end: datetime | None,
        summary: DashboardSummaryResponse,
        asset_analytics: AssetAnalyticsResponse,
        risk_analytics: RiskAnalyticsResponse,
        migration_analytics: MigrationAnalyticsResponse,
        remediation_priorities: list[dict[str, str]],
        source_snapshot_ids: tuple[UUID, ...],
        source_assessment_ids: tuple[UUID, ...],
        source_plan_ids: tuple[UUID, ...],
    ) -> bytes:
        def esc(val: Any) -> str:
            return html.escape(_safe_text(val), quote=True)

        warnings_html = (
            "".join(f"<li>{esc(w)}</li>" for w in summary.data_warnings)
            or "<li>No partial-module or stale-data warnings reported.</li>"
        )
        algo_rows = (
            "".join(
                f"<tr><td>{esc(row.get('normalized_algorithm'))}</td>"
                f"<td>{esc(row.get('cryptographic_mode'))}</td>"
                f"<td>{esc(row.get('readiness'))}</td>"
                f"<td>{esc(row.get('count'))}</td></tr>"
                for row in asset_analytics.top_algorithms[:MAX_REPORT_TABLE_ROWS]
            )
            or '<tr><td colspan="4">No discovered cryptographic assets available.</td></tr>'
        )
        finding_rows = (
            "".join(
                f"<tr><td>{esc(f.overall_severity.value.upper())}</td>"
                f"<td>{esc(f.normalized_algorithm)}</td>"
                f"<td>{esc(f.source_location)}</td>"
                f"<td>{esc(f.exposure_category)}</td>"
                f"<td>{esc(f.confidence_level)}</td>"
                f"<td>{esc(f'{f.migration_urgency_score:.1f}')}</td></tr>"
                for f in risk_analytics.critical_findings[:MAX_REPORT_TABLE_ROWS]
            )
            or '<tr><td colspan="6">No critical or high HNDL risk findings persisted.</td></tr>'
        )
        blocker_rows = (
            "".join(
                f"<tr><td>{esc(b.severity.value.upper())}</td>"
                f"<td>{esc(b.plan_name)}</td>"
                f"<td>{esc(b.category)}</td>"
                f"<td>{esc(b.title)}</td>"
                f"<td>{esc(b.resolution_criteria)}</td></tr>"
                for b in migration_analytics.open_blockers[:MAX_REPORT_TABLE_ROWS]
            )
            or '<tr><td colspan="5">No open migration blockers recorded.</td></tr>'
        )
        priority_rows = (
            "".join(
                f"<tr><td>{esc(p['priority'])}</td>"
                f"<td>{esc(p['area'])}</td>"
                f"<td>{esc(p['item'])}</td>"
                f"<td>{esc(p['action'])}</td></tr>"
                for p in remediation_priorities
            )
            or '<tr><td colspan="4">No open remediation priorities recorded.</td></tr>'
        )
        metric_rows = "".join(
            f"<tr><td>{esc(m.metric_key)}</td><td>{esc(m.definition)}</td>"
            f"<td>{esc(m.authoritative_source)}</td></tr>"
            for m in summary.metric_definitions
        )

        snap_ids_str = esc(", ".join(str(x) for x in source_snapshot_ids[:20]) or "None")
        assess_ids_str = esc(", ".join(str(x) for x in source_assessment_ids[:20]) or "None")
        plan_ids_str = esc(", ".join(str(x) for x in source_plan_ids[:20]) or "None")

        doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>{esc(title)} — Q-Shield Enterprise</title>
<style>
  body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    margin: 2rem; color: #0f172a; background: #ffffff; line-height: 1.5;
  }}
  h1, h2 {{ color: #0b2545; border-bottom: 1px solid #cbd5e1; padding-bottom: 0.35rem; }}
  .meta {{
    background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px;
    padding: 1rem; margin-bottom: 1.5rem; font-size: 0.9rem;
  }}
  .grid {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 0.75rem; margin: 1rem 0;
  }}
  .card {{
    border: 1px solid #cbd5e1; border-radius: 6px; padding: 0.75rem; background: #f8fafc;
  }}
  .card .label {{ font-size: 0.8rem; color: #475569; text-transform: uppercase; }}
  .card .value {{ font-size: 1.4rem; font-weight: 700; color: #0f172a; }}
  table {{ width: 100%; border-collapse: collapse; margin: 1rem 0; font-size: 0.88rem; }}
  th, td {{
    border: 1px solid #cbd5e1; padding: 0.45rem 0.6rem;
    text-align: left; vertical-align: top;
  }}
  th {{ background: #f1f5f9; font-weight: 600; }}
  .warn {{
    background: #fffbeb; border-left: 4px solid #d97706;
    padding: 0.75rem 1rem; margin: 1rem 0;
  }}
</style>
</head>
<body>
<h1>{esc(title)}</h1>
<div class="meta">
  <strong>Report ID:</strong> {esc(report_id)} |
  <strong>Report Type:</strong> {esc(report_type.value)} |
  <strong>Tenant Scope:</strong> {esc(summary.tenant_id)}<br/>
  <strong>Generated At (UTC):</strong> {esc(_fmt_dt(generated_at))} |
  <strong>Reporting Period:</strong>
  {esc(_fmt_dt(period_start))} to {esc(_fmt_dt(period_end))}<br/>
  <strong>Telemetry Status:</strong> {esc(summary.data_status.value.upper())} |
  <strong>Active CBOM Snapshots:</strong> {esc(len(source_snapshot_ids))} |
  <strong>HNDL Assessments:</strong> {esc(len(source_assessment_ids))} |
  <strong>Migration Plans:</strong> {esc(len(source_plan_ids))}
</div>

<div class="warn">
  <strong>Data Completeness &amp; Staleness Notices</strong>
  <ul>{warnings_html}</ul>
</div>

<h2>1. Executive Posture Summary</h2>
<div class="grid">
  <div class="card"><div class="label">Discovered Assets</div>
    <div class="value">{esc(summary.total_discovered_assets)}</div></div>
  <div class="card"><div class="label">Quantum Vulnerable</div>
    <div class="value">{esc(summary.quantum_vulnerable_count)}</div></div>
  <div class="card"><div class="label">Critical / High HNDL</div>
    <div class="value">{esc(summary.critical_high_findings_count)}</div></div>
  <div class="card"><div class="label">Migration Completion</div>
    <div class="value">{esc(_fmt_pct(summary.migration_completion_percent))}</div></div>
  <div class="card"><div class="label">Open Blockers</div>
    <div class="value">{esc(summary.open_blockers_count)}</div></div>
  <div class="card"><div class="label">Assessment Coverage</div>
    <div class="value">{esc(_fmt_pct(summary.assessment_coverage_percent))}</div></div>
  <div class="card"><div class="label">Evidence Completeness</div>
    <div class="value">{esc(_fmt_pct(summary.evidence_completeness_percent))}</div></div>
  <div class="card"><div class="label">Stale Assessments / Plans</div>
    <div class="value">{esc(summary.stale_assessments_count)} /
    {esc(summary.stale_plans_count)}</div></div>
</div>

<h2>2. Enterprise Cryptographic Inventory &amp; Quantum Exposure</h2>
<p>Mode breakdown (deduplicated across latest snapshot per target):
Classical=<strong>{esc(summary.classical_count)}</strong>,
Hybrid=<strong>{esc(summary.hybrid_count)}</strong>,
Post-Quantum=<strong>{esc(summary.pqc_count)}</strong>,
Unknown=<strong>{esc(summary.unknown_count)}</strong>.</p>
<table>
  <thead>
    <tr><th>Normalized Algorithm</th><th>Mode</th><th>Readiness</th><th>Count</th></tr>
  </thead>
  <tbody>{algo_rows}</tbody>
</table>

<h2>3. HNDL Risk Overview &amp; Critical Findings</h2>
<p>Assessments evaluated:
<strong>{esc(risk_analytics.total_assessments_evaluated)}</strong> |
Total findings: <strong>{esc(risk_analytics.total_findings)}</strong> |
Incomplete evidence findings:
<strong>{esc(risk_analytics.incomplete_evidence_findings_count)}</strong></p>
<table>
  <thead>
    <tr><th>Severity</th><th>Algorithm</th><th>Source Location</th>
    <th>Exposure Category</th><th>Confidence</th><th>Urgency</th></tr>
  </thead>
  <tbody>{finding_rows}</tbody>
</table>

<h2>4. PQC Migration Progress, Blockers &amp; Dependencies</h2>
<p>Total plans: <strong>{esc(migration_analytics.total_plans)}</strong> |
Verified provider decisions:
<strong>{esc(migration_analytics.provider_verified_decisions)}</strong> |
Unverified provider decisions:
<strong>{esc(migration_analytics.provider_unverified_decisions)}</strong> |
Failed provider decisions:
<strong>{esc(migration_analytics.provider_failed_decisions)}</strong> |
Ambiguous / cyclic plan graphs:
<strong>{esc(migration_analytics.ambiguous_dependency_plans)} /
{esc(migration_analytics.cycles_detected_plans)}</strong></p>
<table>
  <thead>
    <tr><th>Severity</th><th>Plan</th><th>Category</th>
    <th>Blocker</th><th>Resolution Criteria</th></tr>
  </thead>
  <tbody>{blocker_rows}</tbody>
</table>

<h2>5. Recommended Remediation Priorities</h2>
<table>
  <thead>
    <tr><th>Priority</th><th>Domain</th><th>Asset / Blocker</th><th>Required Action</th></tr>
  </thead>
  <tbody>{priority_rows}</tbody>
</table>

<h2>6. Evidence References, Methodology &amp; Limitations</h2>
<p><strong>Source Snapshot IDs:</strong> {snap_ids_str}</p>
<p><strong>Source HNDL Assessment IDs:</strong> {assess_ids_str}</p>
<p><strong>Source Migration Plan IDs:</strong> {plan_ids_str}</p>
<table>
  <thead>
    <tr><th>Metric Key</th><th>Methodology Definition</th><th>Authoritative Source</th></tr>
  </thead>
  <tbody>{metric_rows}</tbody>
</table>
<p><em>Limitation Notice: Figures reflect persisted tenant CBOM snapshots,
HNDL assessments, and PQC migration plans at generation time. Symmetric algorithms such as
AES-256-GCM never denote quantum safety without verified post-quantum or hybrid key
establishment.</em></p>
</body>
</html>
"""
        return doc.encode("utf-8")

    def _render_pdf(
        self,
        *,
        report_id: UUID,
        title: str,
        report_type: ReportType,
        generated_at: datetime,
        period_start: datetime | None,
        period_end: datetime | None,
        summary: DashboardSummaryResponse,
        asset_analytics: AssetAnalyticsResponse,
        risk_analytics: RiskAnalyticsResponse,
        migration_analytics: MigrationAnalyticsResponse,
        remediation_priorities: list[dict[str, str]],
        source_snapshot_ids: tuple[UUID, ...],
        source_assessment_ids: tuple[UUID, ...],
        source_plan_ids: tuple[UUID, ...],
    ) -> bytes:
        pdf = FPDF(orientation="P", unit="mm", format="A4")
        pdf.set_auto_page_break(auto=True, margin=15)
        pdf.add_page()

        def write_line(text_val: str, *, line_h: float = 5.0) -> None:
            pdf.set_x(pdf.l_margin)
            pdf.multi_cell(
                pdf.epw,
                line_h,
                text=_safe_pdf_text(text_val, max_len=300),
                new_x="LMARGIN",
                new_y="NEXT",
                wrapmode=WrapMode.CHAR,
            )

        pdf.set_font("Helvetica", style="B", size=16)
        write_line(title[:160], line_h=8.0)
        pdf.set_font("Helvetica", size=9)
        write_line(
            f"Report ID: {report_id} | Type: {report_type.value} | "
            f"Tenant: {summary.tenant_id} | Status: {summary.data_status.value.upper()}"
        )
        write_line(
            f"Generated (UTC): {_fmt_dt(generated_at)} | "
            f"Period: {_fmt_dt(period_start)} to {_fmt_dt(period_end)}"
        )
        pdf.ln(3)

        def section(heading: str) -> None:
            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", style="B", size=12)
            pdf.cell(pdf.epw, 7, text=_safe_pdf_text(heading), new_x="LMARGIN", new_y="NEXT")
            pdf.set_font("Helvetica", size=9)

        section("1. Executive Summary")
        kpi_lines = [
            f"Total Unique Discovered Assets: {summary.total_discovered_assets} "
            f"(Targets: {summary.unique_targets_count}, "
            f"Snapshots: {summary.active_snapshots_count})",
            f"Algorithm Modes: Classical={summary.classical_count}, Hybrid={summary.hybrid_count}, "
            f"PQC={summary.pqc_count}, Unknown={summary.unknown_count}",
            f"Quantum-Vulnerable Assets: {summary.quantum_vulnerable_count} | "
            f"Critical/High HNDL Findings: {summary.critical_high_findings_count}",
            f"Migration Completion: {_fmt_pct(summary.migration_completion_percent)} | "
            f"Open Blockers: {summary.open_blockers_count} | "
            f"Unresolved Dependencies: {summary.unresolved_dependencies_count}",
            f"Assessment Coverage: {_fmt_pct(summary.assessment_coverage_percent)} | "
            f"Evidence Completeness: {_fmt_pct(summary.evidence_completeness_percent)} | "
            f"Stale Assessments/Plans: "
            f"{summary.stale_assessments_count}/{summary.stale_plans_count}",
        ]
        for line in kpi_lines:
            write_line(line)
        if summary.data_warnings:
            for warn in summary.data_warnings[:10]:
                write_line(f"Warning: {warn}")
        pdf.ln(2)

        section("2. Enterprise Cryptographic Inventory (Top Observed Algorithms)")
        if asset_analytics.top_algorithms:
            for row in asset_analytics.top_algorithms[:25]:
                write_line(
                    f"- {row.get('normalized_algorithm')} "
                    f"[{row.get('cryptographic_mode')}/{row.get('readiness')}]: "
                    f"{row.get('count')} asset(s)"
                )
        else:
            write_line("No cryptographic assets discovered in active snapshots.")
        pdf.ln(2)

        section("3. HNDL Risk Overview & Critical Findings")
        write_line(
            f"Evaluated Assessments: {risk_analytics.total_assessments_evaluated} | "
            f"Total Findings: {risk_analytics.total_findings} | "
            f"Incomplete Evidence: {risk_analytics.incomplete_evidence_findings_count}"
        )
        if risk_analytics.critical_findings:
            for f in risk_analytics.critical_findings[:25]:
                write_line(
                    f"- [{f.overall_severity.value.upper()}] {f.normalized_algorithm} @ "
                    f"{f.source_location} | urgency={f.migration_urgency_score:.1f} | "
                    f"confidence={f.confidence_level}"
                )
        else:
            write_line("No critical or high HNDL findings persisted.")
        pdf.ln(2)

        section("4. PQC Migration Progress, Blockers & Remediation Priorities")
        write_line(
            f"Plans: {migration_analytics.total_plans} | "
            f"Provider Verified/Unverified/Failed Decisions: "
            f"{migration_analytics.provider_verified_decisions}/"
            f"{migration_analytics.provider_unverified_decisions}/"
            f"{migration_analytics.provider_failed_decisions}"
        )
        if remediation_priorities:
            for p in remediation_priorities[:25]:
                write_line(f"- [{p['priority']}] {p['area']} - {p['item']} -> {p['action']}")
        else:
            write_line("No open migration blockers or priority items recorded.")
        pdf.ln(2)

        section("5. Source References & Methodology Limitations")
        write_line(
            f"Snapshot IDs ({len(source_snapshot_ids)}): "
            + (", ".join(str(x) for x in source_snapshot_ids[:10]) or "None")
        )
        write_line(
            f"Assessment IDs ({len(source_assessment_ids)}): "
            + (", ".join(str(x) for x in source_assessment_ids[:10]) or "None")
        )
        write_line(
            f"Migration Plan IDs ({len(source_plan_ids)}): "
            + (", ".join(str(x) for x in source_plan_ids[:10]) or "None")
        )
        write_line(
            "Note: Metrics summarize authoritative Crypto Engine, Discovery CBOM, HNDL Risk, "
            "and Migration Engine records at generation time. AES-256-GCM requires PQC/hybrid "
            "key establishment before claiming quantum safety."
        )
        return bytes(pdf.output())
