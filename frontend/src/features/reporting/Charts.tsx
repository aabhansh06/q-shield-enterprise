import type { HistoricalTrendPoint } from "../../types/api";

export interface BreakdownSlice {
  key: string;
  label: string;
  value: number;
  color: string;
}

interface DonutBreakdownChartProps {
  title: string;
  subtitle: string;
  centerLabel: string;
  slices: BreakdownSlice[];
}

export function DonutBreakdownChart({
  title,
  subtitle,
  centerLabel,
  slices,
}: DonutBreakdownChartProps) {
  const total = slices.reduce((sum, s) => sum + Math.max(0, s.value), 0);
  const radius = 44;
  const circumference = 2 * Math.PI * radius;

  let cumulativeOffset = 0;

  return (
    <section className="panel-card" aria-label={title}>
      <div className="panel-header">
        <div>
          <h3 className="panel-title">{title}</h3>
          <p className="panel-subtitle">{subtitle}</p>
        </div>
      </div>

      {total === 0 ? (
        <div className="chart-empty" role="status">
          No active tenant data recorded yet.
        </div>
      ) : (
        <div className="donut-layout">
          <svg
            viewBox="0 0 120 120"
            className="donut-svg"
            role="img"
            aria-label={`${title}: total ${total}`}
          >
            <title>{title}</title>
            <desc>{slices.map((s) => `${s.label}: ${s.value}`).join(", ")}</desc>
            <circle
              cx="60"
              cy="60"
              r={radius}
              fill="none"
              stroke="#e2e8f0"
              strokeWidth="16"
            />
            {slices
              .filter((s) => s.value > 0)
              .map((slice) => {
                const segLen = (slice.value / total) * circumference;
                const dashArray = `${segLen} ${Math.max(0, circumference - segLen)}`;
                const dashOffset = -cumulativeOffset;
                cumulativeOffset += segLen;
                return (
                  <circle
                    key={slice.key}
                    cx="60"
                    cy="60"
                    r={radius}
                    fill="none"
                    stroke={slice.color}
                    strokeWidth="16"
                    strokeDasharray={dashArray}
                    strokeDashoffset={dashOffset}
                    transform="rotate(-90 60 60)"
                  />
                );
              })}
            <text x="60" y="57" textAnchor="middle" className="donut-center-value">
              {total.toLocaleString()}
            </text>
            <text x="60" y="72" textAnchor="middle" className="donut-center-label">
              {centerLabel}
            </text>
          </svg>

          <ul className="legend-list">
            {slices.map((slice) => {
              const pct = total > 0 ? ((slice.value / total) * 100).toFixed(1) : "0.0";
              return (
                <li key={slice.key} className="legend-item">
                  <span className="legend-label-wrap">
                    <span
                      className="legend-dot"
                      style={{ backgroundColor: slice.color }}
                      aria-hidden="true"
                    />
                    <span>{slice.label}</span>
                  </span>
                  <span className="legend-value">
                    <strong>{slice.value.toLocaleString()}</strong>
                    <span className="legend-pct">{pct}%</span>
                  </span>
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </section>
  );
}

interface HorizontalBarItem {
  label: string;
  value: number;
  badge?: string;
  color?: string;
}

interface HorizontalBarChartProps {
  title: string;
  subtitle: string;
  items: HorizontalBarItem[];
  emptyMessage?: string;
}

export function HorizontalBarChart({
  title,
  subtitle,
  items,
  emptyMessage = "No persisted items in scope.",
}: HorizontalBarChartProps) {
  const maxVal = items.reduce((m, item) => Math.max(m, item.value), 0);

  return (
    <section className="panel-card" aria-label={title}>
      <div className="panel-header">
        <div>
          <h3 className="panel-title">{title}</h3>
          <p className="panel-subtitle">{subtitle}</p>
        </div>
      </div>

      {items.length === 0 || maxVal === 0 ? (
        <div className="chart-empty" role="status">
          {emptyMessage}
        </div>
      ) : (
        <div className="bar-list">
          {items.map((item, index) => {
            const widthPct = Math.max(2, Math.round((item.value / maxVal) * 100));
            return (
              <div key={`${item.label}-${index}`} className="bar-row">
                <div className="bar-row-head">
                  <span className="bar-label">
                    {item.label}
                    {item.badge ? <span className="inline-badge">{item.badge}</span> : null}
                  </span>
                  <span className="bar-count">{item.value.toLocaleString()}</span>
                </div>
                <div className="bar-track" aria-hidden="true">
                  <div
                    className="bar-fill"
                    style={{
                      width: `${widthPct}%`,
                      backgroundColor: item.color ?? "#1d4ed8",
                    }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}

interface TrendSparkChartProps {
  points: HistoricalTrendPoint[];
}

export function TrendSparkChart({ points }: TrendSparkChartProps) {
  const sorted = [...points].sort(
    (a, b) => new Date(a.recorded_at).getTime() - new Date(b.recorded_at).getTime(),
  );
  const svgWidth = 560;
  const svgHeight = 160;
  const padX = 24;
  const padY = 20;
  const usableW = svgWidth - padX * 2;
  const usableH = svgHeight - padY * 2;

  const maxY = Math.max(
    1,
    ...sorted.map((p) => p.critical_high_count),
  );

  const coords = sorted.map((p, idx) => {
    const x =
      sorted.length <= 1 ? padX + usableW / 2 : padX + (idx / (sorted.length - 1)) * usableW;
    const y = padY + usableH - (p.critical_high_count / maxY) * usableH;
    return { x, y, point: p };
  });

  const polyline = coords.map((c) => `${c.x.toFixed(1)},${c.y.toFixed(1)}`).join(" ");

  return (
    <section className="panel-card" aria-label="Historical Risk & Migration Trend">
      <div className="panel-header">
        <div>
          <h3 className="panel-title">Historical Risk &amp; Remediation Trend</h3>
          <p className="panel-subtitle">
            Chronological trail from persisted HNDL assessments and migration plan versions
          </p>
        </div>
      </div>

      {sorted.length === 0 ? (
        <div className="chart-empty" role="status">
          No historical assessments or migration versions recorded inside this time window.
        </div>
      ) : (
        <div>
          <svg
            viewBox={`0 0 ${svgWidth} ${svgHeight}`}
            className="trend-svg"
            role="img"
            aria-label={`Trend line across ${sorted.length} historical checkpoints`}
          >
            <title>Critical/High Finding &amp; Blocker Count Over Time</title>
            <line x1={padX} y1={padY + usableH} x2={svgWidth - padX} y2={padY + usableH} stroke="#cbd5e1" />
            <line x1={padX} y1={padY} x2={padX} y2={padY + usableH} stroke="#cbd5e1" />
            {coords.length >= 2 ? (
              <polyline
                fill="none"
                stroke="#0f766e"
                strokeWidth="2.5"
                points={polyline}
              />
            ) : null}
            {coords.map((c) => (
              <g key={`${c.point.point_type}-${c.point.reference_id}`}>
                <circle cx={c.x} cy={c.y} r="4.5" fill="#0f766e" stroke="#ffffff" strokeWidth="1.5">
                  <title>{`${c.point.label}: critical/high=${c.point.critical_high_count}`}</title>
                </circle>
              </g>
            ))}
          </svg>
          <div className="trend-caption-list">
            {sorted.slice(-4).map((p) => (
              <div key={`${p.point_type}-${p.reference_id}`} className="trend-caption-item">
                <span className="mono">{new Date(p.recorded_at).toLocaleDateString()}</span>
                <span>{p.label}</span>
                <span>
                  Crit/High: <strong>{p.critical_high_count}</strong>
                  {p.migration_completion_percent !== null
                    ? ` | Completion: ${p.migration_completion_percent.toFixed(1)}%`
                    : ""}
                  {p.average_urgency_score !== null
                    ? ` | Avg Urgency: ${p.average_urgency_score.toFixed(1)}`
                    : ""}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
