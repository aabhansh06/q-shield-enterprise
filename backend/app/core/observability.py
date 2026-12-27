"""Thread-safe, secret-free operational metrics registry and Prometheus exposition."""

from __future__ import annotations

import threading
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

_LATENCY_BUCKETS_SECONDS: tuple[float, ...] = (0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)


@dataclass
class ObservabilityRegistry:
    """In-process Prometheus-compatible counter and latency histogram registry."""

    _lock: threading.Lock = field(default_factory=threading.Lock)
    _http_requests_total: dict[tuple[str, str], int] = field(
        default_factory=lambda: defaultdict(int)
    )
    _http_errors_total: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    _http_latency_count: int = 0
    _http_latency_sum: float = 0.0
    _http_latency_buckets: list[int] = field(
        default_factory=lambda: [0] * (len(_LATENCY_BUCKETS_SECONDS) + 1)
    )
    _rate_limited_total: int = 0
    _audit_events_total: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    _audit_failures_total: int = 0
    _module_operations_total: dict[tuple[str, str], int] = field(
        default_factory=lambda: defaultdict(int)
    )

    def record_http_request(
        self, *, method: str, status_code: int, duration_seconds: float
    ) -> None:
        safe_method = method.upper()[:16]
        status_class = f"{status_code // 100}xx"
        dur = max(0.0, float(duration_seconds))
        with self._lock:
            self._http_requests_total[(safe_method, status_class)] += 1
            if status_code >= 400:
                self._http_errors_total[status_class] += 1
            self._http_latency_count += 1
            self._http_latency_sum += dur
            placed = False
            for idx, bound in enumerate(_LATENCY_BUCKETS_SECONDS):
                if dur <= bound:
                    self._http_latency_buckets[idx] += 1
                    placed = True
            if not placed:
                self._http_latency_buckets[-1] += 1
            # Prometheus cumulative histogram semantics: +Inf includes every observation
            if placed:
                self._http_latency_buckets[-1] += 1

    def record_rate_limited(self) -> None:
        with self._lock:
            self._rate_limited_total += 1

    def record_audit_event(self, *, source_module: str, outcome: str) -> None:
        with self._lock:
            self._audit_events_total[source_module] += 1
            self._module_operations_total[(source_module, outcome)] += 1

    def record_audit_failure(self) -> None:
        with self._lock:
            self._audit_failures_total += 1

    def record_module_operation(self, *, module: str, outcome: str) -> None:
        with self._lock:
            self._module_operations_total[(module, outcome)] += 1

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            avg_ms = (
                round((self._http_latency_sum / self._http_latency_count) * 1000.0, 3)
                if self._http_latency_count > 0
                else 0.0
            )
            return {
                "http_requests_total": {
                    f"{m}:{sc}": cnt for (m, sc), cnt in sorted(self._http_requests_total.items())
                },
                "http_errors_total": dict(sorted(self._http_errors_total.items())),
                "http_latency_count": self._http_latency_count,
                "http_latency_avg_ms": avg_ms,
                "rate_limited_total": self._rate_limited_total,
                "audit_events_total": dict(sorted(self._audit_events_total.items())),
                "audit_failures_total": self._audit_failures_total,
                "module_operations_total": {
                    f"{mod}:{out}": cnt
                    for (mod, out), cnt in sorted(self._module_operations_total.items())
                },
            }

    def render_prometheus_text(self) -> str:
        """Render Prometheus text exposition v0.0.4 without PII, tokens, or payloads."""
        lines: list[str] = [
            "# HELP qshield_http_requests_total Total HTTP requests by method and status class.",
            "# TYPE qshield_http_requests_total counter",
        ]
        with self._lock:
            for (method, status_class), cnt in sorted(self._http_requests_total.items()):
                lines.append(
                    f"qshield_http_requests_total"
                    f'{{method="{method}",status_class="{status_class}"}} {cnt}'
                )
            lines.extend(
                [
                    "# HELP qshield_http_request_duration_seconds HTTP latency histogram.",
                    "# TYPE qshield_http_request_duration_seconds histogram",
                ]
            )
            for idx, bound in enumerate(_LATENCY_BUCKETS_SECONDS):
                lines.append(
                    f'qshield_http_request_duration_seconds_bucket{{le="{bound}"}} '
                    f"{self._http_latency_buckets[idx]}"
                )
            lines.append(
                f'qshield_http_request_duration_seconds_bucket{{le="+Inf"}} '
                f"{self._http_latency_buckets[-1]}"
            )
            lines.append(f"qshield_http_request_duration_seconds_sum {self._http_latency_sum:.6f}")
            lines.append(f"qshield_http_request_duration_seconds_count {self._http_latency_count}")
            lines.extend(
                [
                    "# HELP qshield_rate_limited_total Total requests rejected with HTTP 429.",
                    "# TYPE qshield_rate_limited_total counter",
                    f"qshield_rate_limited_total {self._rate_limited_total}",
                    "# HELP qshield_audit_failures_total Total failed audit persistence attempts.",
                    "# TYPE qshield_audit_failures_total counter",
                    f"qshield_audit_failures_total {self._audit_failures_total}",
                    "# HELP qshield_audit_events_total Persisted audit events by source module.",
                    "# TYPE qshield_audit_events_total counter",
                ]
            )
            for mod, cnt in sorted(self._audit_events_total.items()):
                lines.append(f'qshield_audit_events_total{{source_module="{mod}"}} {cnt}')
            lines.extend(
                [
                    "# HELP qshield_module_operations_total Module security operations by outcome.",
                    "# TYPE qshield_module_operations_total counter",
                ]
            )
            for (mod, outcome), cnt in sorted(self._module_operations_total.items()):
                lines.append(
                    f'qshield_module_operations_total{{module="{mod}",outcome="{outcome}"}} {cnt}'
                )
        return "\n".join(lines) + "\n"


_DEFAULT_OBSERVABILITY_REGISTRY = ObservabilityRegistry()


def get_observability_registry() -> ObservabilityRegistry:
    """Return the process-wide secret-free observability registry."""
    return _DEFAULT_OBSERVABILITY_REGISTRY
