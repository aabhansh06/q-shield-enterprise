"""Enterprise Security Dashboard & Executive Risk Reporting module.

Allowed module dependencies: discovery, crypto_engine, risk_engine, migration_engine, audit.
"""

from app.modules.reporting.contracts import (
    MAX_REPORT_BYTES,
    MAX_REPORT_RETENTION_DAYS,
    MAX_REPORT_TABLE_ROWS,
    MAX_REPORT_TREND_DAYS,
    MAX_REPORTING_SNAPSHOT_ASSETS,
    AssetAnalyticsResponse,
    CreateExecutiveReportRequest,
    CriticalRiskFindingView,
    DashboardSummaryResponse,
    DashboardTrendsResponse,
    DataAvailabilityStatus,
    ExecutiveReportDownload,
    ExecutiveReportSummary,
    HighPriorityAssetView,
    HistoricalTrendPoint,
    MetricDefinition,
    MigrationAnalyticsResponse,
    MigrationPlanStatusItem,
    OpenBlockerSummaryView,
    ReportCleanupResult,
    ReportFormat,
    ReportingPort,
    ReportStatus,
    ReportType,
    RiskAnalyticsResponse,
)
from app.modules.reporting.renderer import ExecutiveReportRenderer
from app.modules.reporting.repository import ExecutiveReportRepository
from app.modules.reporting.service import ReportingService

__all__ = [
    "MAX_REPORTING_SNAPSHOT_ASSETS",
    "MAX_REPORT_BYTES",
    "MAX_REPORT_RETENTION_DAYS",
    "MAX_REPORT_TABLE_ROWS",
    "MAX_REPORT_TREND_DAYS",
    "AssetAnalyticsResponse",
    "CreateExecutiveReportRequest",
    "CriticalRiskFindingView",
    "DashboardSummaryResponse",
    "DashboardTrendsResponse",
    "DataAvailabilityStatus",
    "ExecutiveReportDownload",
    "ExecutiveReportRenderer",
    "ExecutiveReportRepository",
    "ExecutiveReportSummary",
    "HighPriorityAssetView",
    "HistoricalTrendPoint",
    "MetricDefinition",
    "MigrationAnalyticsResponse",
    "MigrationPlanStatusItem",
    "OpenBlockerSummaryView",
    "ReportCleanupResult",
    "ReportFormat",
    "ReportStatus",
    "ReportType",
    "ReportingPort",
    "ReportingService",
    "RiskAnalyticsResponse",
]
