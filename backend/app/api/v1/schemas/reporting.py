"""Request and response schemas for Enterprise Dashboard & Executive Reporting APIs."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from app.modules.reporting import ExecutiveReportSummary


class ExecutiveReportListResponse(BaseModel):
    """Paginated tenant-scoped listing of persisted executive reports."""

    model_config = ConfigDict(frozen=True)

    items: list[ExecutiveReportSummary]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=200)
    offset: int = Field(ge=0)
