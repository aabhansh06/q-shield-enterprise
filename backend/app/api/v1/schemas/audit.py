"""REST API response schemas for centralized hash-chained audit logs."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict

from app.modules.audit import AuditEventSummary


class AuditEventListResponse(BaseModel):
    """Paginated, tenant-scoped centralized audit trail response."""

    model_config = ConfigDict(frozen=True)

    items: list[AuditEventSummary]
    total: int
    limit: int
    offset: int
