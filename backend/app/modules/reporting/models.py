"""SQLAlchemy 2.x persistence models for Enterprise Executive Reporting."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import JSONB_VARIANT, Base, TimestampMixin


class ExecutiveReportModel(Base, TimestampMixin):
    """Persisted tenant-scoped executive security report metadata and verified payload."""

    __tablename__ = "executive_reports"
    __table_args__ = (
        UniqueConstraint("tenant_id", "request_id", name="uq_executive_reports_tenant_req_id"),
        ForeignKeyConstraint(
            ["tenant_id", "primary_snapshot_id"],
            ["cbom_snapshots.tenant_id", "cbom_snapshots.id"],
            ondelete="RESTRICT",
            name="fk_executive_reports_tenant_snapshot",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "primary_assessment_id"],
            ["hndl_risk_assessments.tenant_id", "hndl_risk_assessments.id"],
            ondelete="RESTRICT",
            name="fk_executive_reports_tenant_assessment",
        ),
        ForeignKeyConstraint(
            ["tenant_id", "primary_plan_id"],
            ["migration_plans.tenant_id", "migration_plans.id"],
            ondelete="RESTRICT",
            name="fk_executive_reports_tenant_plan",
        ),
        CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        CheckConstraint("char_length(btrim(title)) > 0", name="title_non_empty"),
        CheckConstraint("char_length(btrim(request_id)) > 0", name="request_id_non_empty"),
        CheckConstraint(
            "report_type IN ('executive_posture', 'hndl_risk_brief', 'pqc_migration_status')",
            name="report_type_allowed",
        ),
        CheckConstraint("report_format IN ('html', 'pdf')", name="report_format_allowed"),
        CheckConstraint("status IN ('completed', 'failed', 'expired')", name="status_allowed"),
        CheckConstraint("char_length(content_sha256) = 64", name="content_sha256_len"),
        CheckConstraint("content_size_bytes >= 0", name="content_size_non_neg"),
        CheckConstraint(
            "reporting_period_start IS NULL OR reporting_period_end IS NULL "
            "OR reporting_period_end >= reporting_period_start",
            name="reporting_period_valid",
        ),
        Index("ix_executive_reports_tenant_created", "tenant_id", "created_at"),
        Index("ix_executive_reports_tenant_type_fmt", "tenant_id", "report_type", "report_format"),
        Index("ix_executive_reports_tenant_expires", "tenant_id", "retention_expires_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    report_type: Mapped[str] = mapped_column(String(64), nullable=False)
    report_format: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="completed")
    reporting_period_start: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    reporting_period_end: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    primary_snapshot_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    primary_assessment_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    primary_plan_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    source_snapshot_ids: Mapped[list[str]] = mapped_column(
        JSONB_VARIANT, nullable=False, default=list
    )
    source_assessment_ids: Mapped[list[str]] = mapped_column(
        JSONB_VARIANT, nullable=False, default=list
    )
    source_plan_ids: Mapped[list[str]] = mapped_column(JSONB_VARIANT, nullable=False, default=list)
    summary_metrics: Mapped[dict[str, Any]] = mapped_column(
        JSONB_VARIANT, nullable=False, default=dict
    )
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    content_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    rendered_content: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    retention_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    created_by_actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
