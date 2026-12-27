"""Tenant-isolated repository for persisted Executive Security Reports."""

from __future__ import annotations

from datetime import datetime
from typing import Any, cast
from uuid import UUID

from sqlalchemy import delete, func, select
from sqlalchemy.engine import CursorResult
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import ConflictError, ValidationDomainError
from app.core.sanitization import (
    sanitize_evidence_metadata,
    validate_identifier,
    validate_optional_identifier,
    validate_pagination,
    validate_tenant_id,
)
from app.modules.reporting.contracts import (
    MAX_REPORT_BYTES,
    ReportFormat,
    ReportStatus,
    ReportType,
)
from app.modules.reporting.models import ExecutiveReportModel


class ExecutiveReportRepository:
    """Tenant-scoped data-access operations for generated executive reports."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_report(self, model: ExecutiveReportModel) -> ExecutiveReportModel:
        model.tenant_id = validate_tenant_id(model.tenant_id)
        model.title = validate_identifier(model.title, field_name="title", max_length=200)
        model.request_id = validate_identifier(
            model.request_id, field_name="request_id", max_length=64
        )
        model.created_by_actor_id = validate_optional_identifier(
            model.created_by_actor_id, field_name="created_by_actor_id", max_length=128
        )
        model.summary_metrics = sanitize_evidence_metadata(
            model.summary_metrics,
            field_label="report.summary_metrics",
            max_items=256,
            max_total_nodes=4096,
        )
        if len(model.rendered_content) > MAX_REPORT_BYTES:
            raise ValidationDomainError(
                f"Rendered report size ({len(model.rendered_content)} bytes) exceeds limit "
                f"({MAX_REPORT_BYTES} bytes)."
            )

        savepoint = self._session.begin_nested()
        try:
            self._session.add(model)
            self._session.flush()
            savepoint.commit()
        except IntegrityError as exc:
            savepoint.rollback()
            raise ConflictError(
                "Executive report conflicts with existing request_id or tenant constraints."
            ) from exc
        except Exception:
            savepoint.rollback()
            raise
        return model

    def get_by_id(self, report_id: UUID, *, tenant_id: str) -> ExecutiveReportModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(ExecutiveReportModel).where(
            ExecutiveReportModel.id == report_id,
            ExecutiveReportModel.tenant_id == scoped_tenant,
        )
        return self._session.scalars(stmt).first()

    def get_by_request_id(self, request_id: str, *, tenant_id: str) -> ExecutiveReportModel | None:
        scoped_tenant = validate_tenant_id(tenant_id)
        clean_req = validate_identifier(request_id, field_name="request_id", max_length=64)
        stmt = select(ExecutiveReportModel).where(
            ExecutiveReportModel.tenant_id == scoped_tenant,
            ExecutiveReportModel.request_id == clean_req,
        )
        return self._session.scalars(stmt).first()

    def list_reports(
        self,
        *,
        tenant_id: str,
        report_type: ReportType | None = None,
        report_format: ReportFormat | None = None,
        status: ReportStatus | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[ExecutiveReportModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        validate_pagination(limit=limit, offset=offset)
        stmt = select(ExecutiveReportModel).where(ExecutiveReportModel.tenant_id == scoped_tenant)
        if report_type is not None:
            stmt = stmt.where(ExecutiveReportModel.report_type == report_type.value)
        if report_format is not None:
            stmt = stmt.where(ExecutiveReportModel.report_format == report_format.value)
        if status is not None:
            stmt = stmt.where(ExecutiveReportModel.status == status.value)
        stmt = (
            stmt.order_by(ExecutiveReportModel.created_at.desc(), ExecutiveReportModel.id.asc())
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_reports(
        self,
        *,
        tenant_id: str,
        report_type: ReportType | None = None,
        report_format: ReportFormat | None = None,
        status: ReportStatus | None = None,
    ) -> int:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(func.count())
            .select_from(ExecutiveReportModel)
            .where(ExecutiveReportModel.tenant_id == scoped_tenant)
        )
        if report_type is not None:
            stmt = stmt.where(ExecutiveReportModel.report_type == report_type.value)
        if report_format is not None:
            stmt = stmt.where(ExecutiveReportModel.report_format == report_format.value)
        if status is not None:
            stmt = stmt.where(ExecutiveReportModel.status == status.value)
        total = self._session.scalar(stmt)
        return int(total) if total is not None else 0

    def delete_expired_reports(self, *, tenant_id: str, now: datetime) -> int:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            delete(ExecutiveReportModel)
            .where(
                ExecutiveReportModel.tenant_id == scoped_tenant,
                ExecutiveReportModel.retention_expires_at.is_not(None),
                ExecutiveReportModel.retention_expires_at <= now,
            )
            .execution_options(synchronize_session="fetch")
        )
        result = cast(CursorResult[Any], self._session.execute(stmt))
        return int(result.rowcount or 0)
