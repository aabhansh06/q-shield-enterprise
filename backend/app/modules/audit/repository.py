"""Tenant-isolated repository for centralized append-only audit events."""

from __future__ import annotations

import hashlib

from sqlalchemy import Select, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import ConflictError
from app.core.sanitization import (
    validate_identifier,
    validate_optional_identifier,
    validate_pagination,
    validate_tenant_id,
)
from app.modules.audit.models import AuditEventModel


class AuditEventRepository:
    """Tenant-scoped SQLAlchemy persistence gateway for audit_events."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def _supports_pg_advisory_lock(self) -> bool:
        return self._session.get_bind().dialect.name == "postgresql"

    def acquire_tenant_chain_lock(self, *, tenant_id: str) -> None:
        """Serialize per-tenant audit sequence assignment inside the active PG transaction."""
        scoped_tenant = validate_tenant_id(tenant_id)
        if not self._supports_pg_advisory_lock():
            return
        digest = hashlib.sha256(f"qshield:audit_events:{scoped_tenant}".encode()).digest()[:8]
        lock_key = int.from_bytes(digest, byteorder="big", signed=True)
        self._session.execute(
            text("SELECT pg_advisory_xact_lock(:lock_key)"),
            {"lock_key": lock_key},
        )

    def get_latest_event(self, *, tenant_id: str) -> AuditEventModel | None:
        """Return the highest-sequence audit event for a tenant."""
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = (
            select(AuditEventModel)
            .where(AuditEventModel.tenant_id == scoped_tenant)
            .order_by(AuditEventModel.sequence_number.desc())
            .limit(1)
        )
        return self._session.scalar(stmt)

    def append_event(self, row: AuditEventModel) -> AuditEventModel:
        """Flush a newly created audit event inside the caller's active transaction."""
        validate_tenant_id(row.tenant_id)
        try:
            self._session.add(row)
            self._session.flush()
            return row
        except IntegrityError as exc:
            raise ConflictError(
                "Audit sequence conflict during concurrent append; retry transaction."
            ) from exc

    def _filtered_query(
        self,
        *,
        tenant_id: str,
        source_module: str | None = None,
        action: str | None = None,
        outcome: str | None = None,
        actor_id: str | None = None,
        resource_type: str | None = None,
    ) -> Select[AuditEventModel]:
        scoped_tenant = validate_tenant_id(tenant_id)
        stmt = select(AuditEventModel).where(AuditEventModel.tenant_id == scoped_tenant)
        if source_module is not None:
            clean_mod = validate_identifier(
                source_module, field_name="source_module", max_length=64
            )
            stmt = stmt.where(AuditEventModel.source_module == clean_mod)
        if action is not None:
            clean_act = validate_identifier(action, field_name="action", max_length=128)
            stmt = stmt.where(AuditEventModel.action == clean_act)
        if outcome is not None:
            clean_out = validate_identifier(outcome, field_name="outcome", max_length=32)
            stmt = stmt.where(AuditEventModel.outcome == clean_out)
        clean_actor = validate_optional_identifier(actor_id, field_name="actor_id", max_length=128)
        if clean_actor is not None:
            stmt = stmt.where(AuditEventModel.actor_id == clean_actor)
        if resource_type is not None:
            clean_rtype = validate_identifier(
                resource_type, field_name="resource_type", max_length=64
            )
            stmt = stmt.where(AuditEventModel.resource_type == clean_rtype)
        return stmt

    def list_events(
        self,
        *,
        tenant_id: str,
        source_module: str | None = None,
        action: str | None = None,
        outcome: str | None = None,
        actor_id: str | None = None,
        resource_type: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[AuditEventModel]:
        """List tenant audit events newest-first using bounded pagination."""
        validate_pagination(limit=limit, offset=offset)
        stmt = (
            self._filtered_query(
                tenant_id=tenant_id,
                source_module=source_module,
                action=action,
                outcome=outcome,
                actor_id=actor_id,
                resource_type=resource_type,
            )
            .order_by(AuditEventModel.sequence_number.desc(), AuditEventModel.id.desc())
            .limit(limit)
            .offset(offset)
        )
        return list(self._session.scalars(stmt).all())

    def count_events(
        self,
        *,
        tenant_id: str,
        source_module: str | None = None,
        action: str | None = None,
        outcome: str | None = None,
        actor_id: str | None = None,
        resource_type: str | None = None,
    ) -> int:
        """Count tenant audit events matching filters."""
        base = self._filtered_query(
            tenant_id=tenant_id,
            source_module=source_module,
            action=action,
            outcome=outcome,
            actor_id=actor_id,
            resource_type=resource_type,
        ).subquery()
        return int(self._session.scalar(select(func.count()).select_from(base)) or 0)

    def list_chain_page(
        self,
        *,
        tenant_id: str,
        after_sequence: int = 0,
        limit: int = 500,
    ) -> list[AuditEventModel]:
        """Retrieve bounded ascending sequence pages for hash-chain verification."""
        scoped_tenant = validate_tenant_id(tenant_id)
        bounded_limit = max(1, min(limit, 2000))
        stmt = (
            select(AuditEventModel)
            .where(
                AuditEventModel.tenant_id == scoped_tenant,
                AuditEventModel.sequence_number > after_sequence,
            )
            .order_by(AuditEventModel.sequence_number.asc())
            .limit(bounded_limit)
        )
        return list(self._session.scalars(stmt).all())
