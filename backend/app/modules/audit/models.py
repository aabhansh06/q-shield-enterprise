"""SQLAlchemy 2.x persistence model for centralized hash-chained audit events."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import JSONB_VARIANT, Base


class AuditEventModel(Base):
    """Tenant-isolated, hash-chained centralized security audit record."""

    __tablename__ = "audit_events"
    __table_args__ = (
        UniqueConstraint("tenant_id", "sequence_number", name="uq_audit_events_tenant_seq"),
        CheckConstraint("sequence_number >= 1", name="seq_positive"),
        CheckConstraint("char_length(btrim(tenant_id)) > 0", name="tenant_id_non_empty"),
        CheckConstraint("char_length(btrim(source_module)) > 0", name="source_module_non_empty"),
        CheckConstraint("char_length(btrim(action)) > 0", name="action_non_empty"),
        CheckConstraint("char_length(btrim(resource_type)) > 0", name="resource_type_non_empty"),
        CheckConstraint("char_length(btrim(resource_id)) > 0", name="resource_id_non_empty"),
        CheckConstraint("char_length(btrim(outcome)) > 0", name="outcome_non_empty"),
        CheckConstraint("char_length(btrim(request_id)) > 0", name="request_id_non_empty"),
        Index("ix_audit_events_tenant_recorded", "tenant_id", "recorded_at"),
        Index("ix_audit_events_tenant_module", "tenant_id", "source_module"),
        Index("ix_audit_events_tenant_outcome", "tenant_id", "outcome"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    sequence_number: Mapped[int] = mapped_column(Integer, nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    source_module: Mapped[str] = mapped_column(String(64), nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(128), nullable=False)
    outcome: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False)
    event_metadata: Mapped[dict[str, Any]] = mapped_column(
        JSONB_VARIANT, nullable=False, default=dict
    )
    previous_event_hash_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    integrity_hash_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
