"""Public contracts for the Audit and Compliance module."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.domain.types import CorrelationContext, ModuleName


class AuditEventInput(BaseModel):
    """Immutable command payload for appending a security audit event."""

    model_config = ConfigDict(frozen=True)

    source_module: ModuleName
    action: str = Field(min_length=1, max_length=128)
    resource_type: str = Field(min_length=1, max_length=64)
    resource_id: str = Field(min_length=1, max_length=128)
    outcome: str = Field(min_length=1, max_length=32)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AuditEventRecord(BaseModel):
    """Recorded audit event summary returned across module boundaries."""

    model_config = ConfigDict(frozen=True)

    event_id: UUID
    recorded_at: datetime
    source_module: ModuleName
    action: str
    outcome: str
    integrity_hash_sha256: str


class AuditEventSummary(BaseModel):
    """Full tenant-scoped persisted audit event DTO."""

    model_config = ConfigDict(frozen=True)

    event_id: UUID
    tenant_id: str
    sequence_number: int
    recorded_at: datetime
    source_module: ModuleName
    action: str
    resource_type: str
    resource_id: str
    outcome: str
    actor_id: str | None = None
    request_id: str
    metadata: dict[str, Any]
    previous_event_hash_sha256: str
    integrity_hash_sha256: str


class AuditChainVerificationResult(BaseModel):
    """Result of verifying a tenant's SHA-256 hash-chained audit trail."""

    model_config = ConfigDict(frozen=True)

    tenant_id: str
    verified: bool
    checked_events: int
    first_sequence: int | None = None
    last_sequence: int | None = None
    head_hash_sha256: str | None = None
    broken_sequence: int | None = None
    broken_event_id: UUID | None = None
    failure_reason: str | None = None
    trust_boundary_note: str


class AuditPort(Protocol):
    """Append-only cross-module interface for security audit logging."""

    def record_event(
        self,
        event: AuditEventInput,
        *,
        context: CorrelationContext,
    ) -> AuditEventRecord: ...
