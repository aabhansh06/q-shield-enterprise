"""Public contracts for the Security Validation module."""

from datetime import datetime
from typing import Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict

from app.domain.types import CorrelationContext, RiskSeverity


class ValidationFindingSummary(BaseModel):
    """Immutable finding produced by policy/claim verification."""

    model_config = ConfigDict(frozen=True)

    finding_id: UUID
    rule_id: str
    severity: RiskSeverity
    passed: bool
    summary: str
    evaluated_at: datetime


class ValidationPort(Protocol):
    """Public boundary for querying verified validation outcomes."""

    def get_finding(
        self,
        finding_id: UUID,
        *,
        context: CorrelationContext,
    ) -> ValidationFindingSummary | None: ...
