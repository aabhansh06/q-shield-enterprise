"""Audit and Compliance module.

Allowed module dependencies: none (leaf sink module).
"""

from app.modules.audit.contracts import (
    AuditChainVerificationResult,
    AuditEventInput,
    AuditEventRecord,
    AuditEventSummary,
    AuditPort,
)
from app.modules.audit.models import AuditEventModel
from app.modules.audit.repository import AuditEventRepository
from app.modules.audit.service import (
    SqlAlchemyAuditService,
    compute_audit_integrity_hash,
    sanitize_audit_metadata,
)

__all__ = [
    "AuditChainVerificationResult",
    "AuditEventInput",
    "AuditEventModel",
    "AuditEventRecord",
    "AuditEventRepository",
    "AuditEventSummary",
    "AuditPort",
    "SqlAlchemyAuditService",
    "compute_audit_integrity_hash",
    "sanitize_audit_metadata",
]
