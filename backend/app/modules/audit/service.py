"""Persistent SQLAlchemy AuditPort implementation with SHA-256 hash chaining."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.core.errors import ValidationDomainError
from app.core.logging import (
    PEM_PRIVATE_KEY_END_MARKER_PATTERN,
    PEM_PRIVATE_KEY_MARKER_PATTERN,
    PEM_PRIVATE_KEY_PATTERN,
    REDACTED,
    SENSITIVE_KEY_PATTERN,
    sanitize_log_text,
)
from app.core.observability import ObservabilityRegistry, get_observability_registry
from app.core.sanitization import (
    DEFAULT_MAX_EVIDENCE_COLLECTION_ITEMS,
    DEFAULT_MAX_EVIDENCE_DEPTH,
    DEFAULT_MAX_EVIDENCE_TOTAL_NODES,
    MAX_EVIDENCE_KEY_LENGTH,
    MAX_EVIDENCE_STRING_LENGTH,
    ensure_bounded_int,
    ensure_finite_float,
    validate_identifier,
    validate_optional_identifier,
    validate_tenant_id,
)
from app.domain.types import CorrelationContext, ModuleName
from app.modules.audit.contracts import (
    AuditChainVerificationResult,
    AuditEventInput,
    AuditEventRecord,
    AuditEventSummary,
)
from app.modules.audit.models import AuditEventModel
from app.modules.audit.repository import AuditEventRepository

_GENESIS_HASH = "0" * 64
_TRUST_BOUNDARY_NOTE = (
    "Hash chaining provides deterministic tamper detection against row modification or sequence "
    "gaps in application/standard DB paths, but a privileged DBA holding direct database write "
    "privileges could rewrite an entire suffix chain unless head hashes are periodically anchored "
    "to an external WORM store or append-only SIEM."
)


def _utc_now_micros() -> datetime:
    return datetime.now(UTC)


def _canonical_utc_iso(dt: datetime) -> str:
    aware = dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    return aware.isoformat()


def _check_and_redact_audit_value(
    value: Any,
    *,
    key: str | None = None,
    depth: int = 0,
    node_counter: list[int],
) -> Any:
    if depth > DEFAULT_MAX_EVIDENCE_DEPTH:
        raise ValidationDomainError(
            f"Audit metadata exceeds maximum nesting depth ({DEFAULT_MAX_EVIDENCE_DEPTH})."
        )
    node_counter[0] += 1
    if node_counter[0] > DEFAULT_MAX_EVIDENCE_TOTAL_NODES:
        raise ValidationDomainError(
            f"Audit metadata exceeds maximum total nodes ({DEFAULT_MAX_EVIDENCE_TOTAL_NODES})."
        )

    if key is not None:
        if (
            not key.strip()
            or len(key) > MAX_EVIDENCE_KEY_LENGTH
            or any(ch in key for ch in ("\r", "\n", "\x00"))
        ):
            raise ValidationDomainError("Audit metadata keys must be valid 1..128 char names.")
        if SENSITIVE_KEY_PATTERN.search(key):
            return REDACTED

    if isinstance(value, Mapping):
        if len(value) > DEFAULT_MAX_EVIDENCE_COLLECTION_ITEMS:
            raise ValidationDomainError("Audit metadata mapping exceeds maximum entry count.")
        return {
            str(k): _check_and_redact_audit_value(
                v,
                key=str(k),
                depth=depth + 1,
                node_counter=node_counter,
            )
            for k, v in value.items()
        }
    if isinstance(value, list | tuple):
        if len(value) > DEFAULT_MAX_EVIDENCE_COLLECTION_ITEMS:
            raise ValidationDomainError("Audit metadata list exceeds maximum item count.")
        return [
            _check_and_redact_audit_value(
                item,
                depth=depth + 1,
                node_counter=node_counter,
            )
            for item in value
        ]
    if isinstance(value, str):
        if len(value) > MAX_EVIDENCE_STRING_LENGTH:
            raise ValidationDomainError(
                "Audit metadata string value exceeds maximum length "
                f"({MAX_EVIDENCE_STRING_LENGTH})."
            )
        if (
            PEM_PRIVATE_KEY_PATTERN.search(value)
            or PEM_PRIVATE_KEY_MARKER_PATTERN.search(value)
            or PEM_PRIVATE_KEY_END_MARKER_PATTERN.search(value)
        ):
            raise ValidationDomainError(
                "Private key material must never be persisted in audit metadata."
            )
        return sanitize_log_text(value)
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return ensure_bounded_int(value, field_label="audit.metadata")
    if isinstance(value, float):
        return ensure_finite_float(value, field_label="audit.metadata")
    raise ValidationDomainError(
        f"Unsupported value type '{type(value).__name__}' in audit metadata."
    )


def sanitize_audit_metadata(metadata: Mapping[str, Any] | None) -> dict[str, Any]:
    """Validate, bound, and redact sensitive fields from audit metadata."""
    if not metadata:
        return {}
    cleaned = _check_and_redact_audit_value(dict(metadata), depth=0, node_counter=[0])
    if not isinstance(cleaned, dict):
        raise ValidationDomainError("Audit metadata must be a JSON object.")
    return cleaned


def compute_audit_integrity_hash(
    *,
    tenant_id: str,
    sequence_number: int,
    recorded_at: datetime,
    source_module: str,
    action: str,
    resource_type: str,
    resource_id: str,
    outcome: str,
    actor_id: str | None,
    request_id: str,
    metadata: dict[str, Any],
    previous_event_hash_sha256: str,
) -> str:
    """Compute canonical SHA-256 chain hash binding event sequence, metadata, and link."""
    payload = {
        "tenant_id": tenant_id,
        "sequence_number": sequence_number,
        "recorded_at": _canonical_utc_iso(recorded_at),
        "source_module": source_module,
        "action": action,
        "resource_type": resource_type,
        "resource_id": resource_id,
        "outcome": outcome,
        "actor_id": actor_id,
        "request_id": request_id,
        "metadata": metadata,
        "previous_event_hash_sha256": previous_event_hash_sha256,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode(
        "utf-8"
    )
    return hashlib.sha256(encoded).hexdigest()


class SqlAlchemyAuditService:
    """Persistent, hash-chained SQLAlchemy implementation of AuditPort."""

    def __init__(
        self,
        session: Session,
        *,
        default_tenant_id: str | None = None,
        observability: ObservabilityRegistry | None = None,
        enabled: bool = True,
    ) -> None:
        self._session = session
        self._default_tenant_id = default_tenant_id
        self._repo = AuditEventRepository(session)
        self._observability = (
            observability if observability is not None else get_observability_registry()
        )
        self._enabled = enabled

    def record_event(
        self,
        event: AuditEventInput,
        *,
        context: CorrelationContext,
    ) -> AuditEventRecord:
        """Append and flush a tamper-evident audit event inside the active transaction."""
        raw_tenant = (
            context.tenant_id
            or (
                event.metadata.get("tenant_id")
                if isinstance(event.metadata.get("tenant_id"), str)
                else None
            )
            or self._default_tenant_id
        )
        if not raw_tenant:
            self._observability.record_audit_failure()
            raise ValidationDomainError("Audit event requires an explicit tenant_id.")

        if not self._enabled:
            recorded_at = _utc_now_micros()
            return AuditEventRecord(
                event_id=uuid.uuid4(),
                recorded_at=recorded_at,
                source_module=event.source_module,
                action=event.action,
                outcome=event.outcome,
                integrity_hash_sha256=_GENESIS_HASH,
            )

        try:
            tenant_id = validate_tenant_id(raw_tenant)
            action = validate_identifier(event.action, field_name="action", max_length=128)
            resource_type = validate_identifier(
                event.resource_type, field_name="resource_type", max_length=64
            )
            resource_id = validate_identifier(
                event.resource_id, field_name="resource_id", max_length=128
            )
            outcome = validate_identifier(event.outcome, field_name="outcome", max_length=32)
            actor_id = validate_optional_identifier(
                context.actor_id, field_name="actor_id", max_length=128
            )
            request_id = validate_identifier(
                context.request_id, field_name="request_id", max_length=64
            )
            safe_metadata = sanitize_audit_metadata(event.metadata)

            self._repo.acquire_tenant_chain_lock(tenant_id=tenant_id)
            latest = self._repo.get_latest_event(tenant_id=tenant_id)
            sequence_number = (latest.sequence_number + 1) if latest is not None else 1
            prev_hash = latest.integrity_hash_sha256 if latest is not None else _GENESIS_HASH
            recorded_at = _utc_now_micros()

            integrity_hash = compute_audit_integrity_hash(
                tenant_id=tenant_id,
                sequence_number=sequence_number,
                recorded_at=recorded_at,
                source_module=event.source_module.value,
                action=action,
                resource_type=resource_type,
                resource_id=resource_id,
                outcome=outcome,
                actor_id=actor_id,
                request_id=request_id,
                metadata=safe_metadata,
                previous_event_hash_sha256=prev_hash,
            )
            row = self._repo.append_event(
                AuditEventModel(
                    tenant_id=tenant_id,
                    sequence_number=sequence_number,
                    recorded_at=recorded_at,
                    source_module=event.source_module.value,
                    action=action,
                    resource_type=resource_type,
                    resource_id=resource_id,
                    outcome=outcome,
                    actor_id=actor_id,
                    request_id=request_id,
                    event_metadata=safe_metadata,
                    previous_event_hash_sha256=prev_hash,
                    integrity_hash_sha256=integrity_hash,
                )
            )
        except Exception:
            self._observability.record_audit_failure()
            raise

        self._observability.record_audit_event(
            source_module=event.source_module.value,
            outcome=outcome,
        )
        return AuditEventRecord(
            event_id=row.id,
            recorded_at=row.recorded_at,
            source_module=ModuleName(row.source_module),
            action=row.action,
            outcome=row.outcome,
            integrity_hash_sha256=row.integrity_hash_sha256,
        )

    def list_events(
        self,
        *,
        tenant_id: str,
        source_module: ModuleName | None = None,
        action: str | None = None,
        outcome: str | None = None,
        actor_id: str | None = None,
        resource_type: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[AuditEventSummary], int]:
        """Return paginated, tenant-scoped audit events and total matching count."""
        mod_val = source_module.value if source_module is not None else None
        rows = self._repo.list_events(
            tenant_id=tenant_id,
            source_module=mod_val,
            action=action,
            outcome=outcome,
            actor_id=actor_id,
            resource_type=resource_type,
            limit=limit,
            offset=offset,
        )
        total = self._repo.count_events(
            tenant_id=tenant_id,
            source_module=mod_val,
            action=action,
            outcome=outcome,
            actor_id=actor_id,
            resource_type=resource_type,
        )
        return [self._to_summary(row) for row in rows], total

    def verify_chain(
        self,
        *,
        tenant_id: str,
        page_size: int = 500,
    ) -> AuditChainVerificationResult:
        """Verify continuity and cryptographic SHA-256 hash integrity for a tenant trail."""
        scoped_tenant = validate_tenant_id(tenant_id)
        expected_seq = 1
        expected_prev = _GENESIS_HASH
        checked = 0
        first_seq: int | None = None
        last_seq: int | None = None
        head_hash: str | None = None
        after_seq = 0

        while True:
            page = self._repo.list_chain_page(
                tenant_id=scoped_tenant,
                after_sequence=after_seq,
                limit=page_size,
            )
            if not page:
                break
            for row in page:
                if first_seq is None:
                    first_seq = row.sequence_number
                checked += 1
                if row.sequence_number != expected_seq:
                    return AuditChainVerificationResult(
                        tenant_id=scoped_tenant,
                        verified=False,
                        checked_events=checked,
                        first_sequence=first_seq,
                        last_sequence=row.sequence_number,
                        head_hash_sha256=head_hash,
                        broken_sequence=row.sequence_number,
                        broken_event_id=row.id,
                        failure_reason=(
                            f"Expected sequence_number={expected_seq} but found "
                            f"{row.sequence_number}."
                        ),
                        trust_boundary_note=_TRUST_BOUNDARY_NOTE,
                    )
                if row.previous_event_hash_sha256 != expected_prev:
                    return AuditChainVerificationResult(
                        tenant_id=scoped_tenant,
                        verified=False,
                        checked_events=checked,
                        first_sequence=first_seq,
                        last_sequence=row.sequence_number,
                        head_hash_sha256=head_hash,
                        broken_sequence=row.sequence_number,
                        broken_event_id=row.id,
                        failure_reason="Previous event hash pointer mismatch.",
                        trust_boundary_note=_TRUST_BOUNDARY_NOTE,
                    )
                recomputed = compute_audit_integrity_hash(
                    tenant_id=row.tenant_id,
                    sequence_number=row.sequence_number,
                    recorded_at=row.recorded_at,
                    source_module=row.source_module,
                    action=row.action,
                    resource_type=row.resource_type,
                    resource_id=row.resource_id,
                    outcome=row.outcome,
                    actor_id=row.actor_id,
                    request_id=row.request_id,
                    metadata=row.event_metadata,
                    previous_event_hash_sha256=row.previous_event_hash_sha256,
                )
                if row.integrity_hash_sha256 != recomputed:
                    return AuditChainVerificationResult(
                        tenant_id=scoped_tenant,
                        verified=False,
                        checked_events=checked,
                        first_sequence=first_seq,
                        last_sequence=row.sequence_number,
                        head_hash_sha256=head_hash,
                        broken_sequence=row.sequence_number,
                        broken_event_id=row.id,
                        failure_reason="Integrity SHA-256 hash verification failed.",
                        trust_boundary_note=_TRUST_BOUNDARY_NOTE,
                    )
                expected_prev = row.integrity_hash_sha256
                head_hash = row.integrity_hash_sha256
                last_seq = row.sequence_number
                expected_seq += 1
                after_seq = row.sequence_number

        return AuditChainVerificationResult(
            tenant_id=scoped_tenant,
            verified=True,
            checked_events=checked,
            first_sequence=first_seq,
            last_sequence=last_seq,
            head_hash_sha256=head_hash,
            trust_boundary_note=_TRUST_BOUNDARY_NOTE,
        )

    @staticmethod
    def _to_summary(row: AuditEventModel) -> AuditEventSummary:
        recorded_at = (
            row.recorded_at.replace(tzinfo=UTC)
            if row.recorded_at.tzinfo is None
            else row.recorded_at.astimezone(UTC)
        )
        return AuditEventSummary(
            event_id=row.id,
            tenant_id=row.tenant_id,
            sequence_number=row.sequence_number,
            recorded_at=recorded_at,
            source_module=ModuleName(row.source_module),
            action=row.action,
            resource_type=row.resource_type,
            resource_id=row.resource_id,
            outcome=row.outcome,
            actor_id=row.actor_id,
            request_id=row.request_id,
            metadata=dict(row.event_metadata),
            previous_event_hash_sha256=row.previous_event_hash_sha256,
            integrity_hash_sha256=row.integrity_hash_sha256,
        )
