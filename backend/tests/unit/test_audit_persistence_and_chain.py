"""Unit tests for centralized hash-chained audit_events persistence and tamper detection."""

from __future__ import annotations

from collections.abc import Generator
from datetime import UTC, datetime
from typing import Any

import pytest
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, event, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.errors import ValidationDomainError
from app.core.observability import ObservabilityRegistry
from app.db.base import Base
from app.domain.types import CorrelationContext, ModuleName
from app.modules.audit import (
    AuditEventInput,
    AuditEventModel,
    SqlAlchemyAuditService,
    sanitize_audit_metadata,
)

pytestmark = pytest.mark.unit


@pytest.fixture
def audit_session() -> Generator[Session, None, None]:
    engine = create_engine("sqlite:///:memory:", future=True)

    @event.listens_for(engine, "connect")
    def _sqlite_funcs(conn: Any, _rec: Any) -> None:
        conn.create_function("now", 0, lambda: datetime.now(UTC).isoformat())
        conn.create_function("btrim", 1, lambda s: s.strip() if isinstance(s, str) else s)
        conn.create_function("char_length", 1, lambda s: len(s) if s is not None else None)

    Base.metadata.create_all(engine, tables=[Base.metadata.tables["audit_events"]])
    sf = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    with sf() as session:
        yield session


def test_alembic_20261227_0013_revision_chain() -> None:
    cfg = AlembicConfig("alembic.ini")
    script = ScriptDirectory.from_config(cfg)
    assert script.get_heads() == ["20261227_0013"]
    rev13 = script.get_revision("20261227_0013")
    assert rev13 is not None
    assert rev13.down_revision == "20261217_0012"


def test_hash_chain_persistence_tenant_isolation_and_verification(audit_session: Session) -> None:
    obs = ObservabilityRegistry()
    svc = SqlAlchemyAuditService(audit_session, observability=obs)

    r1 = svc.record_event(
        AuditEventInput(
            source_module=ModuleName.CRYPTO_ENGINE,
            action="crypto_assessment_created",
            resource_type="crypto_assessment",
            resource_id="res-1",
            outcome="succeeded",
            metadata={"tenant_id": "tenant-a", "algorithm": "ML-KEM-768"},
        ),
        context=CorrelationContext(request_id="req-1", actor_id="alice", tenant_id="tenant-a"),
    )
    r2 = svc.record_event(
        AuditEventInput(
            source_module=ModuleName.VAULT,
            action="vault_file_uploaded",
            resource_type="vault_file",
            resource_id="file-1",
            outcome="succeeded",
            metadata={"tenant_id": "tenant-a", "protection_mode": "hybrid"},
        ),
        context=CorrelationContext(request_id="req-2", actor_id="alice", tenant_id="tenant-a"),
    )
    # Independent sequence for tenant-b
    rb1 = svc.record_event(
        AuditEventInput(
            source_module=ModuleName.DISCOVERY,
            action="discovery_target_registered",
            resource_type="discovery_target",
            resource_id="tgt-b1",
            outcome="succeeded",
            metadata={"tenant_id": "tenant-b"},
        ),
        context=CorrelationContext(request_id="req-b1", actor_id="bob", tenant_id="tenant-b"),
    )
    audit_session.commit()

    assert r1.integrity_hash_sha256 != r2.integrity_hash_sha256
    assert rb1.event_id != r1.event_id

    va = svc.verify_chain(tenant_id="tenant-a")
    assert va.verified is True
    assert va.checked_events == 2
    assert va.first_sequence == 1
    assert va.last_sequence == 2
    assert va.head_hash_sha256 == r2.integrity_hash_sha256
    assert "privileged DBA" in va.trust_boundary_note

    vb = svc.verify_chain(tenant_id="tenant-b")
    assert vb.verified is True
    assert vb.checked_events == 1

    # Tamper with event 1 action directly in DB and confirm verify_chain fails closed
    row1 = audit_session.scalar(
        select(AuditEventModel).where(
            AuditEventModel.tenant_id == "tenant-a",
            AuditEventModel.sequence_number == 1,
        )
    )
    assert row1 is not None
    row1.action = "tampered_action"
    audit_session.commit()

    va_tampered = svc.verify_chain(tenant_id="tenant-a")
    assert va_tampered.verified is False
    assert va_tampered.broken_sequence == 1
    assert va_tampered.broken_event_id == row1.id
    assert obs.snapshot()["audit_events_total"]["crypto_engine"] == 1


def test_audit_redacts_secrets_rejects_private_keys_and_rolls_back(audit_session: Session) -> None:
    obs = ObservabilityRegistry()
    svc = SqlAlchemyAuditService(audit_session, observability=obs)

    cleaned = sanitize_audit_metadata(
        {
            "authorization": "Bearer supersecrettoken",
            "upstream": "https://user:Pass123@proxy.internal/repo",
            "nested": {"api_key": "raw-api-key", "safe": "ML-DSA-65"},
        }
    )
    assert cleaned["authorization"] == "[REDACTED]"
    assert "Pass123" not in cleaned["upstream"]
    assert cleaned["nested"]["api_key"] == "[REDACTED]"
    assert cleaned["nested"]["safe"] == "ML-DSA-65"

    with pytest.raises(ValidationDomainError, match="Private key material"):
        svc.record_event(
            AuditEventInput(
                source_module=ModuleName.VAULT,
                action="bad_event",
                resource_type="vault_key",
                resource_id="k1",
                outcome="failed",
                metadata={
                    "tenant_id": "tenant-sec",
                    "blob": "-----BEGIN PRIVATE KEY-----SECRET-----END PRIVATE KEY-----",
                },
            ),
            context=CorrelationContext(
                request_id="req-bad", actor_id="sec", tenant_id="tenant-sec"
            ),
        )
    assert obs.snapshot()["audit_failures_total"] == 1

    # Shared-session atomicity: rollback discards flushed audit events
    svc.record_event(
        AuditEventInput(
            source_module=ModuleName.RISK_ENGINE,
            action="risk_assessment_created",
            resource_type="hndl_assessment",
            resource_id="a-rollback",
            outcome="succeeded",
            metadata={"tenant_id": "tenant-sec"},
        ),
        context=CorrelationContext(request_id="req-rb", actor_id="sec", tenant_id="tenant-sec"),
    )
    audit_session.rollback()
    items, total = svc.list_events(tenant_id="tenant-sec")
    assert items == []
    assert total == 0
