"""Persistence, Alembic 20261217_0011, lifecycle, concurrency & security tests."""

from __future__ import annotations

import hashlib
import hmac
import os
from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from pydantic import SecretStr
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.core.errors import AuthorizationError, ConflictError, NotFoundError, ValidationDomainError
from app.db.base import Base
from app.domain.types import CryptographicMode, QuantumReadinessStatus
from app.modules.audit.contracts import AuditEventInput, AuditEventRecord
from app.modules.communications import (
    AddParticipantRequest,
    CommPolicyRequirement,
    CommSessionStatus,
    CommunicationsService,
    ConversationStatus,
    CreateConversationRequest,
    DomainSeparatedKeyEstablishmentProvider,
    EstablishSessionRequest,
    MessageDecryptionStatus,
    MessageDeliveryStatus,
    ParticipantRole,
    RevokeSessionRequest,
    SendEncryptedMessageRequest,
)
from app.modules.communications.models import (
    CommunicationMessageModel,
    CommunicationSessionModel,
)

_COMM_TABLES = (
    "communication_conversations",
    "communication_participants",
    "communication_sessions",
    "communication_messages",
    "communication_key_events",
)


class _RecordingAudit:
    def __init__(self) -> None:
        self.events: list[AuditEventInput] = []

    def record_event(self, event_input: AuditEventInput, *, context: Any) -> AuditEventRecord:
        del context
        self.events.append(event_input)
        return AuditEventRecord(
            event_id=uuid4(),
            recorded_at=datetime.now(UTC),
            source_module=event_input.source_module,
            action=event_input.action,
            outcome=event_input.outcome,
            integrity_hash_sha256="0" * 64,
        )


class _HarnessKem:
    @property
    def provider_name(self) -> str:
        return "test.kem"

    @property
    def provider_version(self) -> str:
        return "1.0.0"

    def supports_ml_kem_768(self) -> bool:
        return True

    def generate_keypair_ml_kem_768(self) -> tuple[bytes, bytes]:
        priv = os.urandom(32)
        return hashlib.sha256(b"pub|" + priv).digest(), priv

    def encapsulate_ml_kem_768(self, public_key: bytes) -> tuple[bytes, bytes]:
        eph = os.urandom(32)
        ct = eph + hmac.new(public_key, eph, hashlib.sha256).digest()
        return ct, hashlib.sha256(b"ss|" + ct).digest()

    def decapsulate_ml_kem_768(self, private_key_ref: bytes, ciphertext: bytes) -> bytes:
        pub = hashlib.sha256(b"pub|" + private_key_ref).digest()
        eph, tag = ciphertext[:32], ciphertext[32:]
        if not hmac.compare_digest(tag, hmac.new(pub, eph, hashlib.sha256).digest()):
            raise ValueError("Invalid KEM handle")
        return hashlib.sha256(b"ss|" + ciphertext).digest()


@pytest.fixture
def comm_env() -> Generator[tuple[Session, CommunicationsService, _RecordingAudit], None, None]:
    engine = create_engine("sqlite:///:memory:", future=True)

    @event.listens_for(engine, "connect")
    def _configure_sqlite(dbapi_connection: Any, _connection_record: Any) -> None:
        dbapi_connection.isolation_level = None
        cur = dbapi_connection.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()
        dbapi_connection.create_function(
            "btrim", 1, lambda s: s.strip() if isinstance(s, str) else s
        )
        dbapi_connection.create_function("char_length", 1, lambda s: len(s) if s is not None else 0)

    @event.listens_for(engine, "begin")
    def _begin(conn: Any) -> None:
        conn.exec_driver_sql("BEGIN")

    Base.metadata.create_all(engine, tables=[Base.metadata.tables[t] for t in _COMM_TABLES])
    sf = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    session = sf()
    audit = _RecordingAudit()
    provider = DomainSeparatedKeyEstablishmentProvider(
        master_secret=SecretStr("C" * 48), kem_backend=_HarnessKem()
    )
    svc = CommunicationsService(key_provider=provider, session=session, audit_port=audit)
    try:
        yield session, svc, audit
    finally:
        session.close()
        engine.dispose()


def test_alembic_migration_20261217_0011_head_and_chain() -> None:
    backend_dir = Path(__file__).resolve().parents[2]
    cfg = Config(str(backend_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend_dir / "migrations"))
    script = ScriptDirectory.from_config(cfg)
    assert len(script.get_heads()) == 1
    rev11 = script.get_revision("20261217_0011")
    assert rev11 is not None
    assert rev11.down_revision == "20261217_0010"


def test_full_comm_lifecycle_membership_downgrade_tamper_revocation_and_idor(
    comm_env: tuple[Session, CommunicationsService, _RecordingAudit],
) -> None:
    session, svc, audit = comm_env

    # Create hybrid-required conversation owned by alice with bob as member
    conv = svc.create_conversation(
        tenant_id="tenant-comm-a",
        actor_id="alice",
        request=CreateConversationRequest(
            title="SOC Bridge",
            policy_requirement=CommPolicyRequirement.HYBRID_REQUIRED,
            initial_participant_actor_ids=["bob"],
            request_id="c" * 64,
        ),
    )
    assert conv.participant_count == 2

    # Downgrade attempt to classical fails closed
    with pytest.raises(ValidationDomainError, match="downgrade"):
        svc.establish_session(
            conversation_id=conv.conversation_id,
            tenant_id="tenant-comm-a",
            actor_id="alice",
            request=EstablishSessionRequest(protection_mode=CryptographicMode.CLASSICAL),
        )

    # Establish hybrid X25519+ML-KEM-768 session
    sess1 = svc.establish_session(
        conversation_id=conv.conversation_id,
        tenant_id="tenant-comm-a",
        actor_id="alice",
        request=EstablishSessionRequest(
            protection_mode=CryptographicMode.HYBRID,
            key_exchange_algorithm="X25519MLKEM768",
            request_id="s" * 64,
        ),
    )
    assert sess1.key_epoch == 1
    assert sess1.quantum_readiness == QuantumReadinessStatus.HYBRID

    # Duplicate session establishment rejected while active session valid
    with pytest.raises(ConflictError, match="active cryptographic session"):
        svc.establish_session(
            conversation_id=conv.conversation_id,
            tenant_id="tenant-comm-a",
            actor_id="alice",
            request=EstablishSessionRequest(protection_mode=CryptographicMode.HYBRID),
        )

    # Send confidential message; verify plaintext NEVER persisted in DB or audit logs
    secret_text = "Confidential Incident Payload Alpha-99"
    sent1 = svc.send_message(
        conversation_id=conv.conversation_id,
        tenant_id="tenant-comm-a",
        actor_id="alice",
        request=SendEncryptedMessageRequest(
            body=secret_text, client_message_id="cmsg-1", request_id="m" * 64
        ),
    )
    assert sent1.sequence_number == 1
    assert sent1.body == secret_text
    raw_msg = session.get(CommunicationMessageModel, sent1.message_id)
    assert raw_msg is not None
    assert secret_text not in raw_msg.ciphertext_b64
    assert all(secret_text not in str(ev.metadata) for ev in audit.events)

    # Replay protection rejects duplicate client_message_id and duplicate request_id
    with pytest.raises(ConflictError, match="Replay detected"):
        svc.send_message(
            conversation_id=conv.conversation_id,
            tenant_id="tenant-comm-a",
            actor_id="bob",
            request=SendEncryptedMessageRequest(body="other", client_message_id="cmsg-1"),
        )
    with pytest.raises(ConflictError, match="request_id"):
        svc.send_message(
            conversation_id=conv.conversation_id,
            tenant_id="tenant-comm-a",
            actor_id="bob",
            request=SendEncryptedMessageRequest(body="other", request_id="m" * 64),
        )

    # Cross-tenant IDOR fails with NotFoundError (404); same-tenant non-member fails 403
    with pytest.raises(NotFoundError):
        svc.list_messages(
            conversation_id=conv.conversation_id, tenant_id="tenant-comm-b", actor_id="alice"
        )
    with pytest.raises(AuthorizationError):
        svc.list_messages(
            conversation_id=conv.conversation_id, tenant_id="tenant-comm-a", actor_id="eve"
        )

    # Bob acknowledges delivery & viewer role enforced cleanly
    acked = svc.acknowledge_message(
        conversation_id=conv.conversation_id,
        message_id=sent1.message_id,
        tenant_id="tenant-comm-a",
        actor_id="bob",
    )
    assert acked.delivery_status == MessageDeliveryStatus.ACKNOWLEDGED
    assert "bob" in acked.acknowledged_acks

    svc.add_participant(
        conversation_id=conv.conversation_id,
        tenant_id="tenant-comm-a",
        actor_id="alice",
        request=AddParticipantRequest(actor_id="charlie", role=ParticipantRole.VIEWER),
    )
    with pytest.raises(AuthorizationError, match="Viewer"):
        svc.send_message(
            conversation_id=conv.conversation_id,
            tenant_id="tenant-comm-a",
            actor_id="charlie",
            request=SendEncryptedMessageRequest(body="viewer-cannot-send"),
        )

    # Remove bob -> blocked immediately; sole owner cannot be removed
    svc.remove_participant(
        conversation_id=conv.conversation_id,
        target_actor_id="bob",
        tenant_id="tenant-comm-a",
        actor_id="alice",
    )
    with pytest.raises(AuthorizationError):
        svc.send_message(
            conversation_id=conv.conversation_id,
            tenant_id="tenant-comm-a",
            actor_id="bob",
            request=SendEncryptedMessageRequest(body="removed-bob"),
        )
    with pytest.raises(ConflictError, match="sole remaining owner"):
        svc.remove_participant(
            conversation_id=conv.conversation_id,
            target_actor_id="alice",
            tenant_id="tenant-comm-a",
            actor_id="alice",
        )

    # Rotate session epoch (1 -> 2), upgrade Hybrid -> Post-Quantum, and reject later downgrade
    sess2 = svc.rotate_session(
        conversation_id=conv.conversation_id,
        tenant_id="tenant-comm-a",
        actor_id="alice",
        request=EstablishSessionRequest(
            protection_mode=CryptographicMode.POST_QUANTUM,
            key_exchange_algorithm="ML-KEM-768",
            request_id="r" * 64,
        ),
    )
    assert sess2.key_epoch == 2
    assert sess2.quantum_readiness == QuantumReadinessStatus.QUANTUM_SAFE
    with pytest.raises(ValidationDomainError, match="downgrade"):
        svc.rotate_session(
            conversation_id=conv.conversation_id,
            tenant_id="tenant-comm-a",
            actor_id="alice",
            request=EstablishSessionRequest(protection_mode=CryptographicMode.HYBRID),
        )

    sent2 = svc.send_message(
        conversation_id=conv.conversation_id,
        tenant_id="tenant-comm-a",
        actor_id="alice",
        request=SendEncryptedMessageRequest(body="Post-Quantum Epoch-2 Message"),
    )
    assert sent2.sequence_number == 1
    assert sent2.key_epoch == 2

    # Ciphertext tampering detected by AEAD authentication tag verification
    raw_msg2 = session.get(CommunicationMessageModel, sent2.message_id)
    assert raw_msg2 is not None
    saved_ct = raw_msg2.ciphertext_b64
    raw_msg2.ciphertext_b64 = "AAAA" + saved_ct[4:]
    session.flush()
    with pytest.raises(ValidationDomainError, match=r"integrity mismatch|authentication tag"):
        svc.get_message(
            conversation_id=conv.conversation_id,
            message_id=sent2.message_id,
            tenant_id="tenant-comm-a",
            actor_id="alice",
        )
    raw_msg2.ciphertext_b64 = saved_ct
    session.flush()

    # Revoke epoch 1 session -> direct get fails closed; list marks revoked_session without body
    rev1 = svc.revoke_session(
        conversation_id=conv.conversation_id,
        session_id=sess1.session_id,
        tenant_id="tenant-comm-a",
        actor_id="alice",
        request=RevokeSessionRequest(reason="key_compromise_drill"),
    )
    assert rev1.status == CommSessionStatus.REVOKED
    with pytest.raises(ConflictError, match="revoked"):
        svc.get_message(
            conversation_id=conv.conversation_id,
            message_id=sent1.message_id,
            tenant_id="tenant-comm-a",
            actor_id="alice",
        )
    listed, total = svc.list_messages(
        conversation_id=conv.conversation_id, tenant_id="tenant-comm-a", actor_id="alice"
    )
    assert total == 2
    assert listed[0].decryption_status == MessageDecryptionStatus.REVOKED_SESSION
    assert listed[0].body is None
    assert listed[1].decryption_status == MessageDecryptionStatus.VERIFIED
    assert listed[1].body == "Post-Quantum Epoch-2 Message"

    # Session expiration closes expired epoch and rejects new messages
    db_sess2 = session.get(CommunicationSessionModel, sess2.session_id)
    assert db_sess2 is not None
    db_sess2.expires_at = datetime.now(UTC) - timedelta(seconds=5)
    session.flush()
    with pytest.raises(ConflictError, match="expired"):
        svc.send_message(
            conversation_id=conv.conversation_id,
            tenant_id="tenant-comm-a",
            actor_id="alice",
            request=SendEncryptedMessageRequest(body="should-fail-expired"),
        )

    # Archival blocks new sends/participants while preserving metadata
    archived = svc.archive_conversation(
        conversation_id=conv.conversation_id,
        tenant_id="tenant-comm-a",
        actor_id="alice",
        request_id="a" * 64,
    )
    assert archived.status == ConversationStatus.ARCHIVED
    with pytest.raises(ConflictError, match="archived"):
        svc.establish_session(
            conversation_id=conv.conversation_id,
            tenant_id="tenant-comm-a",
            actor_id="alice",
            request=EstablishSessionRequest(protection_mode=CryptographicMode.POST_QUANTUM),
        )


def test_rollback_on_commit_failure_and_concurrent_message_sequences(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "comm_concurrency.sqlite"
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False, "timeout": 10.0},
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _cfg(conn_raw: Any, _: Any) -> None:
        conn_raw.isolation_level = None
        cur = conn_raw.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA busy_timeout=5000")
        cur.close()
        conn_raw.create_function("btrim", 1, lambda s: s.strip() if isinstance(s, str) else s)
        conn_raw.create_function("char_length", 1, lambda s: len(s) if s is not None else 0)

    @event.listens_for(engine, "begin")
    def _begin_imm(conn: Any) -> None:
        conn.exec_driver_sql("BEGIN IMMEDIATE")

    Base.metadata.create_all(engine, tables=[Base.metadata.tables[t] for t in _COMM_TABLES])
    sf = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    provider = DomainSeparatedKeyEstablishmentProvider(master_secret=SecretStr("Z" * 48))

    try:
        with sf() as s0:
            svc0 = CommunicationsService(key_provider=provider, session=s0)
            conv = svc0.create_conversation(
                tenant_id="tenant-conc",
                actor_id="alice",
                request=CreateConversationRequest(title="Concurrent Channel"),
            )
            svc0.establish_session(
                conversation_id=conv.conversation_id,
                tenant_id="tenant-conc",
                actor_id="alice",
                request=EstablishSessionRequest(protection_mode=CryptographicMode.CLASSICAL),
            )

        # Rollback on DB commit failure leaves sequence_number unchanged and zero messages persisted
        with sf() as s_fail:
            svc_fail = CommunicationsService(key_provider=provider, session=s_fail)

            def _boom() -> None:
                raise RuntimeError("simulated commit crash")

            monkeypatch.setattr(s_fail, "commit", _boom)
            with pytest.raises(RuntimeError, match="simulated commit crash"):
                svc_fail.send_message(
                    conversation_id=conv.conversation_id,
                    tenant_id="tenant-conc",
                    actor_id="alice",
                    request=SendEncryptedMessageRequest(body="rolled-back-msg"),
                )

        def _send(idx: int) -> int:
            with sf() as s_w:
                svc_w = CommunicationsService(key_provider=provider, session=s_w)
                res = svc_w.send_message(
                    conversation_id=conv.conversation_id,
                    tenant_id="tenant-conc",
                    actor_id="alice",
                    request=SendEncryptedMessageRequest(body=f"parallel-{idx}"),
                )
                return res.sequence_number

        with ThreadPoolExecutor(max_workers=4) as pool:
            seqs = list(pool.map(_send, range(8)))
        assert sorted(seqs) == list(range(1, 9))
    finally:
        engine.dispose()
