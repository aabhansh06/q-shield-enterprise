"""Live PostgreSQL 16 integration tests for Secure Communications Engine.

Skipped cleanly unless ``QSHIELD_TEST_DATABASE_URL`` points to an isolated PostgreSQL DB.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor

import pytest
from pydantic import SecretStr
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine

from app.db.base import Base
from app.db.session import create_session_factory
from app.domain.types import CryptographicMode
from app.modules.communications import (
    CommunicationsService,
    CreateConversationRequest,
    DomainSeparatedKeyEstablishmentProvider,
    EstablishSessionRequest,
    SendEncryptedMessageRequest,
)

pytestmark = pytest.mark.integration


@pytest.fixture
def pg_engine() -> Iterator[Engine]:
    dsn = os.getenv("QSHIELD_TEST_DATABASE_URL")
    if not dsn:
        pytest.skip("QSHIELD_TEST_DATABASE_URL not set; skipping live PostgreSQL tests.")
    engine = create_engine(dsn, pool_pre_ping=True)
    Base.metadata.create_all(engine)
    try:
        yield engine
    finally:
        with engine.begin() as conn:
            conn.execute(text("DELETE FROM communication_key_events"))
            conn.execute(text("DELETE FROM communication_messages"))
            conn.execute(text("DELETE FROM communication_sessions"))
            conn.execute(text("DELETE FROM communication_participants"))
            conn.execute(text("DELETE FROM communication_conversations"))
        engine.dispose()


def test_postgres_comm_lifecycle_and_concurrent_sequence_safety(pg_engine: Engine) -> None:
    sf = create_session_factory(pg_engine)
    provider = DomainSeparatedKeyEstablishmentProvider(master_secret=SecretStr("P" * 48))

    with sf() as session:
        svc = CommunicationsService(key_provider=provider, session=session)
        conv = svc.create_conversation(
            tenant_id="tenant-pg-comm",
            actor_id="alice",
            request=CreateConversationRequest(title="PG Comms"),
        )
        svc.establish_session(
            conversation_id=conv.conversation_id,
            tenant_id="tenant-pg-comm",
            actor_id="alice",
            request=EstablishSessionRequest(protection_mode=CryptographicMode.CLASSICAL),
        )

    def _pg_send(idx: int) -> int:
        with sf() as s_w:
            res = CommunicationsService(key_provider=provider, session=s_w).send_message(
                conversation_id=conv.conversation_id,
                tenant_id="tenant-pg-comm",
                actor_id="alice",
                request=SendEncryptedMessageRequest(body=f"pg-msg-{idx}"),
            )
            return res.sequence_number

    with ThreadPoolExecutor(max_workers=4) as pool:
        seqs = list(pool.map(_pg_send, range(6)))
    assert sorted(seqs) == [1, 2, 3, 4, 5, 6]
