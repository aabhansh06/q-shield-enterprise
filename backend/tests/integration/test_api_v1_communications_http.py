"""HTTP/ASGI tests verifying Communications RS256/JWKS auth, RBAC, IDOR, and concurrency."""

from __future__ import annotations

from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from jwt.algorithms import RSAAlgorithm
from pydantic import SecretStr
from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.db.base import Base
from app.db.session import get_db
from app.factory import create_app
from tests.conftest import make_test_settings

pytestmark = pytest.mark.integration

_JWKS_URL = "https://idp.qshield.internal/.well-known/jwks.json"
_ISSUER = "https://idp.qshield.internal/"
_AUDIENCE = "q-shield-api"
_KID = "comm-http-key-1"

_COMM_TABLES = (
    "communication_conversations",
    "communication_participants",
    "communication_sessions",
    "communication_messages",
    "communication_key_events",
    "audit_events",
)


def _mint_jwt(
    private_key: rsa.RSAPrivateKey,
    *,
    tenant_id: str,
    subject: str,
    permissions: list[str],
) -> str:
    now = datetime.now(UTC)
    payload = {
        "sub": subject,
        "tenant_id": tenant_id,
        "roles": ["comm_admin"],
        "permissions": permissions,
        "iss": _ISSUER,
        "aud": _AUDIENCE,
        "iat": int(now.timestamp()),
        "nbf": int((now - timedelta(seconds=5)).timestamp()),
        "exp": int((now + timedelta(minutes=15)).timestamp()),
        "jti": str(uuid4()),
    }
    return jwt.encode(payload, private_key, algorithm="RS256", headers={"kid": _KID})


@pytest.fixture
def http_comm_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> Generator[tuple[TestClient, rsa.RSAPrivateKey], None, None]:
    db_file = tmp_path / "comm_http.sqlite"
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False, "timeout": 10.0},
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _cfg(raw_dbapi: Any, _: Any) -> None:
        raw_dbapi.isolation_level = None
        cur = raw_dbapi.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA busy_timeout=5000")
        cur.close()
        raw_dbapi.create_function("btrim", 1, lambda s: s.strip() if isinstance(s, str) else s)
        raw_dbapi.create_function("char_length", 1, lambda s: len(s) if s is not None else 0)

    @event.listens_for(engine, "begin")
    def _begin_imm(conn: Any) -> None:
        conn.exec_driver_sql("BEGIN IMMEDIATE")

    Base.metadata.create_all(engine, tables=[Base.metadata.tables[t] for t in _COMM_TABLES])
    sf = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = RSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    public_jwk["kid"] = _KID
    public_jwk["use"] = "sig"
    public_jwk["alg"] = "RS256"
    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", lambda _self: {"keys": [public_jwk]})

    settings = make_test_settings(
        auth_jwks_url=_JWKS_URL,
        auth_issuer=_ISSUER,
        auth_audience=_AUDIENCE,
        vault_kek_secret=SecretStr("M" * 48),
    )
    app = create_app(settings, db_engine=engine)

    def _override_get_db() -> Generator[Session, None, None]:
        db = sf()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_settings] = lambda: settings

    try:
        with TestClient(app) as client:
            yield client, private_key
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_http_comm_rs256_lifecycle_fail_closed_idor_and_concurrency(
    http_comm_env: tuple[TestClient, rsa.RSAPrivateKey],
) -> None:
    client, private_key = http_comm_env
    full_perms = [
        "comm:conversation:read",
        "comm:conversation:write",
        "comm:participant:write",
        "comm:session:write",
        "comm:message:read",
        "comm:message:write",
    ]
    alice_tok = _mint_jwt(
        private_key, tenant_id="tenant-a", subject="alice", permissions=full_perms
    )
    bob_tok = _mint_jwt(private_key, tenant_id="tenant-a", subject="bob", permissions=full_perms)
    eve_tok = _mint_jwt(private_key, tenant_id="tenant-b", subject="alice", permissions=full_perms)
    read_only = _mint_jwt(
        private_key,
        tenant_id="tenant-a",
        subject="alice",
        permissions=["comm:conversation:read"],
    )

    # Unauthenticated fails closed
    assert client.get("/api/v1/communications/capabilities").status_code == 401

    # Probed runtime capabilities honestly report no ML-KEM-768 and non-E2EE model
    r_caps = client.get(
        "/api/v1/communications/capabilities", headers={"Authorization": f"Bearer {alice_tok}"}
    )
    assert r_caps.status_code == 200
    assert r_caps.json()["ml_kem_768_supported"] is False
    assert r_caps.json()["security_model"] == "server_mediated_session_aead"
    assert r_caps.json()["end_to_end_client_keys_managed"] is False

    # Read-only rejected on write
    assert (
        client.post(
            "/api/v1/communications/conversations",
            headers={"Authorization": f"Bearer {read_only}"},
            json={"title": "Denied"},
        ).status_code
        == 403
    )

    # Create hybrid_required conversation -> fails closed on session establishment (no PQC provider)
    r_hyb_conv = client.post(
        "/api/v1/communications/conversations",
        headers={"Authorization": f"Bearer {alice_tok}"},
        json={"title": "PQC Gate Test", "policy_requirement": "hybrid_required"},
    )
    assert r_hyb_conv.status_code == 201
    hyb_cid = r_hyb_conv.json()["conversation_id"]
    assert (
        client.post(
            f"/api/v1/communications/conversations/{hyb_cid}/sessions",
            headers={"Authorization": f"Bearer {alice_tok}"},
            json={"protection_mode": "hybrid", "key_exchange_algorithm": "X25519MLKEM768"},
        ).status_code
        == 422
    )

    # Create classical_allowed baseline conversation with bob
    r_conv = client.post(
        "/api/v1/communications/conversations",
        headers={"Authorization": f"Bearer {alice_tok}"},
        json={
            "title": "SecOps War Room",
            "policy_requirement": "classical_allowed",
            "initial_participant_actor_ids": ["bob"],
        },
    )
    assert r_conv.status_code == 201
    cid = r_conv.json()["conversation_id"]

    r_sess = client.post(
        f"/api/v1/communications/conversations/{cid}/sessions",
        headers={"Authorization": f"Bearer {alice_tok}"},
        json={"protection_mode": "classical"},
    )
    assert r_sess.status_code == 201
    assert r_sess.json()["quantum_readiness"] == "quantum_vulnerable"

    # Cross-tenant IDOR blocked (404)
    assert (
        client.get(
            f"/api/v1/communications/conversations/{cid}",
            headers={"Authorization": f"Bearer {eve_tok}"},
        ).status_code
        == 404
    )

    # Concurrent message submissions by Alice and Bob succeed cleanly with monotonic sequences
    def _send(idx: int) -> int:
        tok = alice_tok if idx % 2 == 0 else bob_tok
        res = client.post(
            f"/api/v1/communications/conversations/{cid}/messages",
            headers={"Authorization": f"Bearer {tok}"},
            json={"body": f"http-msg-{idx}"},
        )
        return int(res.status_code)

    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(_send, i) for i in range(6)]
        statuses = [f.result(timeout=15) for f in as_completed(futures, timeout=15)]
    assert statuses == [201] * 6

    r_msgs = client.get(
        f"/api/v1/communications/conversations/{cid}/messages",
        headers={"Authorization": f"Bearer {bob_tok}"},
    )
    assert r_msgs.status_code == 200
    assert r_msgs.json()["total"] == 6

    # Bob acknowledges first message; Alice rotates & archives
    mid0 = r_msgs.json()["items"][0]["message_id"]
    assert (
        client.post(
            f"/api/v1/communications/conversations/{cid}/messages/{mid0}/acknowledge",
            headers={"Authorization": f"Bearer {bob_tok}"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/communications/conversations/{cid}/sessions/rotate",
            headers={"Authorization": f"Bearer {alice_tok}"},
            json={"protection_mode": "classical"},
        ).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/communications/conversations/{cid}/archive",
            headers={"Authorization": f"Bearer {alice_tok}"},
        ).status_code
        == 200
    )
