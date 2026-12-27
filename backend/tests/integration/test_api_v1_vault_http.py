"""HTTP/ASGI integration tests verifying Vault RS256/JWKS auth, streaming, limits & IDOR."""

from __future__ import annotations

import hashlib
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
_KID = "vault-http-key-1"

_VAULT_TABLES = (
    "vault_key_references",
    "vault_key_rotation_events",
    "vault_files",
    "vault_file_versions",
    "audit_events",
)


def _mint_jwt(
    private_key: rsa.RSAPrivateKey,
    *,
    tenant_id: str,
    permissions: list[str],
) -> str:
    now = datetime.now(UTC)
    payload = {
        "sub": f"user-{tenant_id}",
        "tenant_id": tenant_id,
        "roles": ["vault_admin"],
        "permissions": permissions,
        "iss": _ISSUER,
        "aud": _AUDIENCE,
        "iat": int(now.timestamp()),
        "nbf": int((now - timedelta(seconds=5)).timestamp()),
        "exp": int((now + timedelta(minutes=15)).timestamp()),
        "jti": str(uuid4()),
    }
    return jwt.encode(payload, private_key, algorithm="RS256", headers={"kid": _KID})


def _build_http_vault_app(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    db_name: str,
    vault_max_file_bytes: int,
    max_request_body_bytes: int,
) -> Generator[tuple[TestClient, rsa.RSAPrivateKey, Path], None, None]:
    db_file = tmp_path / db_name
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False, "timeout": 10.0},
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _configure_sqlite(raw_dbapi: Any, _connection_record: Any) -> None:
        cursor = raw_dbapi.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA busy_timeout=5000")
        cursor.close()
        raw_dbapi.create_function("btrim", 1, lambda s: s.strip() if isinstance(s, str) else s)
        raw_dbapi.create_function("char_length", 1, lambda s: len(s) if s is not None else 0)

    Base.metadata.create_all(engine, tables=[Base.metadata.tables[name] for name in _VAULT_TABLES])
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = RSAAlgorithm.to_jwk(private_key.public_key(), as_dict=True)
    public_jwk["kid"] = _KID
    public_jwk["use"] = "sig"
    public_jwk["alg"] = "RS256"
    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", lambda _self: {"keys": [public_jwk]})

    storage_dir = tmp_path / f"{db_name}_blobs"
    settings = make_test_settings(
        auth_jwks_url=_JWKS_URL,
        auth_issuer=_ISSUER,
        auth_audience=_AUDIENCE,
        vault_storage_dir=str(storage_dir),
        vault_kek_secret=SecretStr("M" * 48),
        vault_max_file_bytes=vault_max_file_bytes,
        max_request_body_bytes=max_request_body_bytes,
    )
    app = create_app(settings, db_engine=engine)

    def _override_get_db() -> Generator[Session, None, None]:
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_settings] = lambda: settings

    try:
        with TestClient(app) as client:
            yield client, private_key, storage_dir
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


@pytest.fixture
def http_vault_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> Generator[tuple[TestClient, rsa.RSAPrivateKey], None, None]:
    gen = _build_http_vault_app(
        monkeypatch,
        tmp_path,
        db_name="vault_http.sqlite",
        vault_max_file_bytes=4096,
        max_request_body_bytes=8192,
    )
    client, key, _ = next(gen)
    try:
        yield client, key
    finally:
        gen.close()


@pytest.fixture
def http_vault_large_env(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> Generator[tuple[TestClient, rsa.RSAPrivateKey, Path], None, None]:
    yield from _build_http_vault_app(
        monkeypatch,
        tmp_path,
        db_name="vault_http_large.sqlite",
        vault_max_file_bytes=256 * 1024,
        max_request_body_bytes=512 * 1024,
    )


def test_http_vault_rs256_upload_download_rotate_verify_idor_and_concurrency(
    http_vault_env: tuple[TestClient, rsa.RSAPrivateKey],
) -> None:
    client, private_key = http_vault_env
    alpha_tok = _mint_jwt(
        private_key,
        tenant_id="tenant-alpha",
        permissions=["vault:key:read", "vault:key:write", "vault:file:read", "vault:file:write"],
    )
    alpha_read_only = _mint_jwt(
        private_key,
        tenant_id="tenant-alpha",
        permissions=["vault:file:read", "vault:key:read"],
    )
    beta_tok = _mint_jwt(
        private_key,
        tenant_id="tenant-beta",
        permissions=["vault:key:read", "vault:key:write", "vault:file:read", "vault:file:write"],
    )

    # Unauthenticated fails closed
    assert client.get("/api/v1/vault/capabilities").status_code == 401

    # Probed capabilities do not claim ML-KEM-768 support falsely
    r_caps = client.get(
        "/api/v1/vault/capabilities", headers={"Authorization": f"Bearer {alpha_tok}"}
    )
    assert r_caps.status_code == 200
    assert r_caps.json()["aes_256_gcm_supported"] is True
    assert r_caps.json()["ml_kem_768_supported"] is False

    # Read-only denied write
    assert (
        client.post(
            "/api/v1/vault/keys",
            headers={"Authorization": f"Bearer {alpha_read_only}"},
            json={"key_alias": "kek-alpha"},
        ).status_code
        == 403
    )

    # Provision KEK
    r_key = client.post(
        "/api/v1/vault/keys",
        headers={"Authorization": f"Bearer {alpha_tok}"},
        json={"key_alias": "kek-alpha"},
    )
    assert r_key.status_code == 201

    # Policy requiring PQC fails closed (422) without downgrading
    r_pqc = client.post(
        "/api/v1/vault/files?filename=doc.txt&key_alias=kek-alpha&policy_requirement=pqc_required",
        headers={
            "Authorization": f"Bearer {alpha_tok}",
            "Content-Type": "application/octet-stream",
        },
        content=b"secret",
    )
    assert r_pqc.status_code == 422

    # Path traversal filename rejected cleanly (422)
    r_trav = client.post(
        "/api/v1/vault/files?filename=../etc/passwd&key_alias=kek-alpha",
        headers={
            "Authorization": f"Bearer {alpha_tok}",
            "Content-Type": "application/octet-stream",
        },
        content=b"secret",
    )
    assert r_trav.status_code == 422

    # Upload size limit enforced (413 at ASGI or 422 at Vault)
    r_big = client.post(
        "/api/v1/vault/files?filename=huge.bin&key_alias=kek-alpha",
        headers={
            "Authorization": f"Bearer {alpha_tok}",
            "Content-Type": "application/octet-stream",
        },
        content=b"Z" * 5000,
    )
    assert r_big.status_code == 422

    # Real encrypted binary upload + verified decrypted download
    plaintext = b"Q-Shield Vault Real Envelope Payload\nLine-2"
    r_up = client.post(
        "/api/v1/vault/files?filename=vault-note.txt&content_type=text/plain&key_alias=kek-alpha",
        headers={
            "Authorization": f"Bearer {alpha_tok}",
            "Content-Type": "application/octet-stream",
        },
        content=plaintext,
    )
    assert r_up.status_code == 201
    meta = r_up.json()
    file_id = meta["file_id"]
    expected_sha = hashlib.sha256(plaintext).hexdigest()
    assert meta["active_version"]["plaintext_sha256"] == expected_sha
    assert meta["active_version"]["quantum_readiness"] == "quantum_vulnerable"

    r_dl = client.get(
        f"/api/v1/vault/files/{file_id}/download",
        headers={"Authorization": f"Bearer {alpha_tok}"},
    )
    assert r_dl.status_code == 200
    assert r_dl.content == plaintext
    assert r_dl.headers["X-Vault-Plaintext-SHA256"] == expected_sha
    assert r_dl.headers["Cache-Control"] == "no-store"

    # Cross-tenant IDOR blocked (404)
    assert (
        client.get(
            f"/api/v1/vault/files/{file_id}",
            headers={"Authorization": f"Bearer {beta_tok}"},
        ).status_code
        == 404
    )
    assert (
        client.get(
            f"/api/v1/vault/files/{file_id}/download",
            headers={"Authorization": f"Bearer {beta_tok}"},
        ).status_code
        == 404
    )
    assert (
        client.delete(
            f"/api/v1/vault/files/{file_id}",
            headers={"Authorization": f"Bearer {beta_tok}"},
        ).status_code
        == 404
    )

    # Rotate + verify integrity
    r_rot = client.post(
        "/api/v1/vault/keys/kek-alpha/rotate",
        headers={"Authorization": f"Bearer {alpha_tok}"},
        json={"rewrap_existing_versions": True},
    )
    assert r_rot.status_code == 200
    assert r_rot.json()["rewrapped_versions_count"] == 1

    r_ver = client.post(
        f"/api/v1/vault/files/{file_id}/verify",
        headers={"Authorization": f"Bearer {alpha_tok}"},
    )
    assert r_ver.status_code == 200
    assert r_ver.json()["status"] == "verified"

    # Concurrent uploads succeed cleanly without nonce collision, SQLite contention, or deadlock
    def _concurrent_up(i: int) -> int:
        res = client.post(
            f"/api/v1/vault/files?filename=conc-{i}.bin&key_alias=kek-alpha",
            headers={
                "Authorization": f"Bearer {alpha_tok}",
                "Content-Type": "application/octet-stream",
            },
            content=f"payload-{i}".encode(),
        )
        return int(res.status_code)

    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = [pool.submit(_concurrent_up, i) for i in range(6)]
        statuses = [fut.result(timeout=15) for fut in as_completed(futures, timeout=15)]
    assert len(statuses) == 6
    assert all(st == 201 for st in statuses)

    # M3: 64-character request_id on rotate returns 200; duplicate returns 409
    req64 = "z" * 64
    r_rot64 = client.post(
        "/api/v1/vault/keys/kek-alpha/rotate",
        headers={"Authorization": f"Bearer {alpha_tok}"},
        json={"rewrap_existing_versions": False, "request_id": req64},
    )
    assert r_rot64.status_code == 200
    assert (
        client.post(
            "/api/v1/vault/keys/kek-alpha/rotate",
            headers={"Authorization": f"Bearer {alpha_tok}"},
            json={"rewrap_existing_versions": False, "request_id": req64},
        ).status_code
        == 409
    )

    # Delete original file and verify subsequent lookup is 404/deleted
    assert (
        client.delete(
            f"/api/v1/vault/files/{file_id}",
            headers={"Authorization": f"Bearer {alpha_tok}"},
        ).status_code
        == 200
    )
    assert (
        client.get(
            f"/api/v1/vault/files/{file_id}/download",
            headers={"Authorization": f"Bearer {alpha_tok}"},
        ).status_code
        == 404
    )


def test_http_vault_multichunk_corruption_returns_422_and_zero_partial_plaintext(
    http_vault_large_env: tuple[TestClient, rsa.RSAPrivateKey, Path],
) -> None:
    client, private_key, storage_dir = http_vault_large_env
    tok = _mint_jwt(
        private_key,
        tenant_id="tenant-stream",
        permissions=["vault:key:write", "vault:file:write", "vault:file:read"],
    )
    assert (
        client.post(
            "/api/v1/vault/keys",
            headers={"Authorization": f"Bearer {tok}"},
            json={"key_alias": "kek-stream"},
        ).status_code
        == 201
    )

    plaintext = b"SECRET-LEADING-CHUNK-0-" + (b"S" * 150_000)
    r_up = client.post(
        "/api/v1/vault/files?filename=multichunk.bin&key_alias=kek-stream",
        headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/octet-stream"},
        content=plaintext,
    )
    assert r_up.status_code == 201
    file_id = r_up.json()["file_id"]
    assert r_up.json()["active_version"]["chunk_count"] == 3

    # Corrupt trailing chunk while leaving chunk 0 intact
    blob = next(p for p in storage_dir.rglob("*.enc") if p.is_file())
    raw = bytearray(blob.read_bytes())
    raw[-4] ^= 0xAA
    blob.write_bytes(bytes(raw))

    r_dl = client.get(
        f"/api/v1/vault/files/{file_id}/download",
        headers={"Authorization": f"Bearer {tok}"},
    )
    assert r_dl.status_code == 422
    assert b"SECRET-LEADING-CHUNK-0" not in r_dl.content
