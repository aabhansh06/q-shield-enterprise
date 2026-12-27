"""Live PostgreSQL 16 integration tests for Crypto-Agile Secure File Vault.

Skipped cleanly unless ``QSHIELD_TEST_DATABASE_URL`` points to an isolated PostgreSQL DB.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from pydantic import SecretStr
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine

from app.db.base import Base
from app.db.session import create_session_factory
from app.domain.types import CryptographicMode
from app.modules.vault import (
    CreateVaultKeyRequest,
    EnvMasterKeyBackend,
    LocalFilesystemVaultStorage,
    RotateVaultKeyRequest,
    VaultFileUploadMetadata,
    VaultService,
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
            conn.execute(text("DELETE FROM vault_file_versions"))
            conn.execute(text("DELETE FROM vault_files"))
            conn.execute(text("DELETE FROM vault_key_rotation_events"))
            conn.execute(text("DELETE FROM vault_key_references"))
        engine.dispose()


def test_postgres_vault_keys_encryption_rotation_and_fk_protections(
    pg_engine: Engine, tmp_path: Path
) -> None:
    session_factory = create_session_factory(pg_engine)
    with session_factory() as session:
        svc = VaultService(
            kms=EnvMasterKeyBackend(kek_secret=SecretStr("P" * 48)),
            storage=LocalFilesystemVaultStorage(root_dir=tmp_path / "pg_vault"),
            session=session,
        )
        svc.create_key(
            tenant_id="tenant-alpha",
            request=CreateVaultKeyRequest(
                key_alias="pg-kek", protection_mode=CryptographicMode.CLASSICAL
            ),
            actor_id="pg-admin",
        )
        uploaded = svc.upload_file(
            tenant_id="tenant-alpha",
            metadata=VaultFileUploadMetadata(filename="pg-secret.txt", key_alias="pg-kek"),
            plaintext_stream=[b"PostgreSQL live vault ciphertext check"],
            actor_id="pg-user",
        )
        rot = svc.rotate_key(
            tenant_id="tenant-alpha",
            key_alias="pg-kek",
            request=RotateVaultKeyRequest(rewrap_existing_versions=True, request_id="r" * 64),
            actor_id="pg-admin",
        )
        assert rot.rewrapped_versions_count == 1
        dl = svc.download_decrypted_file(file_id=uploaded.file_id, tenant_id="tenant-alpha")
        assert b"".join(dl.plaintext_chunks) == b"PostgreSQL live vault ciphertext check"

    # Concurrent upload vs retire race on live PostgreSQL
    from concurrent.futures import ThreadPoolExecutor

    from app.core.errors import ConflictError, NotFoundError
    from app.modules.vault import KeyStatus

    with session_factory() as s_key:
        k_race = VaultService(
            kms=EnvMasterKeyBackend(kek_secret=SecretStr("P" * 48)),
            storage=LocalFilesystemVaultStorage(root_dir=tmp_path / "pg_vault"),
            session=s_key,
        ).create_key(tenant_id="tenant-pg-race", request=CreateVaultKeyRequest(key_alias="race-k"))

    def _pg_upload() -> str:
        with session_factory() as s_u:
            try:
                VaultService(
                    kms=EnvMasterKeyBackend(kek_secret=SecretStr("P" * 48)),
                    storage=LocalFilesystemVaultStorage(root_dir=tmp_path / "pg_vault"),
                    session=s_u,
                ).upload_file(
                    tenant_id="tenant-pg-race",
                    metadata=VaultFileUploadMetadata(filename="race.txt", key_alias="race-k"),
                    plaintext_stream=[b"pg-race-data"],
                )
                return "uploaded"
            except (ConflictError, NotFoundError):
                return "rejected"

    def _pg_retire() -> str:
        with session_factory() as s_r:
            try:
                VaultService(
                    kms=EnvMasterKeyBackend(kek_secret=SecretStr("P" * 48)),
                    storage=LocalFilesystemVaultStorage(root_dir=tmp_path / "pg_vault"),
                    session=s_r,
                ).retire_key(tenant_id="tenant-pg-race", key_id=k_race.key_id)
                return "retired"
            except ConflictError:
                return "blocked"

    with ThreadPoolExecutor(max_workers=2) as pool:
        f_u = pool.submit(_pg_upload)
        f_r = pool.submit(_pg_retire)
        r_u = f_u.result(timeout=15)
        r_r = f_r.result(timeout=15)

    with session_factory() as s_v:
        keys, _ = VaultService(
            kms=EnvMasterKeyBackend(kek_secret=SecretStr("P" * 48)),
            storage=LocalFilesystemVaultStorage(root_dir=tmp_path / "pg_vault"),
            session=s_v,
        ).list_keys(tenant_id="tenant-pg-race")
        k_final = next(k for k in keys if k.key_id == k_race.key_id)
        if k_final.status == KeyStatus.RETIRED:
            assert k_final.dependent_version_count == 0
            assert r_u == "rejected"
        else:
            assert r_r == "blocked"
            assert k_final.dependent_version_count == 1
