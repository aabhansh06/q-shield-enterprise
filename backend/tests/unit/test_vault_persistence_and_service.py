"""Persistence, Alembic 20261217_0010, rotation, rewrap, IDOR, and security tests for Vault."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from pydantic import SecretStr, ValidationError
from sqlalchemy import create_engine, delete, event
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.core.errors import ConflictError, NotFoundError, ValidationDomainError
from app.db.base import Base
from app.domain.types import CryptographicMode, QuantumReadinessStatus
from app.modules.audit.contracts import AuditEventInput, AuditEventRecord
from app.modules.vault import (
    CreateVaultKeyRequest,
    EnvMasterKeyBackend,
    IntegrityCheckStatus,
    KeyBackendType,
    KeyStatus,
    LocalFilesystemVaultStorage,
    RotateVaultKeyRequest,
    VaultFileUploadMetadata,
    VaultService,
)
from app.modules.vault.models import VaultKeyReferenceModel

_VAULT_TABLES = (
    "vault_key_references",
    "vault_key_rotation_events",
    "vault_files",
    "vault_file_versions",
)


class _RecordingAudit:
    def __init__(self) -> None:
        self.events: list[AuditEventInput] = []

    def record_event(self, event_input: AuditEventInput, *, context: Any) -> AuditEventRecord:
        del context
        self.events.append(event_input)
        from datetime import UTC, datetime

        return AuditEventRecord(
            event_id=uuid4(),
            recorded_at=datetime.now(UTC),
            source_module=event_input.source_module,
            action=event_input.action,
            outcome=event_input.outcome,
            integrity_hash_sha256="0" * 64,
        )


@pytest.fixture
def vault_env(
    tmp_path: Path,
) -> Generator[tuple[Session, VaultService, Path, _RecordingAudit], None, None]:
    engine = create_engine("sqlite:///:memory:", future=True)

    @event.listens_for(engine, "connect")
    def _configure_sqlite(dbapi_connection: Any, _connection_record: Any) -> None:
        dbapi_connection.isolation_level = None
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()
        dbapi_connection.create_function(
            "btrim", 1, lambda s: s.strip() if isinstance(s, str) else s
        )
        dbapi_connection.create_function("char_length", 1, lambda s: len(s) if s is not None else 0)

    @event.listens_for(engine, "begin")
    def _do_sqlite_begin(conn: Any) -> None:
        conn.exec_driver_sql("BEGIN")

    Base.metadata.create_all(engine, tables=[Base.metadata.tables[name] for name in _VAULT_TABLES])
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    session = session_factory()
    storage_root = tmp_path / "vault_blobs"
    audit = _RecordingAudit()
    svc = VaultService(
        kms=EnvMasterKeyBackend(kek_secret=SecretStr("V" * 48)),
        storage=LocalFilesystemVaultStorage(root_dir=storage_root),
        session=session,
        audit_port=audit,
        max_file_bytes=4096,
    )
    try:
        yield session, svc, storage_root, audit
    finally:
        session.close()
        engine.dispose()


def test_alembic_migration_20261217_0010_head_and_chain() -> None:
    backend_dir = Path(__file__).resolve().parents[2]
    cfg = Config(str(backend_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend_dir / "migrations"))
    script = ScriptDirectory.from_config(cfg)
    heads = script.get_heads()
    assert len(heads) == 1
    assert "20261217_0010" in {rev.revision for rev in script.walk_revisions()}
    rev10 = script.get_revision("20261217_0010")
    assert rev10 is not None
    assert rev10.down_revision == "20261217_0009"


def test_malicious_filenames_and_path_traversal_rejected(
    vault_env: tuple[Session, VaultService, Path, _RecordingAudit],
) -> None:
    _, _, storage_root, _ = vault_env
    storage = LocalFilesystemVaultStorage(root_dir=storage_root)

    for bad_name in (
        "../secret.txt",
        "..\\secret.txt",
        "/etc/passwd",
        ".hidden",
        "CON.txt",
        "bad:file.txt",
        "Authorization=Bearer abc.def",
    ):
        with pytest.raises(ValidationError):
            VaultFileUploadMetadata(filename=bad_name)

    with pytest.raises(ValidationDomainError):
        storage.write_staged_chunks(staging_key="../escape.part", chunks=[b"evil"])


def test_interrupted_and_oversized_uploads_leave_zero_plaintext_or_staged_files(
    vault_env: tuple[Session, VaultService, Path, _RecordingAudit],
) -> None:
    session, svc, storage_root, _ = vault_env
    svc.create_key(
        tenant_id="tenant-alpha",
        request=CreateVaultKeyRequest(key_alias="kek-main"),
        actor_id="admin",
    )

    # 1. Oversized upload fails closed and cleans up staging file
    with pytest.raises(ValidationDomainError, match="exceeds maximum allowed size"):
        svc.upload_file(
            tenant_id="tenant-alpha",
            metadata=VaultFileUploadMetadata(filename="big.bin", key_alias="kek-main"),
            plaintext_stream=[b"X" * 3000, b"Y" * 3000],
            actor_id="u1",
        )
    assert list(storage_root.rglob("*")) == [storage_root / "staging"] or all(
        p.is_dir() for p in storage_root.rglob("*")
    )
    assert svc.list_files(tenant_id="tenant-alpha")[1] == 0

    # 2. Interrupted mid-stream upload cleans up staged blob & rolls back DB
    def _failing_stream() -> Any:
        yield b"first-part"
        raise ConnectionResetError("client disconnected")

    with pytest.raises(ConnectionResetError):
        svc.upload_file(
            tenant_id="tenant-alpha",
            metadata=VaultFileUploadMetadata(filename="drop.bin", key_alias="kek-main"),
            plaintext_stream=_failing_stream(),
            actor_id="u1",
        )
    assert all(not p.is_file() for p in storage_root.rglob("*"))
    assert svc.list_files(tenant_id="tenant-alpha")[1] == 0
    assert session.query(VaultKeyReferenceModel).count() == 1


def test_full_vault_lifecycle_rotation_rewrap_integrity_delete_and_tenant_isolation(
    vault_env: tuple[Session, VaultService, Path, _RecordingAudit],
) -> None:
    session, svc, storage_root, audit = vault_env

    # Create tenant-alpha KEK and encrypt v1 + v2 of secret.pdf
    k1 = svc.create_key(
        tenant_id="tenant-alpha",
        request=CreateVaultKeyRequest(
            key_alias="primary-kek",
            backend_type=KeyBackendType.ENV_MASTER_KEY,
            protection_mode=CryptographicMode.CLASSICAL,
        ),
        actor_id="key-admin",
    )
    assert k1.key_version == 1

    secret_v1 = b"CONFIDENTIAL-V1-PAYLOAD-" + (b"A" * 600)
    f1 = svc.upload_file(
        tenant_id="tenant-alpha",
        metadata=VaultFileUploadMetadata(
            filename="board-brief.pdf",
            content_type="application/pdf",
            key_alias="primary-kek",
            request_id="up-v1",
        ),
        plaintext_stream=[secret_v1],
        actor_id="uploader",
    )
    assert f1.current_version_number == 1
    assert f1.active_version is not None
    assert f1.active_version.protection_mode == CryptographicMode.CLASSICAL
    assert f1.active_version.quantum_readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
    # Raw key or storage paths never appear in response summary or audit logs
    serialized = f1.model_dump_json()
    assert "blobs/" not in serialized
    assert str(storage_root) not in serialized
    assert "V" * 48 not in serialized

    # Verify ciphertext on disk does NOT contain plaintext
    blob_files = [p for p in storage_root.rglob("*.enc") if p.is_file()]
    assert len(blob_files) == 1
    assert b"CONFIDENTIAL-V1-PAYLOAD" not in blob_files[0].read_bytes()

    # Upload v2 of the same file
    secret_v2 = b"CONFIDENTIAL-V2-PAYLOAD"
    f2 = svc.upload_file(
        tenant_id="tenant-alpha",
        metadata=VaultFileUploadMetadata(
            filename="board-brief.pdf",
            content_type="application/pdf",
            key_alias="primary-kek",
            request_id="up-v2",
        ),
        plaintext_stream=[secret_v2],
        file_id=f1.file_id,
        actor_id="uploader",
    )
    assert f2.current_version_number == 2

    # Key cannot be retired OR deleted at DB level while file versions still depend on it
    with pytest.raises(ConflictError, match="still depend on it"):
        svc.retire_key(tenant_id="tenant-alpha", key_id=k1.key_id)
    with pytest.raises(IntegrityError):
        session.execute(
            delete(VaultKeyReferenceModel).where(VaultKeyReferenceModel.id == k1.key_id)
        )
        session.flush()
    session.rollback()

    # Cross-tenant IDOR blocked on file, version, integrity, download, delete, rewrap
    with pytest.raises(NotFoundError):
        svc.get_file(file_id=f1.file_id, tenant_id="tenant-beta")
    with pytest.raises(NotFoundError):
        svc.download_decrypted_file(file_id=f1.file_id, tenant_id="tenant-beta")
    with pytest.raises(NotFoundError):
        svc.verify_file_integrity(file_id=f1.file_id, tenant_id="tenant-beta")

    # Rotate key WITHOUT auto-rewrap first -> v1 & v2 still decrypt via ROTATED key v1
    rot1 = svc.rotate_key(
        tenant_id="tenant-alpha",
        key_alias="primary-kek",
        request=RotateVaultKeyRequest(rewrap_existing_versions=False, request_id="rot-1"),
        actor_id="key-admin",
    )
    assert rot1.from_version == 1
    assert rot1.to_version == 2
    assert rot1.rewrapped_versions_count == 0

    dl_v1 = svc.download_decrypted_file(
        file_id=f1.file_id, tenant_id="tenant-alpha", version_number=1, actor_id="reader"
    )
    assert b"".join(dl_v1.plaintext_chunks) == secret_v1
    dl_v2 = svc.download_decrypted_file(
        file_id=f1.file_id, tenant_id="tenant-alpha", actor_id="reader"
    )
    assert b"".join(dl_v2.plaintext_chunks) == secret_v2

    # Rotate key WITH rewrap_existing_versions=True -> all active versions rewrapped onto v3!
    rot2 = svc.rotate_key(
        tenant_id="tenant-alpha",
        key_alias="primary-kek",
        request=RotateVaultKeyRequest(rewrap_existing_versions=True, request_id="rot-2"),
        actor_id="key-admin",
    )
    assert rot2.to_version == 3
    assert rot2.rewrapped_versions_count == 2

    # Both v1 and v2 now decrypt cleanly via KEK v3, and KEK v2 (rotated, 0 deps) can be retired
    dl_v2_after = svc.download_decrypted_file(file_id=f1.file_id, tenant_id="tenant-alpha")
    assert b"".join(dl_v2_after.plaintext_chunks) == secret_v2

    retired_v2 = svc.retire_key(tenant_id="tenant-alpha", key_id=rot1.to_key_id, actor_id="admin")
    assert retired_v2.status == KeyStatus.RETIRED

    # Integrity verification passes on healthy blob, then detects single-byte tampering
    ok_verify = svc.verify_file_integrity(file_id=f1.file_id, tenant_id="tenant-alpha")
    assert ok_verify.status == IntegrityCheckStatus.VERIFIED
    assert ok_verify.aead_tags_verified is True

    # Corrupt latest version ciphertext blob on disk
    _vers, total_v = svc.list_file_versions(file_id=f1.file_id, tenant_id="tenant-alpha")
    assert total_v == 2
    target_blob = sorted(storage_root.rglob("*.enc"), key=lambda p: p.stat().st_mtime)[-1]
    raw_ct = bytearray(target_blob.read_bytes())
    raw_ct[-1] ^= 0x55
    target_blob.write_bytes(bytes(raw_ct))

    bad_verify = svc.verify_file_integrity(file_id=f1.file_id, tenant_id="tenant-alpha")
    assert bad_verify.status == IntegrityCheckStatus.CORRUPTED

    # Delete file purges all encrypted blobs from disk
    deleted = svc.delete_file(file_id=f1.file_id, tenant_id="tenant-alpha", actor_id="deleter")
    assert deleted.status.value == "deleted"
    assert [p for p in storage_root.rglob("*.enc") if p.is_file()] == []

    # Audit events recorded
    actions = {ev.action for ev in audit.events}
    assert {
        "vault_key_created",
        "vault_file_encrypted_uploaded",
        "vault_key_rotated",
        "vault_file_decrypted_downloaded",
        "vault_file_integrity_verified",
        "vault_file_integrity_failed",
        "vault_file_deleted",
    }.issubset(actions)


def test_h1_rewrap_commit_and_midbatch_failures_preserve_original_ciphertext(
    vault_env: tuple[Session, VaultService, Path, _RecordingAudit],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session, svc, storage_root, _ = vault_env
    svc._max_file_bytes = 256 * 1024

    svc.create_key(
        tenant_id="tenant-h1",
        request=CreateVaultKeyRequest(key_alias="kek-h1"),
        actor_id="admin",
    )
    pt1 = b"FILE-ONE-" + (b"1" * 2000)
    pt2 = b"FILE-TWO-" + (b"2" * 2000)
    f1 = svc.upload_file(
        tenant_id="tenant-h1",
        metadata=VaultFileUploadMetadata(
            filename="one.bin", key_alias="kek-h1", request_id="h1-u1"
        ),
        plaintext_stream=[pt1],
    )
    f2 = svc.upload_file(
        tenant_id="tenant-h1",
        metadata=VaultFileUploadMetadata(
            filename="two.bin", key_alias="kek-h1", request_id="h1-u2"
        ),
        plaintext_stream=[pt2],
    )
    blobs_before = sorted(p for p in storage_root.rglob("*.enc") if p.is_file())
    assert len(blobs_before) == 2

    # 1. DB commit failure during rewrap rollback cleans new object and keeps original blobs intact
    orig_commit = session.commit

    def _boom_commit() -> None:
        raise RuntimeError("simulated DB commit failure")

    monkeypatch.setattr(session, "commit", _boom_commit)
    with pytest.raises(RuntimeError, match="simulated DB commit failure"):
        svc.rotate_key(
            tenant_id="tenant-h1",
            key_alias="kek-h1",
            request=RotateVaultKeyRequest(rewrap_existing_versions=True, request_id="h1-rot-fail1"),
        )
    monkeypatch.setattr(session, "commit", orig_commit)

    assert sorted(p for p in storage_root.rglob("*.enc") if p.is_file()) == blobs_before
    assert (
        b"".join(
            svc.download_decrypted_file(file_id=f1.file_id, tenant_id="tenant-h1").plaintext_chunks
        )
        == pt1
    )
    assert (
        b"".join(
            svc.download_decrypted_file(file_id=f2.file_id, tenant_id="tenant-h1").plaintext_chunks
        )
        == pt2
    )

    # 2. Failure mid-batch in multi-version rewrap (missing 2nd blob) preserves f1 intact
    blobs_by_mtime = sorted(
        (p for p in storage_root.rglob("*.enc") if p.is_file()), key=lambda p: p.stat().st_mtime
    )
    corrupt_target = blobs_by_mtime[1]
    saved_bytes = corrupt_target.read_bytes()
    corrupt_target.unlink()

    with pytest.raises(NotFoundError):
        svc.rotate_key(
            tenant_id="tenant-h1",
            key_alias="kek-h1",
            request=RotateVaultKeyRequest(
                rewrap_existing_versions=True, request_id="h1-rot-midfail"
            ),
        )
    # Restore 2nd blob and prove both original blobs & DB pointers survived rollback intact!
    corrupt_target.write_bytes(saved_bytes)
    assert (
        b"".join(
            svc.download_decrypted_file(file_id=f1.file_id, tenant_id="tenant-h1").plaintext_chunks
        )
        == pt1
    )
    assert (
        b"".join(
            svc.download_decrypted_file(file_id=f2.file_id, tenant_id="tenant-h1").plaintext_chunks
        )
        == pt2
    )

    # 3. Retry after recovery succeeds, creates new distinct blobs, and cleans up old ones
    rot_ok = svc.rotate_key(
        tenant_id="tenant-h1",
        key_alias="kek-h1",
        request=RotateVaultKeyRequest(rewrap_existing_versions=True, request_id="h1-rot-ok"),
    )
    assert rot_ok.rewrapped_versions_count == 2
    blobs_after = sorted(p for p in storage_root.rglob("*.enc") if p.is_file())
    assert len(blobs_after) == 2
    assert set(blobs_after).isdisjoint(set(blobs_before))
    assert (
        b"".join(
            svc.download_decrypted_file(file_id=f1.file_id, tenant_id="tenant-h1").plaintext_chunks
        )
        == pt1
    )
    assert (
        b"".join(
            svc.download_decrypted_file(file_id=f2.file_id, tenant_id="tenant-h1").plaintext_chunks
        )
        == pt2
    )


def test_h2_multichunk_download_verifies_all_chunks_before_returning_plaintext_or_success_audit(
    vault_env: tuple[Session, VaultService, Path, _RecordingAudit],
) -> None:
    _, svc, storage_root, audit = vault_env
    svc._max_file_bytes = 256 * 1024

    svc.create_key(tenant_id="tenant-h2", request=CreateVaultKeyRequest(key_alias="kek-h2"))
    # 160 KiB -> 3 chunks (64 KiB + 64 KiB + 32 KiB)
    plaintext = b"H2-MULTICHUNK-" + bytes(range(256)) * 640
    uploaded = svc.upload_file(
        tenant_id="tenant-h2",
        metadata=VaultFileUploadMetadata(filename="multi.bin", key_alias="kek-h2"),
        plaintext_stream=[plaintext],
    )
    assert uploaded.active_version is not None
    assert uploaded.active_version.chunk_count == 3

    blob = next(p for p in storage_root.rglob("*.enc") if p.is_file())
    orig_ct = blob.read_bytes()

    # Corrupt last chunk (trailing bytes) while leaving chunk 0 valid
    tampered = bytearray(orig_ct)
    tampered[-5] ^= 0xFF
    blob.write_bytes(bytes(tampered))

    audit.events.clear()
    with pytest.raises(ValidationDomainError, match=r"authentication tag|mismatch"):
        svc.download_decrypted_file(file_id=uploaded.file_id, tenant_id="tenant-h2")
    assert any(
        ev.action == "vault_file_decrypted_downloaded" and ev.outcome == "failure"
        for ev in audit.events
    )
    assert not any(
        ev.action == "vault_file_decrypted_downloaded" and ev.outcome == "success"
        for ev in audit.events
    )

    # Truncated ciphertext stream (missing chunk 2) also fails before returning anything
    blob.write_bytes(orig_ct[:70_000])
    audit.events.clear()
    with pytest.raises(ValidationDomainError, match="truncated"):
        svc.download_decrypted_file(file_id=uploaded.file_id, tenant_id="tenant-h2")
    assert any(
        ev.action == "vault_file_decrypted_downloaded" and ev.outcome == "failure"
        for ev in audit.events
    )
    assert not any(
        ev.action == "vault_file_decrypted_downloaded" and ev.outcome == "success"
        for ev in audit.events
    )


def test_m1_upload_commit_failure_deletes_promoted_blob_and_m3_64char_and_duplicate_requests(
    vault_env: tuple[Session, VaultService, Path, _RecordingAudit],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session, svc, storage_root, _ = vault_env
    svc.create_key(tenant_id="tenant-m1", request=CreateVaultKeyRequest(key_alias="kek-m1"))

    # M1: Commit failure after promote_staged removes final_key so zero blobs remain orphaned
    orig_commit = session.commit

    def _boom_commit() -> None:
        raise RuntimeError("upload commit failure")

    monkeypatch.setattr(session, "commit", _boom_commit)
    with pytest.raises(RuntimeError, match="upload commit failure"):
        svc.upload_file(
            tenant_id="tenant-m1",
            metadata=VaultFileUploadMetadata(filename="orphan-check.bin", key_alias="kek-m1"),
            plaintext_stream=[b"secret"],
        )
    monkeypatch.setattr(session, "commit", orig_commit)
    assert [p for p in storage_root.rglob("*.enc") if p.is_file()] == []
    assert [p for p in storage_root.rglob("*.part") if p.is_file()] == []

    # M3: 64-character request_id accepted cleanly on upload, version upload, and rotate_key
    req_64_up1 = "r" * 64
    req_64_up2 = "v" * 64
    req_64_rot = "k" * 64

    f1 = svc.upload_file(
        tenant_id="tenant-m1",
        metadata=VaultFileUploadMetadata(
            filename="req64.bin", key_alias="kek-m1", request_id=req_64_up1
        ),
        plaintext_stream=[b"version1"],
    )
    f2 = svc.upload_file(
        tenant_id="tenant-m1",
        metadata=VaultFileUploadMetadata(
            filename="req64.bin", key_alias="kek-m1", request_id=req_64_up2
        ),
        plaintext_stream=[b"version2"],
        file_id=f1.file_id,
    )
    assert f2.current_version_number == 2

    # Duplicate version request_id raises ConflictError (409) without partial blobs
    with pytest.raises(ConflictError, match="request_id"):
        svc.upload_file(
            tenant_id="tenant-m1",
            metadata=VaultFileUploadMetadata(
                filename="req64.bin", key_alias="kek-m1", request_id=req_64_up2
            ),
            plaintext_stream=[b"version3-dup"],
            file_id=f1.file_id,
        )

    rot = svc.rotate_key(
        tenant_id="tenant-m1",
        key_alias="kek-m1",
        request=RotateVaultKeyRequest(rewrap_existing_versions=False, request_id=req_64_rot),
    )
    assert len(rot.new_key.key_id.hex) == 32

    # Duplicate rotation request_id raises ConflictError cleanly
    with pytest.raises(ConflictError, match="request_id"):
        svc.rotate_key(
            tenant_id="tenant-m1",
            key_alias="kek-m1",
            request=RotateVaultKeyRequest(rewrap_existing_versions=False, request_id=req_64_rot),
        )


def test_m4_upload_cannot_commit_against_concurrently_retired_key(tmp_path: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    db_file = tmp_path / "m4_concurrency.sqlite"
    engine = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False, "timeout": 10.0},
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _cfg(conn_raw: Any, _: Any) -> None:
        cur = conn_raw.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA busy_timeout=5000")
        cur.close()
        conn_raw.create_function("btrim", 1, lambda s: s.strip() if isinstance(s, str) else s)
        conn_raw.create_function("char_length", 1, lambda s: len(s) if s is not None else 0)

    Base.metadata.create_all(engine, tables=[Base.metadata.tables[name] for name in _VAULT_TABLES])
    sf = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    storage = LocalFilesystemVaultStorage(root_dir=tmp_path / "m4_blobs")
    kms = EnvMasterKeyBackend(kek_secret=SecretStr("C" * 48))

    try:
        with sf() as s0:
            svc0 = VaultService(kms=kms, storage=storage, session=s0)
            k1 = svc0.create_key(
                tenant_id="tenant-race",
                request=CreateVaultKeyRequest(key_alias="race-kek"),
            )

        # Interleaved race: prepare upload, then retire key before commit_upload
        with sf() as s1, sf() as s2:
            svc1 = VaultService(kms=kms, storage=storage, session=s1)
            svc2 = VaultService(kms=kms, storage=storage, session=s2)
            ctx = svc1._prepare_upload(
                db=s1,
                tenant_id="tenant-race",
                metadata=VaultFileUploadMetadata(filename="race.bin", key_alias="race-kek"),
                file_id=None,
                actor_id="u1",
            )
            retired = svc2.retire_key(tenant_id="tenant-race", key_id=k1.key_id, actor_id="admin")
            assert retired.status == KeyStatus.RETIRED
            # Commit upload must fail closed when re-verifying locked key inside persistence tx
            s1.rollback()
            s1_fresh = sf()
            try:
                from app.modules.vault import VaultRepository
                from app.modules.vault.crypto import EncryptedStreamMetadata

                svc1_fresh = VaultService(kms=kms, storage=storage, session=s1_fresh)
                ctx.db = s1_fresh
                ctx.repo = VaultRepository(s1_fresh)

                dummy_meta = EncryptedStreamMetadata(
                    plaintext_size_bytes=4,
                    ciphertext_size_bytes=24,
                    plaintext_sha256="a" * 64,
                    ciphertext_sha256="b" * 64,
                    chunk_size_bytes=65536,
                    chunk_count=1,
                    nonce_prefix=ctx.nonce_prefix,
                )
                with pytest.raises(ConflictError, match="retired or inactive"):
                    svc1_fresh._commit_upload(ctx=ctx, enc_meta=dummy_meta)
            finally:
                s1_fresh.close()

        # Parallel multi-thread retire vs upload stress test
        with sf() as s_prep:
            k2 = VaultService(kms=kms, storage=storage, session=s_prep).create_key(
                tenant_id="tenant-race",
                request=CreateVaultKeyRequest(key_alias="race-kek-2"),
            )

        def _do_upload() -> str:
            with sf() as s_w:
                try:
                    VaultService(kms=kms, storage=storage, session=s_w).upload_file(
                        tenant_id="tenant-race",
                        metadata=VaultFileUploadMetadata(
                            filename="concurrent.bin", key_alias="race-kek-2"
                        ),
                        plaintext_stream=[b"concurrent-data"],
                    )
                    return "uploaded"
                except (ConflictError, NotFoundError):
                    return "rejected"

        def _do_retire() -> str:
            with sf() as s_r:
                try:
                    VaultService(kms=kms, storage=storage, session=s_r).retire_key(
                        tenant_id="tenant-race", key_id=k2.key_id
                    )
                    return "retired"
                except ConflictError:
                    return "blocked"

        with ThreadPoolExecutor(max_workers=2) as pool:
            f_up = pool.submit(_do_upload)
            f_ret = pool.submit(_do_retire)
            res_up = f_up.result(timeout=10)
            res_ret = f_ret.result(timeout=10)

        with sf() as s_chk:
            svc_chk = VaultService(kms=kms, storage=storage, session=s_chk)
            keys_list, _ = svc_chk.list_keys(tenant_id="tenant-race")
            k2_final = next(k for k in keys_list if k.key_id == k2.key_id)
            if k2_final.status == KeyStatus.RETIRED:
                assert k2_final.dependent_version_count == 0
                assert res_up == "rejected"
            else:
                assert res_ret == "blocked"
                assert res_up == "uploaded"
                assert k2_final.dependent_version_count == 1
    finally:
        engine.dispose()


def test_validate_vault_filename_blocks_header_quotes_and_semicolons() -> None:
    for bad in ('bad"name.txt', "bad;name.txt"):
        with pytest.raises(ValidationError):
            VaultFileUploadMetadata(filename=bad)
