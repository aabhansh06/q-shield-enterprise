"""Unit, OpenAPI security, RBAC, and validation tests for Vault API v1."""

from __future__ import annotations

from collections.abc import Coroutine
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi import FastAPI, Request
from fastapi.routing import APIRoute
from pydantic import SecretStr, ValidationError
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.api.v1.router import api_v1_router
from app.api.v1.vault import download_vault_file, upload_vault_file
from app.api.v1.vault import router as vault_router
from app.core.auth import AuthenticatedPrincipal, get_current_principal
from app.core.errors import AuthorizationError, ValidationDomainError
from app.db.base import Base
from app.modules.vault import (
    CreateVaultKeyRequest,
    EnvMasterKeyBackend,
    LocalFilesystemVaultStorage,
    RotateVaultKeyRequest,
    VaultPolicyRequirement,
    VaultService,
)


def _route_for(method: str, path: str) -> APIRoute:
    full_path = f"/vault{path}" if not path.startswith("/vault") else path
    for route in vault_router.routes:
        if (
            isinstance(route, APIRoute)
            and route.path == full_path
            and route.methods is not None
            and method in route.methods
        ):
            return route
    raise AssertionError(f"Route {method} {full_path} not found")


def _principal(tenant_id: str, permissions: tuple[str, ...]) -> AuthenticatedPrincipal:
    return AuthenticatedPrincipal(
        subject="vault-user",
        tenant_id=tenant_id,
        roles=("vault_operator",),
        permissions=permissions,
        issuer="https://idp.qshield.internal/",
        token_id=str(uuid4()),
        issued_at=datetime.now(UTC),
        expires_at=datetime.now(UTC),
    )


def test_vault_routes_registered_with_openapi_security() -> None:
    app = FastAPI()
    app.include_router(api_v1_router, prefix="/api/v1")
    paths = app.openapi()["paths"]

    expected = [
        ("/api/v1/vault/capabilities", "get"),
        ("/api/v1/vault/keys", "post"),
        ("/api/v1/vault/keys", "get"),
        ("/api/v1/vault/keys/{key_alias}/rotate", "post"),
        ("/api/v1/vault/keys/{key_id}/retire", "post"),
        ("/api/v1/vault/files", "post"),
        ("/api/v1/vault/files", "get"),
        ("/api/v1/vault/files/{file_id}", "get"),
        ("/api/v1/vault/files/{file_id}/versions", "get"),
        ("/api/v1/vault/files/{file_id}/download", "get"),
        ("/api/v1/vault/files/{file_id}/verify", "post"),
        ("/api/v1/vault/files/{file_id}/rewrap", "post"),
        ("/api/v1/vault/files/{file_id}", "delete"),
        ("/api/v1/vault/files/cleanup-expired", "post"),
    ]
    for path, method in expected:
        assert path in paths, f"Missing OpenAPI path {path}"
        assert paths[path][method].get("security"), f"Missing security on {method.upper()} {path}"


@pytest.mark.parametrize(
    ("method", "path", "required_perm"),
    [
        ("GET", "/capabilities", "vault:file:read"),
        ("POST", "/keys", "vault:key:write"),
        ("GET", "/keys", "vault:key:read"),
        ("POST", "/keys/{key_alias}/rotate", "vault:key:write"),
        ("POST", "/keys/{key_id}/retire", "vault:key:write"),
        ("POST", "/files", "vault:file:write"),
        ("GET", "/files", "vault:file:read"),
        ("GET", "/files/{file_id}", "vault:file:read"),
        ("GET", "/files/{file_id}/versions", "vault:file:read"),
        ("GET", "/files/{file_id}/download", "vault:file:read"),
        ("POST", "/files/{file_id}/verify", "vault:file:read"),
        ("POST", "/files/{file_id}/rewrap", "vault:key:write"),
        ("DELETE", "/files/{file_id}", "vault:file:write"),
        ("POST", "/files/cleanup-expired", "vault:file:write"),
    ],
)
def test_vault_rbac_rejects_insufficient_permissions(
    method: str, path: str, required_perm: str
) -> None:
    route = _route_for(method, path)
    allowed = _principal("tenant-a", (required_perm,))
    denied = _principal("tenant-a", ("unrelated:scope",))
    matched = False
    for dep in route.dependant.dependencies:
        if dep.call is not None and any(
            sub.call is get_current_principal for sub in dep.dependencies
        ):
            matched = True
            assert dep.call(allowed) == allowed
            with pytest.raises(AuthorizationError):
                dep.call(denied)
    assert matched, f"Missing permission checker on {method} {path}"


def test_vault_request_schemas_forbid_tenant_override() -> None:
    with pytest.raises(ValidationError):
        CreateVaultKeyRequest.model_validate({"key_alias": "kek-1", "tenant_id": "tenant-victim"})
    with pytest.raises(ValidationError):
        RotateVaultKeyRequest.model_validate(
            {"rewrap_existing_versions": True, "tenant_id": "tenant-victim"}
        )


def _drive_coro_sync(coro: Coroutine[Any, Any, Any]) -> Any:
    next_val: Any = None
    while True:
        try:
            next_val = coro.send(next_val)
        except StopIteration as stop:
            return stop.value


def test_l1_and_h2_upload_vault_file_streams_without_list_buffering_and_verifies_download(
    tmp_path: Path,
) -> None:
    engine = create_engine("sqlite:///:memory:", future=True)

    @event.listens_for(engine, "connect")
    def _cfg(dbapi_conn: Any, _: Any) -> None:
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()
        dbapi_conn.create_function("btrim", 1, lambda s: s.strip() if isinstance(s, str) else s)
        dbapi_conn.create_function("char_length", 1, lambda s: len(s) if s is not None else 0)

    tables = [
        Base.metadata.tables[n]
        for n in (
            "vault_key_references",
            "vault_key_rotation_events",
            "vault_files",
            "vault_file_versions",
        )
    ]
    Base.metadata.create_all(engine, tables=tables)
    sf = sessionmaker(bind=engine, autoflush=False, autocommit=False, future=True)
    storage_root = tmp_path / "async_vault_blobs"
    service = VaultService(
        kms=EnvMasterKeyBackend(kek_secret=SecretStr("A" * 48)),
        storage=LocalFilesystemVaultStorage(root_dir=storage_root),
        max_file_bytes=200_000,
    )
    principal = _principal(
        "tenant-async", ("vault:key:write", "vault:file:write", "vault:file:read")
    )

    try:
        with sf() as db:
            service.create_key(
                tenant_id=principal.tenant_id,
                request=CreateVaultKeyRequest(key_alias="async-kek"),
                actor_id=principal.actor_id,
                session=db,
            )

            # Feed 3 chunks (> 64 KiB total) cleanly through Starlette Request.stream()
            parts = [b"HEAD-" + b"X" * 50_000, b"Y" * 60_000, b"Z" * 30_000]
            body_iter = iter(parts)

            async def _receive() -> dict[str, Any]:
                try:
                    chunk = next(body_iter)
                    return {"type": "http.request", "body": chunk, "more_body": True}
                except StopIteration:
                    return {"type": "http.request", "body": b"", "more_body": False}

            req = Request(
                {"type": "http", "method": "POST", "path": "/api/v1/vault/files", "headers": []},
                receive=_receive,
            )
            uploaded = _drive_coro_sync(
                upload_vault_file(
                    request=req,
                    filename="streamed-multi.bin",
                    content_type="application/octet-stream",
                    key_alias="async-kek",
                    policy_requirement=VaultPolicyRequirement.CLASSICAL_ALLOWED,
                    retention_days=None,
                    file_id=None,
                    request_id=None,
                    principal=principal,
                    db=db,
                    service=service,
                )
            )
            assert uploaded.active_version is not None
            assert uploaded.active_version.chunk_count == 3

            # Oversized stream aborts without creating any file or leftover staging blob
            oversize_iter = iter([b"B" * 120_000, b"B" * 120_000])

            async def _receive_big() -> dict[str, Any]:
                try:
                    return {"type": "http.request", "body": next(oversize_iter), "more_body": True}
                except StopIteration:
                    return {"type": "http.request", "body": b"", "more_body": False}

            req_big = Request(
                {"type": "http", "method": "POST", "path": "/api/v1/vault/files", "headers": []},
                receive=_receive_big,
            )
            with pytest.raises(ValidationDomainError, match="exceeds maximum allowed size"):
                _drive_coro_sync(
                    upload_vault_file(
                        request=req_big,
                        filename="too-big.bin",
                        content_type="application/octet-stream",
                        key_alias="async-kek",
                        policy_requirement=VaultPolicyRequirement.CLASSICAL_ALLOWED,
                        retention_days=None,
                        file_id=None,
                        request_id=None,
                        principal=principal,
                        db=db,
                        service=service,
                    )
                )
            assert len([p for p in storage_root.rglob("*.part") if p.is_file()]) == 0

            # Multi-chunk download succeeds; trailing corruption fails BEFORE StreamingResponse
            resp = download_vault_file(
                file_id=uploaded.file_id,
                version_number=None,
                principal=principal,
                db=db,
                service=service,
            )
            assert (
                resp.headers["X-Vault-Plaintext-SHA256"] == uploaded.active_version.plaintext_sha256
            )

            blob = next(p for p in storage_root.rglob("*.enc") if p.is_file())
            tampered = bytearray(blob.read_bytes())
            tampered[-3] ^= 0xFF
            blob.write_bytes(bytes(tampered))
            with pytest.raises(ValidationDomainError):
                download_vault_file(
                    file_id=uploaded.file_id,
                    version_number=None,
                    principal=principal,
                    db=db,
                    service=service,
                )
    finally:
        engine.dispose()
