#!/usr/bin/env python3
"""Deterministic SHA-256 backup manifest writer and verifier for Q-Shield Enterprise."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def sha256_file(path: Path) -> str:
    """Compute streaming SHA-256 hex digest of a backup artifact."""
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def create_backup_manifest(
    *,
    db_dump_path: Path,
    vault_archive_path: Path,
    manifest_path: Path,
    environment: str = "production",
    alembic_revision: str = "unknown",
) -> dict[str, Any]:
    """Create and write a SHA-256 checksum manifest binding PG dump & Vault ciphertext."""
    if not db_dump_path.is_file():
        raise FileNotFoundError(f"Database dump not found: {db_dump_path}")
    if not vault_archive_path.is_file():
        raise FileNotFoundError(f"Vault archive not found: {vault_archive_path}")

    payload: dict[str, Any] = {
        "schema_version": 1,
        "generated_at": datetime.now(UTC).isoformat(),
        "environment": environment,
        "alembic_revision": alembic_revision,
        "artifacts": {
            "database_dump": {
                "filename": db_dump_path.name,
                "size_bytes": db_dump_path.stat().st_size,
                "sha256": sha256_file(db_dump_path),
            },
            "vault_ciphertext_archive": {
                "filename": vault_archive_path.name,
                "size_bytes": vault_archive_path.stat().st_size,
                "sha256": sha256_file(vault_archive_path),
            },
        },
    }
    manifest_path.write_text(
        json.dumps(payload, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return payload


def verify_backup_manifest(*, backup_dir: Path, manifest_path: Path) -> dict[str, Any]:
    """Verify database dump and vault archive sizes and SHA-256 digests against manifest."""
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Manifest file not found: {manifest_path}")
    raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    if raw.get("schema_version") != 1 or not isinstance(raw.get("artifacts"), dict):
        raise ValueError("Unsupported or malformed backup manifest schema.")

    for key in ("database_dump", "vault_ciphertext_archive"):
        entry = raw["artifacts"].get(key)
        if not isinstance(entry, dict):
            raise ValueError(f"Manifest missing artifact entry '{key}'.")
        filename = str(entry["filename"])
        # Prevent path traversal from tampered manifest filenames
        if "/" in filename or "\\" in filename or ".." in filename:
            raise ValueError(f"Unsafe artifact filename in manifest: {filename}")
        artifact_path = (backup_dir / filename).resolve()
        if artifact_path.parent != backup_dir.resolve():
            raise ValueError(f"Artifact path escapes backup directory: {filename}")
        if not artifact_path.is_file():
            raise FileNotFoundError(f"Missing backup artifact listed in manifest: {filename}")
        actual_size = artifact_path.stat().st_size
        actual_sha = sha256_file(artifact_path)
        if actual_size != entry["size_bytes"] or actual_sha != entry["sha256"]:
            raise ValueError(
                f"Checksum or size mismatch for '{filename}' "
                f"(expected {entry['sha256']}, got {actual_sha})."
            )
    return dict(raw)


def _main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Q-Shield backup manifest helper")
    sub = parser.add_subparsers(dest="cmd", required=True)

    create_p = sub.add_parser("create")
    create_p.add_argument("--db-dump", required=True, type=Path)
    create_p.add_argument("--vault-archive", required=True, type=Path)
    create_p.add_argument("--manifest", required=True, type=Path)
    create_p.add_argument("--environment", default="production")
    create_p.add_argument("--alembic-revision", default="unknown")

    verify_p = sub.add_parser("verify")
    verify_p.add_argument("--backup-dir", required=True, type=Path)
    verify_p.add_argument("--manifest", required=True, type=Path)

    args = parser.parse_args(argv)
    if args.cmd == "create":
        create_backup_manifest(
            db_dump_path=args.db_dump,
            vault_archive_path=args.vault_archive,
            manifest_path=args.manifest,
            environment=args.environment,
            alembic_revision=args.alembic_revision,
        )
        return 0
    verify_backup_manifest(backup_dir=args.backup_dir, manifest_path=args.manifest)
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
