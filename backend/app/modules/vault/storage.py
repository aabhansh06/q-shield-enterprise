"""Bounded ciphertext-only storage adapter with strict path-traversal protection."""

from __future__ import annotations

import os
import re
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from io import BufferedWriter
from pathlib import Path

from app.core.errors import ExternalServiceError, NotFoundError, ValidationDomainError

_SAFE_OBJECT_KEY_RE = re.compile(r"^[A-Za-z0-9._/-]{1,256}$")


class LocalFilesystemVaultStorage:
    """Writes strictly encrypted ciphertext blobs inside a dedicated root directory.

    Plaintext is never written to temporary or permanent files on disk.
    All paths are canonicalized against ``root_dir`` to block directory traversal.
    """

    def __init__(self, *, root_dir: str | Path | None) -> None:
        self._raw_root = root_dir

    def _require_root(self) -> Path:
        if self._raw_root is None or not str(self._raw_root).strip():
            raise ExternalServiceError(
                "Vault storage directory is not configured (QSHIELD_VAULT_STORAGE_DIR)."
            )
        root = Path(self._raw_root).resolve()
        root.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(root, 0o700)
        return root

    def _safe_resolve(self, relative_key: str) -> Path:
        if (
            not relative_key
            or ".." in relative_key
            or relative_key.startswith("/")
            or relative_key.startswith("\\")
            or not _SAFE_OBJECT_KEY_RE.fullmatch(relative_key)
        ):
            raise ValidationDomainError("Invalid vault storage object key.")
        root = self._require_root()
        target = (root / relative_key).resolve()
        if not target.is_relative_to(root):
            raise ValidationDomainError("Storage path escapes configured vault root boundary.")
        return target

    @contextmanager
    def open_staged_writer(self, *, staging_key: str) -> Iterator[BufferedWriter]:
        """Open a staging ciphertext writer that fsyncs on exit or unlinks on error."""
        staging_path = self._safe_resolve(staging_key)
        staging_path.parent.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(staging_path.parent, 0o700)
        try:
            with open(staging_path, "wb") as handle:
                yield handle
                handle.flush()
                os.fsync(handle.fileno())
            if os.name == "posix":
                os.chmod(staging_path, 0o600)
        except Exception:
            if staging_path.exists():
                staging_path.unlink(missing_ok=True)
            raise

    def write_staged_chunks(self, *, staging_key: str, chunks: Iterable[bytes]) -> int:
        total_written = 0
        with self.open_staged_writer(staging_key=staging_key) as handle:
            for chunk in chunks:
                if chunk:
                    handle.write(chunk)
                    total_written += len(chunk)
        return total_written

    def promote_staged(self, *, staging_key: str, final_key: str) -> None:
        staging_path = self._safe_resolve(staging_key)
        final_path = self._safe_resolve(final_key)
        if not staging_path.is_file():
            raise ValidationDomainError("Staged encrypted payload is missing.")
        final_path.parent.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(final_path.parent, 0o700)
        os.replace(staging_path, final_path)
        if os.name == "posix":
            os.chmod(final_path, 0o600)

    def abort_staged(self, *, staging_key: str) -> None:
        staging_path = self._safe_resolve(staging_key)
        if staging_path.exists():
            staging_path.unlink(missing_ok=True)

    def open_ciphertext_chunks(self, *, object_key: str, chunk_size: int) -> Iterator[bytes]:
        obj_path = self._safe_resolve(object_key)
        if not obj_path.is_file():
            raise NotFoundError("Encrypted vault object binary was not found.")

        def _reader() -> Iterator[bytes]:
            with open(obj_path, "rb") as handle:
                while True:
                    piece = handle.read(chunk_size)
                    if not piece:
                        break
                    yield piece

        return _reader()

    def delete_object(self, *, object_key: str) -> bool:
        obj_path = self._safe_resolve(object_key)
        if obj_path.is_file():
            obj_path.unlink()
            return True
        return False
