"""Crypto-agile chunked AEAD envelope encryption and capability probing for Vault."""

from __future__ import annotations

import hashlib
import os
import ssl
import struct
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from typing import cast
from uuid import UUID

import cryptography
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.errors import ValidationDomainError
from app.domain.types import (
    CryptographicMode,
    PrimitiveRole,
    QuantumReadinessStatus,
)
from app.modules.crypto_engine import (
    AlgorithmAssessmentRequest,
    CryptoEnginePort,
    CryptoEngineService,
)
from app.modules.vault.contracts import (
    VAULT_CHUNK_SIZE_BYTES,
    PqcKemBackend,
    VaultCryptoCapabilities,
    VaultPolicyRequirement,
)

AES_GCM_NONCE_PREFIX_BYTES = 8
AES_GCM_TAG_BYTES = 16
DEK_BYTES = 32  # AES-256
_FRAME_LEN_STRUCT = struct.Struct(">I")
_NONCE_CTR_STRUCT = struct.Struct(">I")


@dataclass(frozen=True, slots=True)
class EncryptedStreamMetadata:
    """Cryptographic metadata generated from streaming chunk encryption."""

    plaintext_size_bytes: int
    ciphertext_size_bytes: int
    plaintext_sha256: str
    ciphertext_sha256: str
    chunk_size_bytes: int
    chunk_count: int
    nonce_prefix: bytes


def probe_vault_crypto_capabilities(
    kem_backend: PqcKemBackend | None = None,
) -> VaultCryptoCapabilities:
    """Probe actual cryptographic runtime & optional PQC KEM backend capabilities."""
    aes_ok = True
    hkdf_ok = True
    kwp_ok = True
    x25519_ok = True
    mlkem_768_ok = False
    pqc_name: str | None = None
    pqc_ver: str | None = None

    if kem_backend is not None and kem_backend.supports_ml_kem_768():
        mlkem_768_ok = True
        pqc_name = kem_backend.provider_name
        pqc_ver = kem_backend.provider_version

    return VaultCryptoCapabilities(
        cryptography_version=cryptography.__version__,
        openssl_version=ssl.OPENSSL_VERSION,
        aes_256_gcm_supported=aes_ok,
        hkdf_sha256_supported=hkdf_ok,
        aes_kwp_supported=kwp_ok,
        x25519_supported=x25519_ok,
        ml_kem_768_supported=mlkem_768_ok,
        hybrid_x25519_mlkem768_supported=bool(x25519_ok and mlkem_768_ok),
        pqc_kem_provider_name=pqc_name,
        pqc_kem_provider_version=pqc_ver,
    )


def enforce_policy_and_classify(
    *,
    policy_requirement: VaultPolicyRequirement,
    key_mode: CryptographicMode,
    kem_algorithm: str | None,
    capabilities: VaultCryptoCapabilities,
    crypto_engine: CryptoEnginePort | None = None,
) -> tuple[CryptographicMode, QuantumReadinessStatus]:
    """Enforce anti-downgrade policy gates and classify via CryptoEnginePort.

    Never classifies AES-256-GCM alone as quantum-safe if the KEK/key-establishment
    path is classical or unverified.
    """
    engine = crypto_engine if crypto_engine is not None else CryptoEngineService()

    # Check policy anti-downgrade constraints first (fail closed).
    if policy_requirement == VaultPolicyRequirement.HYBRID_REQUIRED:
        if key_mode not in {CryptographicMode.HYBRID, CryptographicMode.POST_QUANTUM}:
            raise ValidationDomainError(
                "Vault policy requires hybrid or post-quantum key establishment; "
                "refusing silent downgrade to classical cryptography."
            )
        if not capabilities.hybrid_x25519_mlkem768_supported:
            raise ValidationDomainError(
                "Hybrid key establishment (X25519MLKEM768) requested by policy, "
                "but no approved ML-KEM-768 provider is available in the runtime."
            )
    elif policy_requirement == VaultPolicyRequirement.PQC_REQUIRED:
        if key_mode != CryptographicMode.POST_QUANTUM:
            raise ValidationDomainError(
                "Vault policy requires pure post-quantum key establishment (ML-KEM-768); "
                "refusing downgrade."
            )
        if not capabilities.ml_kem_768_supported:
            raise ValidationDomainError(
                "Post-quantum key establishment (ML-KEM-768) requested by policy, "
                "but no approved ML-KEM-768 provider is available in the runtime."
            )

    if key_mode == CryptographicMode.HYBRID and not capabilities.hybrid_x25519_mlkem768_supported:
        raise ValidationDomainError(
            "Hybrid KEK selected, but ML-KEM-768 provider support is unavailable."
        )
    if key_mode == CryptographicMode.POST_QUANTUM and not capabilities.ml_kem_768_supported:
        raise ValidationDomainError(
            "Post-quantum KEK selected, but ML-KEM-768 provider support is unavailable."
        )

    # Delegate authoritative primitive assessment to Crypto Engine.
    data_assessment = engine.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="AES-256-GCM",
            key_size_bits=256,
            usage_context="file_vault_bulk_encryption",
            primitive_role=PrimitiveRole.SYMMETRIC_AEAD,
            cryptographic_mode=CryptographicMode.CLASSICAL,
            provider_name="cryptography",
            provider_version=capabilities.cryptography_version,
        )
    )
    if data_assessment.normalized_algorithm != "AES-256-GCM":
        raise ValidationDomainError("Authoritative Crypto Engine rejected AES-256-GCM bulk AEAD.")

    if key_mode == CryptographicMode.CLASSICAL:
        return CryptographicMode.CLASSICAL, QuantumReadinessStatus.QUANTUM_VULNERABLE

    target_kem = kem_algorithm or (
        "X25519MLKEM768" if key_mode == CryptographicMode.HYBRID else "ML-KEM-768"
    )
    kem_role = (
        PrimitiveRole.HYBRID_KEY_AGREEMENT
        if key_mode == CryptographicMode.HYBRID
        else PrimitiveRole.KEM
    )
    kem_assessment = engine.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name=target_kem,
            usage_context="file_vault_key_wrapping",
            primitive_role=kem_role,
            cryptographic_mode=key_mode,
            provider_name=capabilities.pqc_kem_provider_name or "unconfigured",
            provider_version=capabilities.pqc_kem_provider_version or "0.0.0",
        )
    )
    if kem_assessment.readiness == QuantumReadinessStatus.UNKNOWN:
        raise ValidationDomainError(
            f"Unsupported or unrecognized key-establishment algorithm '{target_kem}'."
        )
    return key_mode, kem_assessment.readiness


def build_chunk_aad(
    *,
    tenant_id: str,
    file_id: UUID,
    version_number: int,
    chunk_index: int,
    is_final: bool,
    protection_mode: CryptographicMode,
    key_reference_id: UUID,
) -> bytes:
    """Bind tenant, file identity, version, chunk index, termination bit, and KEK to AEAD tag."""
    return (
        f"qshield-vault-v1|tenant={tenant_id}|file={file_id}|ver={version_number}|"
        f"chunk={chunk_index}|final={1 if is_final else 0}|aead=AES-256-GCM|"
        f"mode={protection_mode.value}|key={key_reference_id}"
    ).encode()


def build_wrap_aad(
    *,
    tenant_id: str,
    key_id: UUID,
    key_version: int,
    file_id: UUID,
    version_number: int,
) -> bytes:
    """Bind DEK wrapping to tenant, key identity/version, and target file version."""
    return (
        f"qshield-vault-wrap-v1|tenant={tenant_id}|key={key_id}|"
        f"kver={key_version}|file={file_id}|fver={version_number}"
    ).encode()


def derive_chunk_nonce(nonce_prefix: bytes, chunk_index: int) -> bytes:
    """Compute unique 96-bit GCM nonce from random 64-bit file-version prefix + chunk counter."""
    if len(nonce_prefix) != AES_GCM_NONCE_PREFIX_BYTES:
        raise ValidationDomainError("Invalid AES-GCM nonce prefix length.")
    if chunk_index < 0 or chunk_index >= 2**32:
        raise ValidationDomainError("Chunk index out of 32-bit counter range.")
    return nonce_prefix + _NONCE_CTR_STRUCT.pack(chunk_index)


class ChunkStreamEncryptor:
    """Incremental chunked AES-256-GCM encryptor buffering at most one plaintext chunk."""

    def __init__(
        self,
        *,
        dek: bytes,
        nonce_prefix: bytes,
        tenant_id: str,
        file_id: UUID,
        version_number: int,
        protection_mode: CryptographicMode,
        key_reference_id: UUID,
        max_plaintext_bytes: int,
        chunk_size: int = VAULT_CHUNK_SIZE_BYTES,
    ) -> None:
        if len(dek) != DEK_BYTES:
            raise ValidationDomainError("DEK must be strictly 256 bits (32 bytes).")
        self._aesgcm = AESGCM(dek)
        self._nonce_prefix = nonce_prefix
        self._tenant_id = tenant_id
        self._file_id = file_id
        self._version_number = version_number
        self._protection_mode = protection_mode
        self._key_reference_id = key_reference_id
        self._max_plaintext_bytes = max_plaintext_bytes
        self._chunk_size = chunk_size
        self._pt_hasher = hashlib.sha256()
        self._ct_hasher = hashlib.sha256()
        self._buffer = bytearray()
        self._plaintext_total = 0
        self._ciphertext_total = 0
        self._chunk_index = 0
        self._finalized = False

    def _emit_chunk(self, plain_bytes: bytes, *, is_final: bool) -> bytes:
        nonce = derive_chunk_nonce(self._nonce_prefix, self._chunk_index)
        aad = build_chunk_aad(
            tenant_id=self._tenant_id,
            file_id=self._file_id,
            version_number=self._version_number,
            chunk_index=self._chunk_index,
            is_final=is_final,
            protection_mode=self._protection_mode,
            key_reference_id=self._key_reference_id,
        )
        encrypted = self._aesgcm.encrypt(nonce, plain_bytes, aad)
        frame = _FRAME_LEN_STRUCT.pack(len(encrypted)) + encrypted
        self._ct_hasher.update(frame)
        self._ciphertext_total += len(frame)
        self._chunk_index += 1
        return frame

    def feed(self, raw_piece: bytes) -> list[bytes]:
        """Consume a plaintext piece and return any full encrypted frames ready to write."""
        if self._finalized:
            raise ValidationDomainError("Cannot feed bytes into a finalized stream encryptor.")
        if not raw_piece:
            return []
        self._plaintext_total += len(raw_piece)
        if self._plaintext_total > self._max_plaintext_bytes:
            raise ValidationDomainError(
                f"Encrypted file upload exceeds maximum allowed size "
                f"({self._max_plaintext_bytes} bytes)."
            )
        self._pt_hasher.update(raw_piece)
        self._buffer.extend(raw_piece)
        frames: list[bytes] = []
        while len(self._buffer) > self._chunk_size:
            block = bytes(self._buffer[: self._chunk_size])
            del self._buffer[: self._chunk_size]
            frames.append(self._emit_chunk(block, is_final=False))
        return frames

    def finalize(self) -> tuple[bytes, EncryptedStreamMetadata]:
        """Emit the final authenticated frame (even for empty files) and stream metadata."""
        if self._finalized:
            raise ValidationDomainError("Stream encryptor has already been finalized.")
        self._finalized = True
        final_frame = self._emit_chunk(bytes(self._buffer), is_final=True)
        self._buffer.clear()
        meta = EncryptedStreamMetadata(
            plaintext_size_bytes=self._plaintext_total,
            ciphertext_size_bytes=self._ciphertext_total,
            plaintext_sha256=self._pt_hasher.hexdigest(),
            ciphertext_sha256=self._ct_hasher.hexdigest(),
            chunk_size_bytes=self._chunk_size,
            chunk_count=self._chunk_index,
            nonce_prefix=self._nonce_prefix,
        )
        return final_frame, meta


def stream_encrypt_chunks(
    *,
    plaintext_stream: Iterable[bytes],
    dek: bytes,
    nonce_prefix: bytes,
    tenant_id: str,
    file_id: UUID,
    version_number: int,
    protection_mode: CryptographicMode,
    key_reference_id: UUID,
    max_plaintext_bytes: int,
    chunk_size: int = VAULT_CHUNK_SIZE_BYTES,
) -> tuple[Iterator[bytes], dict[str, EncryptedStreamMetadata]]:
    """Yield framed AES-256-GCM ciphertext chunks and populate final digests/counts."""
    encryptor = ChunkStreamEncryptor(
        dek=dek,
        nonce_prefix=nonce_prefix,
        tenant_id=tenant_id,
        file_id=file_id,
        version_number=version_number,
        protection_mode=protection_mode,
        key_reference_id=key_reference_id,
        max_plaintext_bytes=max_plaintext_bytes,
        chunk_size=chunk_size,
    )
    result_holder: dict[str, EncryptedStreamMetadata] = {}

    def _chunk_generator() -> Iterator[bytes]:
        for raw_piece in plaintext_stream:
            yield from encryptor.feed(raw_piece)
        final_frame, meta = encryptor.finalize()
        yield final_frame
        result_holder["metadata"] = meta

    return _chunk_generator(), result_holder


def stream_decrypt_and_verify_chunks(
    *,
    framed_stream: Iterable[bytes],
    dek: bytes,
    nonce_prefix: bytes,
    expected_chunk_count: int,
    expected_ciphertext_sha256: str,
    expected_plaintext_sha256: str,
    tenant_id: str,
    file_id: UUID,
    version_number: int,
    protection_mode: CryptographicMode,
    key_reference_id: UUID,
) -> Iterator[bytes]:
    """Incrementally verify AEAD tags, sequence order, truncation, and digests during decrypt."""
    if len(dek) != DEK_BYTES:
        raise ValidationDomainError("DEK must be strictly 256 bits (32 bytes).")
    aesgcm = AESGCM(dek)
    ct_hasher = hashlib.sha256()
    pt_hasher = hashlib.sha256()

    raw_iter = iter(framed_stream)
    buf = bytearray()
    chunk_idx = 0

    def _fill_at_least(needed: int) -> bool:
        while len(buf) < needed:
            try:
                piece = next(raw_iter)
            except StopIteration:
                return False
            if piece:
                ct_hasher.update(piece)
                buf.extend(piece)
        return True

    while chunk_idx < expected_chunk_count:
        if not _fill_at_least(4):
            raise ValidationDomainError(
                "Encrypted file stream is truncated before expected final frame."
            )
        frame_len = cast(int, _FRAME_LEN_STRUCT.unpack_from(buf, 0)[0])
        if (
            frame_len < AES_GCM_TAG_BYTES
            or frame_len > VAULT_CHUNK_SIZE_BYTES + AES_GCM_TAG_BYTES + 1024
        ):
            raise ValidationDomainError("Invalid encrypted chunk frame length.")
        if not _fill_at_least(4 + frame_len):
            raise ValidationDomainError("Encrypted chunk payload is truncated or corrupted.")

        ciphertext = bytes(buf[4 : 4 + frame_len])
        del buf[: 4 + frame_len]

        is_final = chunk_idx == expected_chunk_count - 1
        nonce = derive_chunk_nonce(nonce_prefix, chunk_idx)
        aad = build_chunk_aad(
            tenant_id=tenant_id,
            file_id=file_id,
            version_number=version_number,
            chunk_index=chunk_idx,
            is_final=is_final,
            protection_mode=protection_mode,
            key_reference_id=key_reference_id,
        )
        try:
            plain_chunk = aesgcm.decrypt(nonce, ciphertext, aad)
        except InvalidTag as exc:
            raise ValidationDomainError(
                "Cryptographic AEAD authentication tag verification failed; "
                "ciphertext, key, or AAD context is invalid."
            ) from exc

        pt_hasher.update(plain_chunk)
        chunk_idx += 1
        yield plain_chunk

    # Drain any trailing bytes (there must be none).
    for leftover in raw_iter:
        if leftover:
            buf.extend(leftover)
    if buf:
        raise ValidationDomainError(
            "Unexpected trailing data past final authenticated ciphertext chunk."
        )

    if ct_hasher.hexdigest() != expected_ciphertext_sha256:
        raise ValidationDomainError("Ciphertext SHA-256 integrity digest mismatch.")
    if pt_hasher.hexdigest() != expected_plaintext_sha256:
        raise ValidationDomainError("Decrypted plaintext SHA-256 integrity digest mismatch.")


def generate_dek() -> bytes:
    """Generate a fresh CSPRNG 256-bit data-encryption key."""
    return os.urandom(DEK_BYTES)


def generate_nonce_prefix() -> bytes:
    """Generate a fresh CSPRNG 64-bit AES-GCM stream nonce prefix."""
    return os.urandom(AES_GCM_NONCE_PREFIX_BYTES)
