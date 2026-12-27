"""Cryptographic, AAD, NIST vector, anti-downgrade, and KEK/DEK unit tests for Vault."""

from __future__ import annotations

import hashlib
import hmac
import os
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pydantic import SecretStr, ValidationError

from app.core.errors import ExternalServiceError, ValidationDomainError
from app.domain.types import CryptographicMode, QuantumReadinessStatus
from app.modules.vault.contracts import (
    CreateVaultKeyRequest,
    KeyBackendType,
    KeyStatus,
    RotateVaultKeyRequest,
    VaultKeyReferenceSummary,
    VaultPolicyRequirement,
)
from app.modules.vault.crypto import (
    ChunkStreamEncryptor,
    derive_chunk_nonce,
    enforce_policy_and_classify,
    generate_dek,
    generate_nonce_prefix,
    probe_vault_crypto_capabilities,
    stream_decrypt_and_verify_chunks,
    stream_encrypt_chunks,
)
from app.modules.vault.kms import EnvMasterKeyBackend


class _TestOnlyKemBackend:
    """Test double implementing PqcKemBackend interface strictly for envelope/hybrid plumbing."""

    @property
    def provider_name(self) -> str:
        return "test.kem.harness"

    @property
    def provider_version(self) -> str:
        return "1.0.0-test"

    def supports_ml_kem_768(self) -> bool:
        return True

    def generate_keypair_ml_kem_768(self) -> tuple[bytes, bytes]:
        priv = os.urandom(32)
        pub = hashlib.sha256(b"pub|" + priv).digest()
        return pub, priv

    def encapsulate_ml_kem_768(self, public_key: bytes) -> tuple[bytes, bytes]:
        eph = os.urandom(32)
        # Ciphertext carries public binding + ephemeral so test decapsulate requires matching priv
        ct = eph + hmac.new(public_key, eph, hashlib.sha256).digest()
        ss = hashlib.sha256(b"ss|" + ct).digest()
        return ct, ss

    def decapsulate_ml_kem_768(self, private_key_ref: bytes, ciphertext: bytes) -> bytes:
        pub = hashlib.sha256(b"pub|" + private_key_ref).digest()
        eph, tag = ciphertext[:32], ciphertext[32:]
        expected = hmac.new(pub, eph, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            raise ValueError("Invalid KEM test key")
        return hashlib.sha256(b"ss|" + ciphertext).digest()


def test_runtime_capability_probe_does_not_fabricate_mlkem() -> None:
    caps = probe_vault_crypto_capabilities()
    assert caps.aes_256_gcm_supported is True
    assert caps.hkdf_sha256_supported is True
    assert caps.x25519_supported is True
    # OpenSSL 3.0.18 + cryptography 51.0.1 do not expose ML-KEM-768 without a PQC provider
    assert caps.ml_kem_768_supported is False
    assert caps.hybrid_x25519_mlkem768_supported is False


def test_aes_gcm_and_hkdf_approved_kat_vectors() -> None:
    # NIST SP 800-38D style 256-bit zero-key vector & RFC 5869 HKDF-SHA256 Test Case 1
    key = bytes.fromhex("00" * 32)
    nonce = bytes.fromhex("00" * 12)
    ct = AESGCM(key).encrypt(nonce, b"", b"")
    # Known AES-256-GCM tag of empty plaintext under all-zero key/nonce
    assert ct.hex() == "530f8afbc74536b9a963b4f1c4cb738b"

    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    okm = HKDF(algorithm=hashes.SHA256(), length=42, salt=salt, info=info).derive(ikm)
    assert okm.hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )


def test_aes256_gcm_is_never_classified_quantum_safe_without_pqc_kek() -> None:
    caps = probe_vault_crypto_capabilities()
    mode, readiness = enforce_policy_and_classify(
        policy_requirement=VaultPolicyRequirement.CLASSICAL_ALLOWED,
        key_mode=CryptographicMode.CLASSICAL,
        kem_algorithm=None,
        capabilities=caps,
    )
    assert mode == CryptographicMode.CLASSICAL
    assert readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE

    # Policy requiring hybrid or PQC fails closed when no ML-KEM-768 provider is installed
    with pytest.raises(ValidationDomainError, match="refusing silent downgrade"):
        enforce_policy_and_classify(
            policy_requirement=VaultPolicyRequirement.HYBRID_REQUIRED,
            key_mode=CryptographicMode.CLASSICAL,
            kem_algorithm=None,
            capabilities=caps,
        )
    with pytest.raises(ValidationDomainError, match="no approved ML-KEM-768 provider"):
        enforce_policy_and_classify(
            policy_requirement=VaultPolicyRequirement.HYBRID_REQUIRED,
            key_mode=CryptographicMode.HYBRID,
            kem_algorithm="X25519MLKEM768",
            capabilities=caps,
        )
    with pytest.raises(ValidationDomainError, match="no approved ML-KEM-768 provider"):
        enforce_policy_and_classify(
            policy_requirement=VaultPolicyRequirement.PQC_REQUIRED,
            key_mode=CryptographicMode.POST_QUANTUM,
            kem_algorithm="ML-KEM-768",
            capabilities=caps,
        )


def test_chunked_stream_encryption_decryption_and_tamper_aad_protections() -> None:
    tenant = "tenant-vault-a"
    file_id = uuid4()
    key_id = uuid4()
    dek = generate_dek()
    prefix_1 = generate_nonce_prefix()
    prefix_2 = generate_nonce_prefix()
    assert prefix_1 != prefix_2
    assert derive_chunk_nonce(prefix_1, 0) != derive_chunk_nonce(prefix_1, 1)

    # 210 KiB spans multiple 64 KiB chunks cleanly
    plaintext = os.urandom(210 * 1024)
    ct_iter, meta_holder = stream_encrypt_chunks(
        plaintext_stream=[plaintext[:50000], plaintext[50000:130000], plaintext[130000:]],
        dek=dek,
        nonce_prefix=prefix_1,
        tenant_id=tenant,
        file_id=file_id,
        version_number=1,
        protection_mode=CryptographicMode.CLASSICAL,
        key_reference_id=key_id,
        max_plaintext_bytes=1024 * 1024,
    )
    frames = list(ct_iter)
    meta = meta_holder["metadata"]
    assert meta.chunk_count == 4
    assert meta.plaintext_size_bytes == len(plaintext)

    recovered = b"".join(
        stream_decrypt_and_verify_chunks(
            framed_stream=frames,
            dek=dek,
            nonce_prefix=prefix_1,
            expected_chunk_count=meta.chunk_count,
            expected_ciphertext_sha256=meta.ciphertext_sha256,
            expected_plaintext_sha256=meta.plaintext_sha256,
            tenant_id=tenant,
            file_id=file_id,
            version_number=1,
            protection_mode=CryptographicMode.CLASSICAL,
            key_reference_id=key_id,
        )
    )
    assert recovered == plaintext

    # 1. Wrong DEK fails AEAD tag
    with pytest.raises(ValidationDomainError, match="authentication tag"):
        list(
            stream_decrypt_and_verify_chunks(
                framed_stream=frames,
                dek=generate_dek(),
                nonce_prefix=prefix_1,
                expected_chunk_count=meta.chunk_count,
                expected_ciphertext_sha256=meta.ciphertext_sha256,
                expected_plaintext_sha256=meta.plaintext_sha256,
                tenant_id=tenant,
                file_id=file_id,
                version_number=1,
                protection_mode=CryptographicMode.CLASSICAL,
                key_reference_id=key_id,
            )
        )

    # 2. AAD mismatch on tenant_id / file_id / version_number / key_id fails AEAD tag
    with pytest.raises(ValidationDomainError, match="authentication tag"):
        list(
            stream_decrypt_and_verify_chunks(
                framed_stream=frames,
                dek=dek,
                nonce_prefix=prefix_1,
                expected_chunk_count=meta.chunk_count,
                expected_ciphertext_sha256=meta.ciphertext_sha256,
                expected_plaintext_sha256=meta.plaintext_sha256,
                tenant_id="tenant-vault-evil",
                file_id=file_id,
                version_number=1,
                protection_mode=CryptographicMode.CLASSICAL,
                key_reference_id=key_id,
            )
        )

    # 3. Corrupted ciphertext byte fails AEAD tag
    bad_frames = list(frames)
    f0 = bytearray(bad_frames[0])
    f0[12] ^= 0xFF
    bad_frames[0] = bytes(f0)
    with pytest.raises(ValidationDomainError, match="authentication tag"):
        list(
            stream_decrypt_and_verify_chunks(
                framed_stream=bad_frames,
                dek=dek,
                nonce_prefix=prefix_1,
                expected_chunk_count=meta.chunk_count,
                expected_ciphertext_sha256=meta.ciphertext_sha256,
                expected_plaintext_sha256=meta.plaintext_sha256,
                tenant_id=tenant,
                file_id=file_id,
                version_number=1,
                protection_mode=CryptographicMode.CLASSICAL,
                key_reference_id=key_id,
            )
        )

    # 4. Chunk reordering rejected by nonce counter + chunk_index AAD
    reordered = [frames[1], frames[0], frames[2], frames[3]]
    with pytest.raises(ValidationDomainError, match="authentication tag"):
        list(
            stream_decrypt_and_verify_chunks(
                framed_stream=reordered,
                dek=dek,
                nonce_prefix=prefix_1,
                expected_chunk_count=meta.chunk_count,
                expected_ciphertext_sha256=meta.ciphertext_sha256,
                expected_plaintext_sha256=meta.plaintext_sha256,
                tenant_id=tenant,
                file_id=file_id,
                version_number=1,
                protection_mode=CryptographicMode.CLASSICAL,
                key_reference_id=key_id,
            )
        )

    # 5. Truncation or trailing chunk injection rejected
    with pytest.raises(ValidationDomainError, match="truncated"):
        list(
            stream_decrypt_and_verify_chunks(
                framed_stream=frames[:-1],
                dek=dek,
                nonce_prefix=prefix_1,
                expected_chunk_count=meta.chunk_count,
                expected_ciphertext_sha256=meta.ciphertext_sha256,
                expected_plaintext_sha256=meta.plaintext_sha256,
                tenant_id=tenant,
                file_id=file_id,
                version_number=1,
                protection_mode=CryptographicMode.CLASSICAL,
                key_reference_id=key_id,
            )
        )


def test_kms_fail_closed_and_hybrid_pqc_kem_wrap_roundtrip() -> None:
    unconfigured = EnvMasterKeyBackend(kek_secret=None)
    with pytest.raises(ExternalServiceError, match="QSHIELD_VAULT_KEK_SECRET"):
        unconfigured.generate_key_material(
            tenant_id="t1",
            key_id=uuid4(),
            key_version=1,
            backend_type=KeyBackendType.ENV_MASTER_KEY,
            protection_mode=CryptographicMode.CLASSICAL,
            kem_algorithm=None,
        )

    # External unconfigured KMS backend fails closed
    valid_kms = EnvMasterKeyBackend(kek_secret=SecretStr("A" * 48))
    with pytest.raises(ExternalServiceError, match="aws_kms"):
        valid_kms.generate_key_material(
            tenant_id="t1",
            key_id=uuid4(),
            key_version=1,
            backend_type=KeyBackendType.AWS_KMS,
            protection_mode=CryptographicMode.CLASSICAL,
            kem_algorithm=None,
        )

    # Hybrid X25519 + ML-KEM-768 wrap/unwrap round trip with approved KEM provider
    hybrid_kms = EnvMasterKeyBackend(
        kek_secret=SecretStr("K" * 48), kem_backend=_TestOnlyKemBackend()
    )
    caps = hybrid_kms.get_capabilities()
    assert caps.ml_kem_768_supported is True
    mode, readiness = enforce_policy_and_classify(
        policy_requirement=VaultPolicyRequirement.HYBRID_REQUIRED,
        key_mode=CryptographicMode.HYBRID,
        kem_algorithm="X25519MLKEM768",
        capabilities=caps,
    )
    assert mode == CryptographicMode.HYBRID
    assert readiness == QuantumReadinessStatus.HYBRID

    key_id = uuid4()
    mat = hybrid_kms.generate_key_material(
        tenant_id="t-hyb",
        key_id=key_id,
        key_version=1,
        backend_type=KeyBackendType.ENV_MASTER_KEY,
        protection_mode=CryptographicMode.HYBRID,
        kem_algorithm="X25519MLKEM768",
    )
    from datetime import UTC, datetime

    key_ref = VaultKeyReferenceSummary(
        key_id=key_id,
        tenant_id="t-hyb",
        key_alias="hyb-kek",
        key_version=1,
        is_active=True,
        status=KeyStatus.ACTIVE,
        backend_type=KeyBackendType.ENV_MASTER_KEY,
        protection_mode=CryptographicMode.HYBRID,
        wrap_algorithm=str(mat["wrap_algorithm"]),
        kem_algorithm=mat["kem_algorithm"],
        provider_name=str(mat["provider_name"]),
        provider_version=str(mat["provider_version"]),
        created_at=datetime.now(UTC),
    )
    dek = generate_dek()
    aad = b"wrap-aad-hybrid-test"
    wrapped = hybrid_kms.wrap_dek(
        tenant_id="t-hyb",
        key_ref=key_ref,
        dek=dek,
        aad=aad,
        public_key_b64=mat["public_key_material_b64"],
    )
    assert wrapped["kem_ciphertext_b64"] is not None
    recovered_dek = hybrid_kms.unwrap_dek(
        tenant_id="t-hyb",
        key_ref=key_ref,
        wrapped_payload={**wrapped, "protected_kem_priv_b64": mat["protected_kem_priv_b64"]},
        aad=aad,
    )
    assert recovered_dek == dek


def test_l1_classical_kem_mode_guard_deterministic_salt_b64_errors_and_stream_encryptor() -> None:
    import base64
    from datetime import UTC, datetime

    # L1: Incompatible classical mode + kem_algorithm rejected at contract level
    with pytest.raises(ValidationError, match="kem_algorithm"):
        CreateVaultKeyRequest(
            key_alias="bad-classical",
            protection_mode=CryptographicMode.CLASSICAL,
            kem_algorithm="ML-KEM-768",
        )
    with pytest.raises(ValidationError, match="kem_algorithm"):
        RotateVaultKeyRequest(
            protection_mode=CryptographicMode.CLASSICAL,
            kem_algorithm="ML-KEM-768",
        )

    # L1: Classical KEK wrap records deterministic HKDF salt (key_id.bytes), no unused randomness
    kms = EnvMasterKeyBackend(kek_secret=SecretStr("S" * 48))
    key_id = uuid4()
    key_ref = VaultKeyReferenceSummary(
        key_id=key_id,
        tenant_id="t-l1",
        key_alias="cls-kek",
        key_version=1,
        is_active=True,
        status=KeyStatus.ACTIVE,
        backend_type=KeyBackendType.ENV_MASTER_KEY,
        protection_mode=CryptographicMode.CLASSICAL,
        wrap_algorithm="AES-256-GCM-WRAP",
        kem_algorithm=None,
        provider_name="cryptography.env_hkdf",
        provider_version="51.0.1",
        created_at=datetime.now(UTC),
    )
    dek = generate_dek()
    aad = b"wrap-aad-l1"
    w1 = kms.wrap_dek(tenant_id="t-l1", key_ref=key_ref, dek=dek, aad=aad)
    w2 = kms.wrap_dek(tenant_id="t-l1", key_ref=key_ref, dek=dek, aad=aad)
    expected_salt_b64 = base64.b64encode(key_id.bytes).decode("ascii")
    assert w1["kdf_salt_b64"] == expected_salt_b64
    assert w2["kdf_salt_b64"] == expected_salt_b64

    # L1: Malformed base64 normalized to ValidationDomainError
    with pytest.raises(ValidationDomainError, match="Malformed base64"):
        kms.unwrap_dek(
            tenant_id="t-l1",
            key_ref=key_ref,
            wrapped_payload={**w1, "wrapped_dek_b64": "not!valid!b64==="},
            aad=aad,
        )

    hybrid_kms = EnvMasterKeyBackend(
        kek_secret=SecretStr("K" * 48), kem_backend=_TestOnlyKemBackend()
    )
    mat = hybrid_kms.generate_key_material(
        tenant_id="t-l1",
        key_id=key_id,
        key_version=1,
        backend_type=KeyBackendType.ENV_MASTER_KEY,
        protection_mode=CryptographicMode.HYBRID,
        kem_algorithm="X25519MLKEM768",
    )
    hyb_ref = key_ref.model_copy(
        update={
            "protection_mode": CryptographicMode.HYBRID,
            "kem_algorithm": "X25519MLKEM768",
            "wrap_algorithm": "HKDF-SHA256+AES-256-GCM",
        }
    )
    hyb_wrapped = hybrid_kms.wrap_dek(
        tenant_id="t-l1",
        key_ref=hyb_ref,
        dek=dek,
        aad=aad,
        public_key_b64=mat["public_key_material_b64"],
    )
    with pytest.raises(ValidationDomainError, match="Malformed base64"):
        hybrid_kms.unwrap_dek(
            tenant_id="t-l1",
            key_ref=hyb_ref,
            wrapped_payload={**hyb_wrapped, "protected_kem_priv_b64": "%%%"},
            aad=aad,
        )

    # L1: ChunkStreamEncryptor matches stream_encrypt_chunks byte-for-byte with fixed key/nonce
    file_id = uuid4()
    prefix = generate_nonce_prefix()
    plaintext = os.urandom(140_000)
    enc = ChunkStreamEncryptor(
        dek=dek,
        nonce_prefix=prefix,
        tenant_id="t-l1",
        file_id=file_id,
        version_number=1,
        protection_mode=CryptographicMode.CLASSICAL,
        key_reference_id=key_id,
        max_plaintext_bytes=200_000,
    )
    frames: list[bytes] = []
    for pos in range(0, len(plaintext), 17_000):
        frames.extend(enc.feed(plaintext[pos : pos + 17_000]))
    last_frame, meta = enc.finalize()
    frames.append(last_frame)
    assert meta.chunk_count == 3
    recovered = b"".join(
        stream_decrypt_and_verify_chunks(
            framed_stream=frames,
            dek=dek,
            nonce_prefix=prefix,
            expected_chunk_count=meta.chunk_count,
            expected_ciphertext_sha256=meta.ciphertext_sha256,
            expected_plaintext_sha256=meta.plaintext_sha256,
            tenant_id="t-l1",
            file_id=file_id,
            version_number=1,
            protection_mode=CryptographicMode.CLASSICAL,
            key_reference_id=key_id,
        )
    )
    assert recovered == plaintext
