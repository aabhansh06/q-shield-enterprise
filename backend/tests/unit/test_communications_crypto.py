"""Cryptographic agility, anti-downgrade, AEAD, AAD, and nonce unit tests for Communications."""

from __future__ import annotations

import hashlib
import hmac
import os
from uuid import uuid4

import pytest
from pydantic import SecretStr, ValidationError

from app.core.errors import ExternalServiceError, ValidationDomainError
from app.domain.types import CryptographicMode, QuantumReadinessStatus
from app.modules.communications import (
    CommPolicyRequirement,
    DomainSeparatedKeyEstablishmentProvider,
    EstablishSessionRequest,
    SendEncryptedMessageRequest,
    probe_communication_capabilities,
)
from app.modules.communications.crypto import (
    build_message_aad,
    decrypt_message_payload,
    derive_message_nonce,
    encrypt_message_payload,
    negotiate_and_classify,
)


class _TestKemBackend:
    """Synthetic KEM harness implementing PqcKemBackend boundary for hybrid/PQC unit tests."""

    @property
    def provider_name(self) -> str:
        return "test.comm.kem"

    @property
    def provider_version(self) -> str:
        return "1.0.0-test"

    def supports_ml_kem_768(self) -> bool:
        return True

    def generate_keypair_ml_kem_768(self) -> tuple[bytes, bytes]:
        priv = os.urandom(32)
        pub = hashlib.sha256(b"comm-pub|" + priv).digest()
        return pub, priv

    def encapsulate_ml_kem_768(self, public_key: bytes) -> tuple[bytes, bytes]:
        eph = os.urandom(32)
        ct = eph + hmac.new(public_key, eph, hashlib.sha256).digest()
        ss = hashlib.sha256(b"comm-ss|" + ct).digest()
        return ct, ss

    def decapsulate_ml_kem_768(self, private_key_ref: bytes, ciphertext: bytes) -> bytes:
        pub = hashlib.sha256(b"comm-pub|" + private_key_ref).digest()
        eph, tag = ciphertext[:32], ciphertext[32:]
        expected = hmac.new(pub, eph, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            raise ValueError("Invalid KEM decapsulation key")
        return hashlib.sha256(b"comm-ss|" + ciphertext).digest()


def test_runtime_capabilities_do_not_fabricate_pqc_or_client_e2ee() -> None:
    caps = probe_communication_capabilities()
    assert caps.aes_256_gcm_supported is True
    assert caps.hkdf_sha256_supported is True
    assert caps.x25519_supported is True
    assert caps.ml_kem_768_supported is False
    assert caps.hybrid_x25519_mlkem768_supported is False
    assert caps.security_model == "server_mediated_session_aead"
    assert caps.end_to_end_client_keys_managed is False


def test_missing_master_secret_fails_closed_and_classical_x25519_not_labeled_pqc() -> None:
    unconfigured = DomainSeparatedKeyEstablishmentProvider(master_secret=None)
    with pytest.raises(ExternalServiceError, match="QSHIELD_VAULT_KEK_SECRET"):
        unconfigured.establish_session_key(
            tenant_id="tenant-a",
            conversation_id=uuid4(),
            session_id=uuid4(),
            key_epoch=1,
            policy_requirement=CommPolicyRequirement.CLASSICAL_ALLOWED,
            requested_mode=CryptographicMode.CLASSICAL,
            requested_kex=None,
        )

    configured = DomainSeparatedKeyEstablishmentProvider(master_secret=SecretStr("M" * 48))
    conv_id = uuid4()
    sess_id = uuid4()
    res = configured.establish_session_key(
        tenant_id="tenant-a",
        conversation_id=conv_id,
        session_id=sess_id,
        key_epoch=1,
        policy_requirement=CommPolicyRequirement.CLASSICAL_ALLOWED,
        requested_mode=CryptographicMode.CLASSICAL,
        requested_kex="X25519",
    )
    assert res.protection_mode == CryptographicMode.CLASSICAL
    assert res.quantum_readiness == QuantumReadinessStatus.QUANTUM_VULNERABLE
    assert res.key_exchange_algorithm == "X25519"
    assert res.aead_algorithm == "AES-256-GCM"


def test_missing_pqc_provider_and_downgrades_fail_closed() -> None:
    caps = probe_communication_capabilities()
    with pytest.raises(ValidationDomainError, match="downgrade to classical"):
        negotiate_and_classify(
            policy_requirement=CommPolicyRequirement.HYBRID_REQUIRED,
            requested_mode=CryptographicMode.CLASSICAL,
            requested_kex="X25519",
            capabilities=caps,
        )
    with pytest.raises(ValidationDomainError, match="no approved ML-KEM-768 provider"):
        negotiate_and_classify(
            policy_requirement=CommPolicyRequirement.HYBRID_REQUIRED,
            requested_mode=CryptographicMode.HYBRID,
            requested_kex="X25519MLKEM768",
            capabilities=caps,
        )
    with pytest.raises(ValidationDomainError, match="no approved ML-KEM-768 provider"):
        negotiate_and_classify(
            policy_requirement=CommPolicyRequirement.PQC_REQUIRED,
            requested_mode=CryptographicMode.POST_QUANTUM,
            requested_kex="ML-KEM-768",
            capabilities=caps,
        )
    with pytest.raises(ValidationError, match="Classical mode"):
        EstablishSessionRequest(
            protection_mode=CryptographicMode.CLASSICAL, key_exchange_algorithm="ML-KEM-768"
        )


def test_hybrid_pqc_key_establishment_aead_tamper_aad_and_nonce_uniqueness() -> None:
    provider = DomainSeparatedKeyEstablishmentProvider(
        master_secret=SecretStr("H" * 48), kem_backend=_TestKemBackend()
    )
    conv_id = uuid4()
    sess_id = uuid4()
    established = provider.establish_session_key(
        tenant_id="tenant-hyb",
        conversation_id=conv_id,
        session_id=sess_id,
        key_epoch=1,
        policy_requirement=CommPolicyRequirement.HYBRID_REQUIRED,
        requested_mode=CryptographicMode.HYBRID,
        requested_kex="X25519MLKEM768",
    )
    assert established.protection_mode == CryptographicMode.HYBRID
    assert established.quantum_readiness == QuantumReadinessStatus.HYBRID
    assert established.kem_ciphertext_b64 is not None

    session_key = provider.unwrap_session_key(
        tenant_id="tenant-hyb",
        conversation_id=conv_id,
        session_id=sess_id,
        key_epoch=1,
        protection_mode=established.protection_mode,
        key_exchange_algorithm=established.key_exchange_algorithm,
        wrapped_session_key_b64=established.wrapped_session_key_b64,
    )
    assert len(session_key) == 32

    # Wrong tenant AAD fails unwrap
    with pytest.raises(ValidationDomainError, match="authentication tag"):
        provider.unwrap_session_key(
            tenant_id="tenant-evil",
            conversation_id=conv_id,
            session_id=sess_id,
            key_epoch=1,
            protection_mode=established.protection_mode,
            key_exchange_algorithm=established.key_exchange_algorithm,
            wrapped_session_key_b64=established.wrapped_session_key_b64,
        )

    prefix = os.urandom(8)
    assert derive_message_nonce(prefix, 1) != derive_message_nonce(prefix, 2)
    with pytest.raises(ValidationDomainError):
        derive_message_nonce(prefix, 0)

    msg_id = uuid4()
    aad = build_message_aad(
        tenant_id="tenant-hyb",
        conversation_id=conv_id,
        session_id=sess_id,
        key_epoch=1,
        message_id=msg_id,
        sequence_number=1,
        sender_actor_id="alice",
        content_type="text/plain",
        protection_mode=CryptographicMode.HYBRID,
        key_exchange_algorithm="X25519MLKEM768",
    )
    env = encrypt_message_payload(
        session_key=session_key,
        nonce_prefix=prefix,
        sequence_number=1,
        plaintext_body="Post-quantum coordinated alert",
        aad=aad,
    )
    assert (
        decrypt_message_payload(
            session_key=session_key,
            nonce=env.nonce,
            ciphertext_b64=env.ciphertext_b64,
            expected_ciphertext_sha256=env.ciphertext_sha256,
            expected_plaintext_sha256=env.plaintext_sha256,
            expected_aad_sha256=env.aad_sha256,
            aad=aad,
        )
        == "Post-quantum coordinated alert"
    )

    # Sender AAD spoofing fails
    spoof_aad = build_message_aad(
        tenant_id="tenant-hyb",
        conversation_id=conv_id,
        session_id=sess_id,
        key_epoch=1,
        message_id=msg_id,
        sequence_number=1,
        sender_actor_id="mallory",
        content_type="text/plain",
        protection_mode=CryptographicMode.HYBRID,
        key_exchange_algorithm="X25519MLKEM768",
    )
    with pytest.raises(ValidationDomainError, match="AAD metadata mismatch"):
        decrypt_message_payload(
            session_key=session_key,
            nonce=env.nonce,
            ciphertext_b64=env.ciphertext_b64,
            expected_ciphertext_sha256=env.ciphertext_sha256,
            expected_plaintext_sha256=env.plaintext_sha256,
            expected_aad_sha256=env.aad_sha256,
            aad=spoof_aad,
        )

    # Secret patterns in message body rejected before encryption
    with pytest.raises(ValidationError):
        SendEncryptedMessageRequest(body="-----BEGIN PRIVATE KEY-----\nMIIE")
