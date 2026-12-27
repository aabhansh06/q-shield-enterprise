"""Cryptographic architecture, key establishment, HKDF derivation, and AEAD messaging."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import ssl
import struct
from dataclasses import dataclass
from uuid import UUID

import cryptography
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pydantic import SecretStr

from app.core.errors import ExternalServiceError, ValidationDomainError
from app.domain.types import (
    CryptographicMode,
    PrimitiveRole,
    QuantumReadinessStatus,
)
from app.modules.communications.contracts import (
    CommPolicyRequirement,
    CommunicationCryptoCapabilities,
    HybridKeyEstablishmentResult,
)
from app.modules.crypto_engine import (
    AlgorithmAssessmentRequest,
    CryptoEnginePort,
    CryptoEngineService,
)
from app.modules.vault.contracts import PqcKemBackend

SESSION_KEY_BYTES = 32  # AES-256
NONCE_PREFIX_BYTES = 8
_SEQ_STRUCT = struct.Struct(">I")


def _b64encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64decode_strict(raw_b64: str, *, field_label: str) -> bytes:
    try:
        return base64.b64decode(raw_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValidationDomainError(f"Malformed base64 data in '{field_label}'.") from exc


def probe_communication_capabilities(
    kem_backend: PqcKemBackend | None = None,
) -> CommunicationCryptoCapabilities:
    """Probe actual cryptographic runtime & optional ML-KEM-768 provider support."""
    mlkem_ok = bool(kem_backend is not None and kem_backend.supports_ml_kem_768())
    return CommunicationCryptoCapabilities(
        cryptography_version=cryptography.__version__,
        openssl_version=ssl.OPENSSL_VERSION,
        aes_256_gcm_supported=True,
        hkdf_sha256_supported=True,
        x25519_supported=True,
        ml_kem_768_supported=mlkem_ok,
        hybrid_x25519_mlkem768_supported=mlkem_ok,
        pqc_kem_provider_name=kem_backend.provider_name if mlkem_ok and kem_backend else None,
        pqc_kem_provider_version=kem_backend.provider_version if mlkem_ok and kem_backend else None,
        security_model="server_mediated_session_aead",
        end_to_end_client_keys_managed=False,
    )


def negotiate_and_classify(
    *,
    policy_requirement: CommPolicyRequirement,
    requested_mode: CryptographicMode,
    requested_kex: str | None,
    capabilities: CommunicationCryptoCapabilities,
    crypto_engine: CryptoEnginePort | None = None,
) -> tuple[CryptographicMode, QuantumReadinessStatus, str]:
    """Enforce anti-downgrade policy and classify key-establishment via CryptoEnginePort."""
    engine = crypto_engine if crypto_engine is not None else CryptoEngineService()

    if policy_requirement == CommPolicyRequirement.HYBRID_REQUIRED:
        if requested_mode not in {CryptographicMode.HYBRID, CryptographicMode.POST_QUANTUM}:
            raise ValidationDomainError(
                "Conversation policy requires hybrid or post-quantum key establishment; "
                "downgrade to classical X25519 is forbidden."
            )
    elif (
        policy_requirement == CommPolicyRequirement.PQC_REQUIRED
        and requested_mode != CryptographicMode.POST_QUANTUM
    ):
        raise ValidationDomainError(
            "Conversation policy requires post-quantum key establishment (ML-KEM-768); "
            "downgrade is forbidden."
        )

    if (
        requested_mode == CryptographicMode.HYBRID
        and not capabilities.hybrid_x25519_mlkem768_supported
    ):
        raise ValidationDomainError(
            "Hybrid X25519MLKEM768 key establishment requested, but no approved ML-KEM-768 "
            "provider is available in the runtime."
        )
    if requested_mode == CryptographicMode.POST_QUANTUM and not capabilities.ml_kem_768_supported:
        raise ValidationDomainError(
            "Post-quantum ML-KEM-768 key establishment requested, but no approved ML-KEM-768 "
            "provider is available in the runtime."
        )

    # Assess AES-256-GCM symmetric AEAD separately (never implies quantum-safe key exchange).
    aead_res = engine.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name="AES-256-GCM",
            key_size_bits=256,
            usage_context="secure_communications_aead",
            primitive_role=PrimitiveRole.SYMMETRIC_AEAD,
            cryptographic_mode=CryptographicMode.CLASSICAL,
            provider_name="cryptography",
            provider_version=capabilities.cryptography_version,
        )
    )
    if aead_res.normalized_algorithm != "AES-256-GCM":
        raise ValidationDomainError("Crypto Engine rejected AES-256-GCM AEAD capability.")

    if requested_mode == CryptographicMode.CLASSICAL:
        target_kex = requested_kex or "X25519"
        kex_res = engine.assess_algorithm(
            AlgorithmAssessmentRequest(
                algorithm_name=target_kex,
                key_size_bits=256,
                usage_context="secure_communications_key_agreement",
                primitive_role=PrimitiveRole.KEY_AGREEMENT,
                cryptographic_mode=CryptographicMode.CLASSICAL,
                provider_name="cryptography",
                provider_version=capabilities.cryptography_version,
            )
        )
        if kex_res.readiness == QuantumReadinessStatus.UNKNOWN:
            raise ValidationDomainError(
                f"Unsupported classical key-agreement algorithm '{target_kex}'."
            )
        return (
            CryptographicMode.CLASSICAL,
            QuantumReadinessStatus.QUANTUM_VULNERABLE,
            kex_res.normalized_algorithm,
        )

    default_kex = "X25519MLKEM768" if requested_mode == CryptographicMode.HYBRID else "ML-KEM-768"
    target_kex = requested_kex or default_kex
    kex_role = (
        PrimitiveRole.HYBRID_KEY_AGREEMENT
        if requested_mode == CryptographicMode.HYBRID
        else PrimitiveRole.KEM
    )
    kex_res = engine.assess_algorithm(
        AlgorithmAssessmentRequest(
            algorithm_name=target_kex,
            usage_context="secure_communications_key_establishment",
            primitive_role=kex_role,
            cryptographic_mode=requested_mode,
            provider_name=capabilities.pqc_kem_provider_name or "unconfigured",
            provider_version=capabilities.pqc_kem_provider_version or "0.0.0",
        )
    )
    if kex_res.readiness == QuantumReadinessStatus.UNKNOWN:
        raise ValidationDomainError(
            f"Unsupported PQC/hybrid key-establishment algorithm '{target_kex}'."
        )
    expected_readiness = (
        QuantumReadinessStatus.HYBRID
        if requested_mode == CryptographicMode.HYBRID
        else QuantumReadinessStatus.QUANTUM_SAFE
    )
    if kex_res.readiness not in {expected_readiness, QuantumReadinessStatus.QUANTUM_SAFE}:
        raise ValidationDomainError(
            f"Crypto Engine assessment for '{target_kex}' does not satisfy mode "
            f"'{requested_mode.value}'."
        )
    return requested_mode, kex_res.readiness, kex_res.normalized_algorithm


def build_session_wrap_aad(
    *,
    tenant_id: str,
    conversation_id: UUID,
    session_id: UUID,
    key_epoch: int,
    protection_mode: CryptographicMode,
    key_exchange_algorithm: str,
) -> bytes:
    """Bind wrapped session key ciphertext to exact tenant, conversation, epoch, and algorithm."""
    return (
        f"qshield-comm-wrap-v1|tenant={tenant_id}|conv={conversation_id}|"
        f"session={session_id}|epoch={key_epoch}|mode={protection_mode.value}|"
        f"kex={key_exchange_algorithm}"
    ).encode()


def build_message_aad(
    *,
    tenant_id: str,
    conversation_id: UUID,
    session_id: UUID,
    key_epoch: int,
    message_id: UUID,
    sequence_number: int,
    sender_actor_id: str,
    content_type: str,
    protection_mode: CryptographicMode,
    key_exchange_algorithm: str,
) -> bytes:
    """Bind every message ciphertext tag to sender, ordering counter, and crypto posture."""
    return (
        f"qshield-comm-msg-v1|tenant={tenant_id}|conv={conversation_id}|"
        f"session={session_id}|epoch={key_epoch}|msg={message_id}|seq={sequence_number}|"
        f"sender={sender_actor_id}|ctype={content_type}|aead=AES-256-GCM|"
        f"mode={protection_mode.value}|kex={key_exchange_algorithm}"
    ).encode()


def derive_message_nonce(nonce_prefix: bytes, sequence_number: int) -> bytes:
    """Compute strictly unique 96-bit AES-GCM nonce from 64-bit session prefix + uint32 seq."""
    if len(nonce_prefix) != NONCE_PREFIX_BYTES:
        raise ValidationDomainError("Invalid communications AES-GCM nonce prefix length.")
    if sequence_number < 1 or sequence_number >= 2**32:
        raise ValidationDomainError("Session message sequence counter exhausted or invalid.")
    return nonce_prefix + _SEQ_STRUCT.pack(sequence_number)


@dataclass(frozen=True, slots=True)
class EncryptedMessageEnvelope:
    """Encrypted message ciphertext and integrity hashes (zero plaintext)."""

    ciphertext_b64: str
    nonce: bytes
    ciphertext_sha256: str
    plaintext_sha256: str
    aad_sha256: str


def encrypt_message_payload(
    *,
    session_key: bytes,
    nonce_prefix: bytes,
    sequence_number: int,
    plaintext_body: str,
    aad: bytes,
) -> EncryptedMessageEnvelope:
    """Encrypt message UTF-8 bytes under AES-256-GCM with unique nonce and message AAD."""
    if len(session_key) != SESSION_KEY_BYTES:
        raise ValidationDomainError("Session AEAD key must be 256 bits (32 bytes).")
    plain_bytes = plaintext_body.encode("utf-8")
    nonce = derive_message_nonce(nonce_prefix, sequence_number)
    ciphertext = AESGCM(session_key).encrypt(nonce, plain_bytes, aad)
    return EncryptedMessageEnvelope(
        ciphertext_b64=_b64encode(ciphertext),
        nonce=nonce,
        ciphertext_sha256=hashlib.sha256(ciphertext).hexdigest(),
        plaintext_sha256=hashlib.sha256(plain_bytes).hexdigest(),
        aad_sha256=hashlib.sha256(aad).hexdigest(),
    )


def decrypt_message_payload(
    *,
    session_key: bytes,
    nonce: bytes,
    ciphertext_b64: str,
    expected_ciphertext_sha256: str,
    expected_plaintext_sha256: str,
    expected_aad_sha256: str,
    aad: bytes,
) -> str:
    """Verify AAD digest, ciphertext digest, AES-256-GCM tag, and plaintext SHA-256."""
    if len(session_key) != SESSION_KEY_BYTES:
        raise ValidationDomainError("Session AEAD key must be 256 bits (32 bytes).")
    if len(nonce) != 12:
        raise ValidationDomainError("Invalid AES-GCM nonce length on message.")
    ciphertext = _b64decode_strict(ciphertext_b64, field_label="ciphertext_b64")
    if hashlib.sha256(aad).hexdigest() != expected_aad_sha256:
        raise ValidationDomainError("Authenticated message AAD metadata mismatch.")
    if hashlib.sha256(ciphertext).hexdigest() != expected_ciphertext_sha256:
        raise ValidationDomainError("Message ciphertext SHA-256 integrity mismatch.")
    try:
        plain_bytes = AESGCM(session_key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise ValidationDomainError(
            "Message AES-256-GCM authentication tag verification failed."
        ) from exc
    if hashlib.sha256(plain_bytes).hexdigest() != expected_plaintext_sha256:
        raise ValidationDomainError("Decrypted message plaintext SHA-256 mismatch.")
    try:
        return plain_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValidationDomainError("Decrypted message bytes are not valid UTF-8.") from exc


class DomainSeparatedKeyEstablishmentProvider:
    """Crypto-agile session key establishment (X25519 / X25519+ML-KEM-768 / ML-KEM-768).

    Private key agreement and KEM decapsulation keys are ephemeral in memory only during
    establishment and are never written to database records.
    """

    def __init__(
        self,
        *,
        master_secret: SecretStr | None,
        kem_backend: PqcKemBackend | None = None,
        crypto_engine: CryptoEnginePort | None = None,
    ) -> None:
        self._master_secret = master_secret
        self._kem_backend = kem_backend
        self._crypto_engine = crypto_engine if crypto_engine is not None else CryptoEngineService()

    def get_capabilities(self) -> CommunicationCryptoCapabilities:
        return probe_communication_capabilities(self._kem_backend)

    def _derive_session_kek(
        self,
        *,
        tenant_id: str,
        conversation_id: UUID,
        session_id: UUID,
        key_epoch: int,
    ) -> bytes:
        if self._master_secret is None:
            raise ExternalServiceError(
                "Communications key-wrapping master secret is not configured "
                "(QSHIELD_VAULT_KEK_SECRET)."
            )
        raw = self._master_secret.get_secret_value().strip().encode("utf-8")
        if len(raw) < 32:
            raise ExternalServiceError(
                "Communications master secret is below minimum 32-byte threshold."
            )
        return HKDF(
            algorithm=hashes.SHA256(),
            length=SESSION_KEY_BYTES,
            salt=session_id.bytes,
            info=(
                f"qshield-comm-kek-v1|tenant={tenant_id}|conv={conversation_id}|epoch={key_epoch}"
            ).encode(),
        ).derive(raw)

    def establish_session_key(
        self,
        *,
        tenant_id: str,
        conversation_id: UUID,
        session_id: UUID,
        key_epoch: int,
        policy_requirement: CommPolicyRequirement,
        requested_mode: CryptographicMode,
        requested_kex: str | None,
    ) -> HybridKeyEstablishmentResult:
        caps = self.get_capabilities()
        mode, readiness, normalized_kex = negotiate_and_classify(
            policy_requirement=policy_requirement,
            requested_mode=requested_mode,
            requested_kex=requested_kex,
            capabilities=caps,
            crypto_engine=self._crypto_engine,
        )
        kek = self._derive_session_kek(
            tenant_id=tenant_id,
            conversation_id=conversation_id,
            session_id=session_id,
            key_epoch=key_epoch,
        )
        kdf_salt = os.urandom(16)
        kdf_info = (
            f"qshield-comm-session-v1|tenant={tenant_id}|conv={conversation_id}|"
            f"session={session_id}|epoch={key_epoch}|mode={mode.value}|kex={normalized_kex}"
        ).encode()

        kem_ciphertext_b64: str | None = None
        if mode == CryptographicMode.CLASSICAL:
            init_priv = x25519.X25519PrivateKey.generate()
            resp_priv = x25519.X25519PrivateKey.generate()
            init_pub = init_priv.public_key().public_bytes(
                encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
            )
            resp_pub = resp_priv.public_key().public_bytes(
                encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
            )
            ss_init = init_priv.exchange(resp_priv.public_key())
            ss_resp = resp_priv.exchange(init_priv.public_key())
            if not hmac.compare_digest(ss_init, ss_resp):
                raise ValidationDomainError("X25519 key-agreement verification failed.")
            ikm = ss_init
            init_pub_b64 = _b64encode(init_pub)
            resp_pub_b64 = _b64encode(resp_pub)
            prov_name = "cryptography.x25519"
            prov_ver = caps.cryptography_version
        else:
            if self._kem_backend is None or not self._kem_backend.supports_ml_kem_768():
                raise ValidationDomainError(
                    "Approved ML-KEM-768 backend unavailable for PQC/hybrid session establishment."
                )
            ml_pub, ml_priv_ref = self._kem_backend.generate_keypair_ml_kem_768()
            kem_ct, ss_ml_enc = self._kem_backend.encapsulate_ml_kem_768(ml_pub)
            ss_ml_dec = self._kem_backend.decapsulate_ml_kem_768(ml_priv_ref, kem_ct)
            if not hmac.compare_digest(ss_ml_enc, ss_ml_dec):
                raise ValidationDomainError(
                    "ML-KEM-768 key encapsulation consistency check failed."
                )

            if mode == CryptographicMode.HYBRID:
                init_x = x25519.X25519PrivateKey.generate()
                resp_x = x25519.X25519PrivateKey.generate()
                init_x_pub = init_x.public_key().public_bytes(
                    encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
                )
                resp_x_pub = resp_x.public_key().public_bytes(
                    encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
                )
                ss_x_init = init_x.exchange(resp_x.public_key())
                ss_x_resp = resp_x.exchange(init_x.public_key())
                if not hmac.compare_digest(ss_x_init, ss_x_resp):
                    raise ValidationDomainError("Hybrid X25519 agreement verification failed.")
                ikm = ss_x_init + ss_ml_enc
                init_pub_b64 = _b64encode(init_x_pub)
                resp_pub_b64 = f"{_b64encode(resp_x_pub)}.{_b64encode(ml_pub)}"
            else:
                ikm = ss_ml_enc
                init_pub_b64 = _b64encode(os.urandom(32))
                resp_pub_b64 = _b64encode(ml_pub)

            kem_ciphertext_b64 = _b64encode(kem_ct)
            prov_name = self._kem_backend.provider_name
            prov_ver = self._kem_backend.provider_version

        session_aead_key = HKDF(
            algorithm=hashes.SHA256(),
            length=SESSION_KEY_BYTES,
            salt=kdf_salt,
            info=kdf_info,
        ).derive(ikm)

        wrap_aad = build_session_wrap_aad(
            tenant_id=tenant_id,
            conversation_id=conversation_id,
            session_id=session_id,
            key_epoch=key_epoch,
            protection_mode=mode,
            key_exchange_algorithm=normalized_kex,
        )
        wrap_nonce = os.urandom(12)
        wrapped_key = wrap_nonce + AESGCM(kek).encrypt(wrap_nonce, session_aead_key, wrap_aad)
        fp = hashlib.sha256(f"{init_pub_b64}|{resp_pub_b64}".encode("ascii")).hexdigest()

        return HybridKeyEstablishmentResult(
            protection_mode=mode,
            quantum_readiness=readiness,
            key_exchange_algorithm=normalized_kex,
            aead_algorithm="AES-256-GCM",
            kdf_algorithm="HKDF-SHA256",
            provider_name=prov_name,
            provider_version=prov_ver,
            initiator_public_key_b64=init_pub_b64,
            responder_public_key_b64=resp_pub_b64,
            kem_ciphertext_b64=kem_ciphertext_b64,
            public_key_fingerprint_sha256=fp,
            kdf_salt_b64=_b64encode(kdf_salt),
            wrapped_session_key_b64=_b64encode(wrapped_key),
        )

    def unwrap_session_key(
        self,
        *,
        tenant_id: str,
        conversation_id: UUID,
        session_id: UUID,
        key_epoch: int,
        protection_mode: CryptographicMode,
        key_exchange_algorithm: str,
        wrapped_session_key_b64: str,
    ) -> bytes:
        kek = self._derive_session_kek(
            tenant_id=tenant_id,
            conversation_id=conversation_id,
            session_id=session_id,
            key_epoch=key_epoch,
        )
        raw_wrapped = _b64decode_strict(
            wrapped_session_key_b64, field_label="wrapped_session_key_b64"
        )
        if len(raw_wrapped) < 12 + 16:
            raise ValidationDomainError("Corrupted wrapped session key payload.")
        wrap_aad = build_session_wrap_aad(
            tenant_id=tenant_id,
            conversation_id=conversation_id,
            session_id=session_id,
            key_epoch=key_epoch,
            protection_mode=protection_mode,
            key_exchange_algorithm=key_exchange_algorithm,
        )
        try:
            return AESGCM(kek).decrypt(raw_wrapped[:12], raw_wrapped[12:], wrap_aad)
        except InvalidTag as exc:
            raise ValidationDomainError(
                "Session key unwrap failed authentication tag check."
            ) from exc
