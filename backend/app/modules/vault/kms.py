"""Key Management abstraction (KEK/DEK separation, env KEK derivation, and PQC KEM hooks)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
from typing import Any
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pydantic import SecretStr

from app.core.errors import ExternalServiceError, ValidationDomainError
from app.domain.types import CryptographicMode
from app.modules.vault.contracts import (
    KeyBackendType,
    KeyStatus,
    PqcKemBackend,
    VaultCryptoCapabilities,
    VaultKeyReferenceSummary,
)
from app.modules.vault.crypto import DEK_BYTES, probe_vault_crypto_capabilities


def _b64decode_strict(value: str, *, field_label: str) -> bytes:
    """Decode strict ASCII Base64 or normalize malformed input into ValidationDomainError."""
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValidationDomainError(f"Malformed base64 encoding in '{field_label}'.") from exc


class EnvMasterKeyBackend:
    """Local key-wrapping backend using an explicit configured high-entropy KEK secret.

    Fails closed when ``kek_secret`` is unconfigured or weaker than 32 bytes.
    Never stores raw DEKs or master KEK secrets in application database tables.
    """

    def __init__(
        self,
        *,
        kek_secret: SecretStr | None,
        kem_backend: PqcKemBackend | None = None,
    ) -> None:
        self._kek_secret = kek_secret
        self._kem_backend = kem_backend

    def get_capabilities(self) -> VaultCryptoCapabilities:
        return probe_vault_crypto_capabilities(self._kem_backend)

    def _require_master_secret(self) -> bytes:
        if self._kek_secret is None:
            raise ExternalServiceError(
                "Vault KEK master secret is not configured (QSHIELD_VAULT_KEK_SECRET)."
            )
        raw = self._kek_secret.get_secret_value().strip().encode("utf-8")
        if len(raw) < 32:
            raise ExternalServiceError(
                "Vault KEK master secret is below minimum 32-byte entropy threshold."
            )
        return raw

    def _derive_tenant_kek(self, *, tenant_id: str, key_id: UUID, key_version: int) -> bytes:
        master = self._require_master_secret()
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=key_id.bytes,
            info=(f"qshield-vault-kek-v1|tenant={tenant_id}|kver={key_version}".encode()),
        )
        return hkdf.derive(master)

    def generate_key_material(
        self,
        *,
        tenant_id: str,
        key_id: UUID,
        key_version: int,
        backend_type: KeyBackendType,
        protection_mode: CryptographicMode,
        kem_algorithm: str | None,
    ) -> dict[str, Any]:
        if backend_type != KeyBackendType.ENV_MASTER_KEY:
            raise ExternalServiceError(
                f"External KMS backend '{backend_type.value}' is not configured or reachable."
            )
        caps = self.get_capabilities()
        kek = self._derive_tenant_kek(tenant_id=tenant_id, key_id=key_id, key_version=key_version)
        _ = kek  # Verification only; KEK is never persisted.

        if protection_mode == CryptographicMode.CLASSICAL:
            return {
                "wrap_algorithm": "AES-256-GCM-WRAP",
                "kem_algorithm": None,
                "provider_name": "cryptography.env_hkdf",
                "provider_version": caps.cryptography_version,
                "public_key_fingerprint_sha256": None,
                "public_key_material_b64": None,
                "protected_kem_priv_b64": None,
            }

        if self._kem_backend is None or not self._kem_backend.supports_ml_kem_768():
            raise ValidationDomainError(
                "Requested PQC/hybrid key generation (ML-KEM-768), but no approved PQC KEM "
                "provider is available in the runtime."
            )

        mlkem_pub, mlkem_priv_ref = self._kem_backend.generate_keypair_ml_kem_768()
        if protection_mode == CryptographicMode.HYBRID:
            x_priv = x25519.X25519PrivateKey.generate()
            x_pub = x_priv.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
            x_priv_raw = x_priv.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            )
            combined_pub = (
                f"{base64.b64encode(x_pub).decode('ascii')}."
                f"{base64.b64encode(mlkem_pub).decode('ascii')}"
            )
            combined_priv = x_priv_raw + mlkem_priv_ref
            # Wrap KEM private handle under tenant KEK (never persisted in plaintext)
            wrap_nonce = os.urandom(12)
            encrypted_priv = wrap_nonce + AESGCM(kek).encrypt(
                wrap_nonce,
                combined_priv,
                f"qshield-kem-priv|{tenant_id}|{key_id}|{key_version}".encode(),
            )
            pub_fp = hashlib.sha256(combined_pub.encode("ascii")).hexdigest()
            return {
                "wrap_algorithm": "HKDF-SHA256+AES-256-GCM",
                "kem_algorithm": kem_algorithm or "X25519MLKEM768",
                "provider_name": self._kem_backend.provider_name,
                "provider_version": self._kem_backend.provider_version,
                "public_key_fingerprint_sha256": pub_fp,
                "public_key_material_b64": combined_pub,
                "protected_kem_priv_b64": base64.b64encode(encrypted_priv).decode("ascii"),
            }

        # Pure POST_QUANTUM (ML-KEM-768)
        wrap_nonce = os.urandom(12)
        encrypted_priv = wrap_nonce + AESGCM(kek).encrypt(
            wrap_nonce,
            mlkem_priv_ref,
            f"qshield-kem-priv|{tenant_id}|{key_id}|{key_version}".encode(),
        )
        pub_b64 = base64.b64encode(mlkem_pub).decode("ascii")
        pub_fp = hashlib.sha256(mlkem_pub).hexdigest()
        return {
            "wrap_algorithm": "ML-KEM-768+HKDF-SHA256+AES-256-GCM",
            "kem_algorithm": kem_algorithm or "ML-KEM-768",
            "provider_name": self._kem_backend.provider_name,
            "provider_version": self._kem_backend.provider_version,
            "public_key_fingerprint_sha256": pub_fp,
            "public_key_material_b64": pub_b64,
            "protected_kem_priv_b64": base64.b64encode(encrypted_priv).decode("ascii"),
        }

    def wrap_dek(
        self,
        *,
        tenant_id: str,
        key_ref: VaultKeyReferenceSummary,
        dek: bytes,
        aad: bytes,
        public_key_b64: str | None = None,
    ) -> dict[str, Any]:
        if len(dek) != DEK_BYTES:
            raise ValidationDomainError("DEK must be 32 bytes.")
        if key_ref.backend_type != KeyBackendType.ENV_MASTER_KEY:
            raise ExternalServiceError(
                f"External KMS backend '{key_ref.backend_type.value}' is unavailable."
            )
        if key_ref.status != KeyStatus.ACTIVE:
            raise ValidationDomainError("Cannot wrap new data keys using an inactive/rotated KEK.")

        kek = self._derive_tenant_kek(
            tenant_id=tenant_id, key_id=key_ref.key_id, key_version=key_ref.key_version
        )
        wrap_nonce = os.urandom(12)

        if key_ref.protection_mode == CryptographicMode.CLASSICAL:
            wrapped = wrap_nonce + AESGCM(kek).encrypt(wrap_nonce, dek, aad)
            return {
                "wrapped_dek_b64": base64.b64encode(wrapped).decode("ascii"),
                "kem_ciphertext_b64": None,
                "kdf_algorithm": "HKDF-SHA256",
                # Record the deterministic KEK HKDF salt (key_id.bytes) without unused randomness.
                "kdf_salt_b64": base64.b64encode(key_ref.key_id.bytes).decode("ascii"),
            }

        salt = os.urandom(16)
        if self._kem_backend is None or not self._kem_backend.supports_ml_kem_768():
            raise ValidationDomainError("Approved ML-KEM-768 backend unavailable for DEK wrapping.")
        if not public_key_b64:
            raise ValidationDomainError("KEM public key material is missing on key reference.")

        if key_ref.protection_mode == CryptographicMode.HYBRID:
            parts = public_key_b64.split(".", 1)
            if len(parts) != 2:
                raise ValidationDomainError("Malformed hybrid KEM public key material.")
            x_peer_raw = _b64decode_strict(parts[0], field_label="public_key_material.x25519")
            try:
                x_peer_pub = x25519.X25519PublicKey.from_public_bytes(x_peer_raw)
            except ValueError as exc:
                raise ValidationDomainError("Invalid X25519 public key material.") from exc
            mlkem_pub = _b64decode_strict(parts[1], field_label="public_key_material.mlkem768")

            ephem_priv = x25519.X25519PrivateKey.generate()
            ephem_pub_bytes = ephem_priv.public_key().public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
            ss_x25519 = ephem_priv.exchange(x_peer_pub)
            kem_ct, ss_mlkem = self._kem_backend.encapsulate_ml_kem_768(mlkem_pub)
            ikm = kek + ss_x25519 + ss_mlkem
            hybrid_wrap_key = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                info=b"qshield-vault-hybrid-wrap|" + aad,
            ).derive(ikm)
            wrapped = wrap_nonce + AESGCM(hybrid_wrap_key).encrypt(wrap_nonce, dek, aad)
            kem_ct_bundle = (
                f"{base64.b64encode(ephem_pub_bytes).decode('ascii')}."
                f"{base64.b64encode(kem_ct).decode('ascii')}"
            )
            return {
                "wrapped_dek_b64": base64.b64encode(wrapped).decode("ascii"),
                "kem_ciphertext_b64": kem_ct_bundle,
                "kdf_algorithm": "HKDF-SHA256",
                "kdf_salt_b64": base64.b64encode(salt).decode("ascii"),
            }

        # Pure POST_QUANTUM
        mlkem_pub = _b64decode_strict(public_key_b64, field_label="public_key_material_b64")
        kem_ct, ss_mlkem = self._kem_backend.encapsulate_ml_kem_768(mlkem_pub)
        pqc_wrap_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b"qshield-vault-pqc-wrap|" + aad,
        ).derive(kek + ss_mlkem)
        wrapped = wrap_nonce + AESGCM(pqc_wrap_key).encrypt(wrap_nonce, dek, aad)
        return {
            "wrapped_dek_b64": base64.b64encode(wrapped).decode("ascii"),
            "kem_ciphertext_b64": base64.b64encode(kem_ct).decode("ascii"),
            "kdf_algorithm": "HKDF-SHA256",
            "kdf_salt_b64": base64.b64encode(salt).decode("ascii"),
        }

    def unwrap_dek(
        self,
        *,
        tenant_id: str,
        key_ref: VaultKeyReferenceSummary,
        wrapped_payload: dict[str, Any],
        aad: bytes,
    ) -> bytes:
        if key_ref.backend_type != KeyBackendType.ENV_MASTER_KEY:
            raise ExternalServiceError(
                f"External KMS backend '{key_ref.backend_type.value}' is unavailable."
            )
        if key_ref.status == KeyStatus.RETIRED:
            raise ValidationDomainError("Key reference is retired and cannot decrypt objects.")

        kek = self._derive_tenant_kek(
            tenant_id=tenant_id, key_id=key_ref.key_id, key_version=key_ref.key_version
        )
        raw_wrapped = _b64decode_strict(
            str(wrapped_payload["wrapped_dek_b64"]), field_label="wrapped_dek_b64"
        )
        if len(raw_wrapped) < 12 + 16:
            raise ValidationDomainError("Corrupted wrapped DEK payload.")
        wrap_nonce, wrapped_ct = raw_wrapped[:12], raw_wrapped[12:]

        if key_ref.protection_mode == CryptographicMode.CLASSICAL:
            try:
                return AESGCM(kek).decrypt(wrap_nonce, wrapped_ct, aad)
            except InvalidTag as exc:
                raise ValidationDomainError("KEK unwrap authentication tag check failed.") from exc

        if self._kem_backend is None or not self._kem_backend.supports_ml_kem_768():
            raise ValidationDomainError("Approved ML-KEM-768 backend unavailable for DEK unwrap.")

        prot_priv_b64 = wrapped_payload.get("protected_kem_priv_b64")
        kem_ct_b64 = wrapped_payload.get("kem_ciphertext_b64")
        salt_b64 = wrapped_payload.get("kdf_salt_b64")
        if not prot_priv_b64 or not kem_ct_b64 or not salt_b64:
            raise ValidationDomainError("Missing KEM encapsulation or wrapped private handle.")

        enc_priv = _b64decode_strict(str(prot_priv_b64), field_label="protected_kem_priv_b64")
        salt = _b64decode_strict(str(salt_b64), field_label="kdf_salt_b64")
        if len(enc_priv) < 12 + 16:
            raise ValidationDomainError("Corrupted protected KEM key handle.")
        try:
            plain_priv = AESGCM(kek).decrypt(
                enc_priv[:12],
                enc_priv[12:],
                f"qshield-kem-priv|{tenant_id}|{key_ref.key_id}|{key_ref.key_version}".encode(),
            )
        except InvalidTag as exc:
            raise ValidationDomainError("Protected KEM key handle integrity failure.") from exc

        if key_ref.protection_mode == CryptographicMode.HYBRID:
            parts = str(kem_ct_b64).split(".", 1)
            if len(parts) != 2 or len(plain_priv) <= 32:
                raise ValidationDomainError("Malformed hybrid KEM ciphertext bundle.")
            ephem_raw = _b64decode_strict(parts[0], field_label="kem_ciphertext.ephemeral")
            kem_ct = _b64decode_strict(parts[1], field_label="kem_ciphertext.mlkem768")
            try:
                ephem_pub = x25519.X25519PublicKey.from_public_bytes(ephem_raw)
                x_priv = x25519.X25519PrivateKey.from_private_bytes(plain_priv[:32])
            except ValueError as exc:
                raise ValidationDomainError(
                    "Malformed hybrid X25519 key or ciphertext bytes."
                ) from exc
            mlkem_priv_ref = plain_priv[32:]
            ss_x25519 = x_priv.exchange(ephem_pub)
            ss_mlkem = self._kem_backend.decapsulate_ml_kem_768(mlkem_priv_ref, kem_ct)
            wrap_key = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=salt,
                info=b"qshield-vault-hybrid-wrap|" + aad,
            ).derive(kek + ss_x25519 + ss_mlkem)
            try:
                return AESGCM(wrap_key).decrypt(wrap_nonce, wrapped_ct, aad)
            except InvalidTag as exc:
                raise ValidationDomainError(
                    "Hybrid KEM DEK unwrap failed tag verification."
                ) from exc

        kem_ct = _b64decode_strict(str(kem_ct_b64), field_label="kem_ciphertext_b64")
        ss_mlkem = self._kem_backend.decapsulate_ml_kem_768(plain_priv, kem_ct)
        wrap_key = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=b"qshield-vault-pqc-wrap|" + aad,
        ).derive(kek + ss_mlkem)
        try:
            return AESGCM(wrap_key).decrypt(wrap_nonce, wrapped_ct, aad)
        except InvalidTag as exc:
            raise ValidationDomainError("PQC KEM DEK unwrap failed tag verification.") from exc
