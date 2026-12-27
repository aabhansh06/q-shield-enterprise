"""Public contracts for the TLS Laboratory module."""

from datetime import datetime
from typing import Protocol
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.domain.types import CorrelationContext, CryptographicMode


class TlsProbeSpec(BaseModel):
    """Validated specification for a controlled TLS Lab handshake probe."""

    model_config = ConfigDict(frozen=True)

    target_host: str = Field(min_length=1, max_length=253)
    target_port: int = Field(default=443, ge=1, le=65535)
    server_name: str | None = Field(default=None, max_length=253)
    expected_key_exchange_mode: CryptographicMode | None = None
    offered_key_exchange_groups: tuple[str, ...] = ()


class TlsHandshakeObservation(BaseModel):
    """Observed TLS handshake telemetry returned by the TLS Laboratory."""

    model_config = ConfigDict(frozen=True)

    experiment_id: UUID
    observed_at: datetime
    target_host: str
    target_port: int
    tls_version: str
    cipher_suite: str
    key_exchange_group: str | None = None
    key_exchange_mode: CryptographicMode = CryptographicMode.UNKNOWN
    key_exchange_iana_id: str | None = Field(default=None, max_length=64)
    certificate_signature_algorithm: str | None = Field(default=None, max_length=128)
    certificate_signature_oid: str | None = Field(default=None, max_length=128)
    peer_verified: bool
    downgrade_observed: bool = False
    downgrade_reason: str | None = Field(default=None, max_length=256)
    tls_provider_name: str | None = Field(default=None, max_length=64)
    tls_provider_version: str | None = Field(default=None, max_length=64)


class TlsLabPort(Protocol):
    """Public boundary for executing and retrieving controlled TLS experiments."""

    def get_experiment(
        self,
        experiment_id: UUID,
        *,
        context: CorrelationContext,
    ) -> TlsHandshakeObservation | None: ...
