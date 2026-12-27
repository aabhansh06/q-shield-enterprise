"""Validated environment configuration for Q-Shield Enterprise."""

from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

EnvironmentType = Literal["development", "test", "staging", "production"]
LogLevelType = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]
LogFormatType = Literal["json", "console"]

_WEAK_SECRET_VALUES = frozenset(
    {
        "changeme",
        "secret",
        "password",
        "default",
        "replace-me",
        "dev-secret",
        "insecure",
        "replace_with_at_least_32_char_random_secret",
    }
)
_ALLOWED_DB_SCHEMES = frozenset({"postgresql", "postgresql+psycopg"})
DEFAULT_MAX_REQUEST_BODY_BYTES = 10 * 1024 * 1024  # 10 MiB (covers 5 MiB raw / 8 MiB b64 + JSON)
DEFAULT_VAULT_MAX_FILE_BYTES = 8 * 1024 * 1024  # 8 MiB bounded streaming vault upload limit


class Settings(BaseSettings):
    """Application settings loaded from environment variables.

    All sensitive values use ``SecretStr`` and are never defaulted to hardcoded
    credentials. Missing required configuration fails closed at startup.
    """

    model_config = SettingsConfigDict(
        env_prefix="QSHIELD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    environment: EnvironmentType = "development"
    app_name: str = "Q-Shield Enterprise"
    app_version: str = "0.1.0"
    api_v1_prefix: str = "/api/v1"
    debug: bool = False

    log_level: LogLevelType = "INFO"
    log_format: LogFormatType = "json"

    secret_key: SecretStr = Field(description="Application signing/session secret (>= 32 chars).")
    database_url: SecretStr = Field(description="PostgreSQL SQLAlchemy connection DSN.")

    db_pool_size: int = Field(default=5, ge=1, le=100)
    db_max_overflow: int = Field(default=10, ge=0, le=100)
    db_pool_timeout_seconds: int = Field(default=30, ge=1, le=300)
    db_pool_recycle_seconds: int = Field(default=1800, ge=60, le=86400)
    db_connect_timeout_seconds: int = Field(default=10, ge=1, le=60)
    db_statement_timeout_ms: int = Field(default=30_000, ge=1000, le=300_000)
    db_echo: bool = False

    cors_allowed_origins: list[str] = Field(default_factory=list)
    cors_allow_credentials: bool = False
    trusted_hosts: list[str] = Field(default_factory=lambda: ["localhost", "127.0.0.1"])
    proxy_headers_enabled: bool = False
    trusted_proxy_ips: list[str] = Field(default_factory=lambda: ["127.0.0.1", "::1"])
    rate_limit_enabled: bool = True
    rate_limit_requests_per_minute: int = Field(default=240, ge=10, le=100_000)
    metrics_enabled: bool = True
    audit_persistence_enabled: bool = True
    hsts_max_age_seconds: int = Field(default=31_536_000, ge=0, le=63_072_000)
    strict_startup_validation: bool = True
    max_request_body_bytes: int = Field(
        default=DEFAULT_MAX_REQUEST_BODY_BYTES,
        ge=1024,
        le=100 * 1024 * 1024,
        description=(
            "Maximum HTTP request body size in bytes enforced by ASGI ingress middleware "
            "(default 10 MiB to accommodate 5 MiB UTF-8 CBOMs / 8 MiB base64 artifacts plus JSON)."
        ),
    )

    tls_lab_allow_private_networks: bool = False
    tls_lab_connect_timeout_seconds: float = Field(default=5.0, ge=0.5, le=30.0)

    auth_jwks_url: str | None = Field(
        default=None,
        max_length=1024,
        description="OIDC/IdP JWKS endpoint URL for RS256 bearer JWT verification.",
    )
    auth_issuer: str | None = Field(
        default=None,
        max_length=512,
        description="Expected JWT 'iss' claim for bearer authentication.",
    )
    auth_audience: str | None = Field(
        default=None,
        max_length=256,
        description="Expected JWT 'aud' claim for bearer authentication.",
    )
    auth_jwks_cache_ttl_seconds: int = Field(default=300, ge=30, le=86400)
    auth_jwks_timeout_seconds: float = Field(default=5.0, ge=0.5, le=30.0)
    auth_leeway_seconds: int = Field(default=30, ge=0, le=120)

    vault_storage_dir: str | None = Field(
        default=None,
        max_length=512,
        description="Dedicated local directory path for encrypted Vault ciphertext blobs.",
    )
    vault_kek_secret: SecretStr | None = Field(
        default=None,
        description="High-entropy KEK master wrapping secret (>= 32 chars) for env KMS backend.",
    )
    vault_max_file_bytes: int = Field(
        default=DEFAULT_VAULT_MAX_FILE_BYTES,
        ge=1024,
        le=64 * 1024 * 1024,
        description="Maximum plaintext file size allowed per encrypted Vault upload.",
    )

    @property
    def is_auth_configured(self) -> bool:
        """Return True only when JWKS URL, issuer, and audience are all configured."""
        return bool(self.auth_jwks_url and self.auth_issuer and self.auth_audience)

    @field_validator("api_v1_prefix")
    @classmethod
    def _validate_api_prefix(cls, value: str) -> str:
        if not value.startswith("/") or value.endswith("/"):
            raise ValueError("api_v1_prefix must start with '/' and not end with '/'")
        return value

    @field_validator("secret_key")
    @classmethod
    def _validate_secret_key(cls, value: SecretStr) -> SecretStr:
        raw = value.get_secret_value().strip()
        if len(raw) < 32:
            raise ValueError("secret_key must be at least 32 characters long")
        if raw.lower() in _WEAK_SECRET_VALUES or raw.lower().startswith("replace_with"):
            raise ValueError("secret_key must not use a known weak or placeholder value")
        return value

    @field_validator("vault_kek_secret")
    @classmethod
    def _validate_vault_kek_secret(cls, value: SecretStr | None) -> SecretStr | None:
        if value is None:
            return None
        raw = value.get_secret_value().strip()
        if not raw:
            return None
        if len(raw) < 32:
            raise ValueError("vault_kek_secret must be at least 32 characters long")
        if raw.lower() in _WEAK_SECRET_VALUES or raw.lower().startswith("replace_with"):
            raise ValueError("vault_kek_secret must not use a known weak or placeholder value")
        return value

    @field_validator("database_url")
    @classmethod
    def _validate_database_url(cls, value: SecretStr) -> SecretStr:
        raw = value.get_secret_value().strip()
        if not raw:
            raise ValueError("database_url must not be empty")
        parsed = urlsplit(raw)
        if parsed.scheme not in _ALLOWED_DB_SCHEMES:
            allowed = ", ".join(sorted(_ALLOWED_DB_SCHEMES))
            raise ValueError(f"database_url scheme must be one of: {allowed}")
        if not parsed.hostname:
            raise ValueError("database_url must include a valid database hostname")
        if "replace_with" in raw.lower():
            raise ValueError("database_url must not contain placeholder credentials")
        return value

    @field_validator("auth_jwks_url", "auth_issuer", "auth_audience", mode="before")
    @classmethod
    def _normalize_optional_auth_fields(cls, value: object) -> object:
        if value is None:
            return None
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return None
            if any(ch in value for ch in ("\r", "\n", "\x00")):
                raise ValueError("Authentication configuration must not contain control characters")
            return stripped
        return value

    @field_validator("auth_jwks_url")
    @classmethod
    def _validate_auth_jwks_url(cls, value: str | None) -> str | None:
        if value is None:
            return None
        parsed = urlsplit(value)
        if parsed.scheme not in {"https", "http"} or not parsed.hostname:
            raise ValueError("auth_jwks_url must be a valid HTTP(S) URL with a hostname")
        if parsed.username or parsed.password:
            raise ValueError("auth_jwks_url must not contain embedded credentials")
        return value

    @model_validator(mode="after")
    def _validate_cross_field_security(self) -> "Settings":
        auth_fields = (self.auth_jwks_url, self.auth_issuer, self.auth_audience)
        if any(auth_fields) and not all(auth_fields):
            raise ValueError(
                "auth_jwks_url, auth_issuer, and auth_audience must all be configured together"
            )
        if self.environment in {"staging", "production"}:
            if self.debug:
                raise ValueError("debug must be False in staging and production environments")
            if self.db_echo:
                raise ValueError("db_echo must be False in staging and production environments")
            if "*" in self.cors_allowed_origins:
                raise ValueError("wildcard '*' CORS origin is forbidden in staging and production")
            if any(urlsplit(origin).scheme != "https" for origin in self.cors_allowed_origins):
                raise ValueError("cors_allowed_origins must use https:// in staging and production")
            if "*" in self.trusted_hosts:
                raise ValueError(
                    "wildcard '*' trusted_hosts entry is forbidden in staging/production"
                )
            if self.auth_jwks_url is not None and urlsplit(self.auth_jwks_url).scheme != "https":
                raise ValueError("auth_jwks_url must use https in staging and production")
        if self.environment == "production":
            if self.log_format != "json":
                raise ValueError("log_format must be 'json' in production")
            if self.tls_lab_allow_private_networks:
                raise ValueError("tls_lab_allow_private_networks must be False in production")

        if self.cors_allow_credentials and "*" in self.cors_allowed_origins:
            raise ValueError("wildcard '*' CORS origin cannot be combined with allow_credentials")

        return self


def validate_production_startup(settings: Settings) -> None:
    """Fail closed when mandatory production security dependencies are missing or insecure."""
    if settings.environment != "production" or not settings.strict_startup_validation:
        return
    if not settings.is_auth_configured:
        raise ValueError(
            "Production startup blocked: QSHIELD_AUTH_JWKS_URL, QSHIELD_AUTH_ISSUER, and "
            "QSHIELD_AUTH_AUDIENCE must all be configured."
        )
    if settings.vault_kek_secret is None:
        raise ValueError("Production startup blocked: QSHIELD_VAULT_KEK_SECRET must be configured.")
    if not settings.vault_storage_dir or not settings.vault_storage_dir.strip():
        raise ValueError(
            "Production startup blocked: QSHIELD_VAULT_STORAGE_DIR must be configured."
        )
    if "testserver" in settings.trusted_hosts:
        raise ValueError("Production startup blocked: 'testserver' cannot be in trusted_hosts.")
    Path(settings.vault_storage_dir).resolve().mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached validated application settings."""
    return Settings()
