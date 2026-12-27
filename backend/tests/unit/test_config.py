"""Unit tests for validated environment configuration."""

import secrets

import pytest
from pydantic import SecretStr, ValidationError

from app.core.config import Settings
from tests.conftest import make_test_settings

pytestmark = pytest.mark.unit


def test_settings_mask_secrets_in_repr() -> None:
    secret = secrets.token_urlsafe(36)
    db_pass = secrets.token_urlsafe(20)
    cfg = make_test_settings(
        secret_key=SecretStr(secret),
        database_url=SecretStr(f"postgresql+psycopg://app:{db_pass}@db.local:5432/qshield"),
    )

    rendered = f"{cfg!r} {cfg!s}"
    assert secret not in rendered
    assert db_pass not in rendered


def test_settings_reject_missing_required_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("QSHIELD_SECRET_KEY", raising=False)
    monkeypatch.delenv("QSHIELD_DATABASE_URL", raising=False)

    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_settings_reject_short_or_placeholder_secret_key() -> None:
    with pytest.raises(ValidationError):
        make_test_settings(secret_key=SecretStr("too-short"))

    with pytest.raises(ValidationError):
        make_test_settings(secret_key=SecretStr("replace_with_at_least_32_char_random_secret"))


def test_settings_enforce_postgresql_dsn() -> None:
    with pytest.raises(ValidationError):
        make_test_settings(database_url=SecretStr("sqlite:///./local.db"))

    with pytest.raises(ValidationError):
        make_test_settings(database_url=SecretStr("mysql://user:pass@localhost:3306/db"))


def test_settings_forbid_insecure_production_flags() -> None:
    with pytest.raises(ValidationError):
        make_test_settings(environment="production", debug=True)

    with pytest.raises(ValidationError):
        make_test_settings(environment="staging", db_echo=True)

    with pytest.raises(ValidationError):
        make_test_settings(environment="production", cors_allowed_origins=["*"])


def test_settings_forbid_wildcard_cors_with_credentials() -> None:
    with pytest.raises(ValidationError):
        make_test_settings(
            environment="development",
            cors_allowed_origins=["*"],
            cors_allow_credentials=True,
        )


def test_settings_validate_auth_jwks_configuration() -> None:
    unconfigured = make_test_settings()
    assert unconfigured.is_auth_configured is False

    # Partial auth configuration fails closed.
    with pytest.raises(ValidationError):
        make_test_settings(auth_jwks_url="https://idp.example.com/.well-known/jwks.json")

    # Non-HTTP(S) and embedded credentials are rejected.
    with pytest.raises(ValidationError):
        make_test_settings(
            auth_jwks_url="file:///etc/jwks.json",
            auth_issuer="https://idp.example.com/",
            auth_audience="q-shield-api",
        )
    with pytest.raises(ValidationError):
        make_test_settings(
            auth_jwks_url="https://user:pass@idp.example.com/.well-known/jwks.json",
            auth_issuer="https://idp.example.com/",
            auth_audience="q-shield-api",
        )

    # Staging/production forbid non-TLS JWKS URLs.
    with pytest.raises(ValidationError):
        make_test_settings(
            environment="production",
            auth_jwks_url="http://idp.example.com/.well-known/jwks.json",
            auth_issuer="https://idp.example.com/",
            auth_audience="q-shield-api",
        )

    configured = make_test_settings(
        environment="production",
        auth_jwks_url="https://idp.example.com/.well-known/jwks.json",
        auth_issuer="https://idp.example.com/",
        auth_audience="q-shield-api",
    )
    assert configured.is_auth_configured is True


def test_settings_max_request_body_bytes_defaults_and_bounds() -> None:
    default_cfg = make_test_settings()
    assert default_cfg.max_request_body_bytes == 10 * 1024 * 1024

    min_cfg = make_test_settings(max_request_body_bytes=1024)
    assert min_cfg.max_request_body_bytes == 1024

    with pytest.raises(ValidationError):
        make_test_settings(max_request_body_bytes=1023)

    with pytest.raises(ValidationError):
        make_test_settings(max_request_body_bytes=(100 * 1024 * 1024) + 1)
