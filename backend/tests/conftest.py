"""Shared pytest fixtures for Q-Shield Enterprise backend tests."""

import secrets

import pytest
from pydantic import SecretStr

from app.core.config import Settings


def make_test_settings(**overrides: object) -> Settings:
    """Create validated test settings using ephemeral non-hardcoded secrets."""
    random_secret = secrets.token_urlsafe(40)
    random_db_pass = secrets.token_urlsafe(24)
    defaults: dict[str, object] = {
        "environment": "test",
        "debug": False,
        "log_level": "INFO",
        "log_format": "json",
        "secret_key": SecretStr(random_secret),
        "database_url": SecretStr(
            f"postgresql+psycopg://test_user:{random_db_pass}@127.0.0.1:5432/qshield_test"
        ),
        "trusted_hosts": ["testserver", "localhost", "127.0.0.1"],
        "strict_startup_validation": False,
        "rate_limit_enabled": False,
    }
    defaults.update(overrides)
    return Settings.model_validate(defaults)


@pytest.fixture
def test_settings() -> Settings:
    """Provide isolated validated settings for a test case."""
    return make_test_settings()
