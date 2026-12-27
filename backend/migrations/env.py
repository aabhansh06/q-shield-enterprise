"""Alembic migration environment configured from validated Settings."""

from logging.config import fileConfig

from alembic import context
from sqlalchemy import create_engine, pool

from app.core.config import get_settings
from app.db.base import Base
from app.modules.administration import models as _administration_models  # noqa: F401
from app.modules.audit import models as _audit_models  # noqa: F401
from app.modules.communications import models as _communications_models  # noqa: F401
from app.modules.crypto_engine import models as _crypto_engine_models  # noqa: F401
from app.modules.discovery import models as _discovery_models  # noqa: F401
from app.modules.migration_engine import models as _migration_engine_models  # noqa: F401
from app.modules.reporting import models as _reporting_models  # noqa: F401
from app.modules.risk_engine import models as _risk_engine_models  # noqa: F401
from app.modules.vault import models as _vault_models  # noqa: F401

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

target_metadata = Base.metadata


def _get_database_url() -> str:
    return get_settings().database_url.get_secret_value()


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode."""
    context.configure(
        url=_get_database_url(),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
        compare_server_default=True,
    )

    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode."""
    connectable = create_engine(
        _get_database_url(),
        poolclass=pool.NullPool,
        pool_pre_ping=True,
    )

    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=target_metadata,
            compare_type=True,
            compare_server_default=True,
        )

        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
