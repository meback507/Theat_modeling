"""Alembic environment supporting core and gated vuln migration groups.

Requirements: FR-A-6, NFR-14.
"""

from __future__ import annotations

import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import engine_from_config, pool

from tmp.core.common.config import load_settings
from tmp.core.common.db import Base
from tmp.core.kb import orm as _kb_orm  # noqa: F401
from tmp.core.llm import orm as _llm_orm  # noqa: F401
from tmp.core.model import orm as _model_orm  # noqa: F401

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name, disable_existing_loggers=False)

VERSION_TABLE = config.get_main_option("version_table", "alembic_version")
TARGET_METADATA = None if VERSION_TABLE == "alembic_version_vuln" else Base.metadata


def _resolve_url() -> str:
    configured = config.get_main_option("sqlalchemy.url")
    if configured:
        return configured
    env_url = os.environ.get("TMP_DATABASE_URL")
    if env_url:
        return env_url
    return load_settings().database_url


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode."""
    context.configure(
        url=_resolve_url(),
        target_metadata=TARGET_METADATA,
        literal_binds=True,
        version_table=VERSION_TABLE,
        dialect_opts={"paramstyle": "named"},
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Run migrations in 'online' mode."""
    section = config.get_section(config.config_ini_section, {})
    section["sqlalchemy.url"] = _resolve_url()
    connectable = engine_from_config(section, prefix="sqlalchemy.", poolclass=pool.NullPool)
    with connectable.connect() as connection:
        context.configure(
            connection=connection,
            target_metadata=TARGET_METADATA,
            version_table=VERSION_TABLE,
        )
        with context.begin_transaction():
            context.run_migrations()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
