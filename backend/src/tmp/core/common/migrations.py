"""Programmatic Alembic migration helpers for core and gated vuln schema groups.

Requirements: FR-A-6, NFR-14.
"""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config

from tmp.core.common.config import load_settings

BACKEND_ROOT = Path(__file__).resolve().parents[4]


def _make_config(ini_name: str, database_url: str) -> Config:
    ini_path = BACKEND_ROOT / ini_name
    cfg = Config(str(ini_path))
    cfg.set_main_option("sqlalchemy.url", database_url)
    return cfg


def upgrade_database(database_url: str, *, include_vuln: bool | None = None) -> None:
    """Apply core Alembic migrations and optionally the gated vuln migration group."""
    use_vuln = load_settings().features.vuln_context if include_vuln is None else include_vuln
    command.upgrade(_make_config("alembic.ini", database_url), "head")
    if use_vuln:
        command.upgrade(_make_config("alembic_vuln.ini", database_url), "head")


def downgrade_database(
    database_url: str,
    *,
    include_vuln: bool | None = None,
    revision: str = "base",
) -> None:
    """Roll back gated vuln migrations (if active) and core Alembic migrations."""
    use_vuln = load_settings().features.vuln_context if include_vuln is None else include_vuln
    if use_vuln:
        command.downgrade(_make_config("alembic_vuln.ini", database_url), revision)
    command.downgrade(_make_config("alembic.ini", database_url), revision)
