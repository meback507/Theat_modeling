"""PostgreSQL testcontainers and tenant isolation fixtures for integration tests.

Requirements: FR-A-6, NFR-14.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from dataclasses import dataclass

import pytest
from sqlalchemy import Engine, text
from testcontainers.community.postgres import PostgresContainer

from tmp.core.common.db import create_db_engine, create_session_factory, system_session
from tmp.core.common.migrations import downgrade_database, upgrade_database
from tmp.core.model.repositories import TenantRepository


@dataclass(frozen=True)
class TenantPair:
    """Two isolated tenant IDs for cross-tenant security tests."""

    tenant_a: uuid.UUID
    tenant_b: uuid.UUID


@pytest.fixture(scope="session")
def postgres_url() -> Iterator[str]:
    """Provide an ephemeral PostgreSQL 16 database via testcontainers."""
    with PostgresContainer("postgres:16-alpine") as container:
        raw_url = container.get_connection_url()
        # Normalize SQLAlchemy driver prefix to psycopg v3
        if raw_url.startswith("postgresql+psycopg2://"):
            raw_url = raw_url.replace("postgresql+psycopg2://", "postgresql+psycopg://", 1)
        elif raw_url.startswith("postgresql://"):
            raw_url = raw_url.replace("postgresql://", "postgresql+psycopg://", 1)
        yield raw_url


@pytest.fixture()
def migrated_engine(postgres_url: str) -> Iterator[Engine]:
    """Reset schema cleanly before each test and apply core migrations."""
    downgrade_database(postgres_url, include_vuln=True, revision="base")
    upgrade_database(postgres_url, include_vuln=False)
    engine = create_db_engine(postgres_url)
    try:
        yield engine
    finally:
        engine.dispose()
        downgrade_database(postgres_url, include_vuln=True, revision="base")


@pytest.fixture()
def migrated_engine_with_vuln(postgres_url: str) -> Iterator[Engine]:
    """Reset schema cleanly and apply core + vuln migrations."""
    downgrade_database(postgres_url, include_vuln=True, revision="base")
    upgrade_database(postgres_url, include_vuln=True)
    engine = create_db_engine(postgres_url)
    try:
        yield engine
    finally:
        engine.dispose()
        downgrade_database(postgres_url, include_vuln=True, revision="base")


@pytest.fixture()
def tenant(migrated_engine: Engine) -> TenantPair:
    """Create two isolated tenants in the core database."""
    factory = create_session_factory(migrated_engine)
    with system_session(factory) as session:
        repo = TenantRepository(session)
        a = repo.create(name="tenant-alpha")
        b = repo.create(name="tenant-beta")
        session.commit()
        return TenantPair(tenant_a=a.id, tenant_b=b.id)


@pytest.fixture()
def tenant_with_vuln(migrated_engine_with_vuln: Engine) -> TenantPair:
    """Create two isolated tenants when vuln_context tables are enabled."""
    factory = create_session_factory(migrated_engine_with_vuln)
    with system_session(factory) as session:
        repo = TenantRepository(session)
        a = repo.create(name="tenant-alpha")
        b = repo.create(name="tenant-beta")
        session.commit()
        return TenantPair(tenant_a=a.id, tenant_b=b.id)


def list_public_tables(engine: Engine) -> set[str]:
    """Return user table names in the public schema."""
    with engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT tablename FROM pg_tables "
                "WHERE schemaname = 'public' AND tablename NOT LIKE 'alembic_%'"
            )
        ).fetchall()
    return {str(r[0]) for r in rows}
