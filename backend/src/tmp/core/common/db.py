"""SQLAlchemy engine, session management, and PostgreSQL RLS helpers.

Requirements: FR-A-6, NFR-14.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from tmp.core.common.exceptions import TenantContextError


class Base(DeclarativeBase):
    """Declarative base for core, LLM, and KB ORM models."""


def create_db_engine(database_url: str) -> Engine:
    """Create a SQLAlchemy engine for PostgreSQL."""
    if not database_url:
        raise ValueError("database_url must be configured")
    return create_engine(database_url, pool_pre_ping=True, future=True)


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    """Create a session factory bound to an engine."""
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def require_tenant_id(session: Session) -> uuid.UUID:
    """Extract the active tenant UUID from the current session context."""
    raw = session.info.get("tenant_id")
    if isinstance(raw, uuid.UUID):
        return raw
    raise TenantContextError("Session has no active tenant_id context")


@contextmanager
def tenant_session(
    session_factory: sessionmaker[Session],
    tenant_id: uuid.UUID,
    *,
    rls_role: str | None = "tmp_runtime",
) -> Iterator[Session]:
    """Open a transaction scoped to a tenant with PostgreSQL RLS enforced.

    Sets `LOCAL ROLE` to the non-superuser `tmp_runtime` role and binds `app.tenant_id`
    transaction-locally so Postgres RLS isolates all tenant tables.
    """
    session = session_factory()
    session.info["tenant_id"] = tenant_id
    try:
        if rls_role:
            session.execute(text(f"SET LOCAL ROLE {rls_role}"))
        session.execute(
            text("SELECT set_config('app.tenant_id', :tid, true)"),
            {"tid": str(tenant_id)},
        )
        yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


@contextmanager
def system_session(session_factory: sessionmaker[Session]) -> Iterator[Session]:
    """Open a privileged session for tenant creation and global catalog maintenance."""
    session = session_factory()
    try:
        yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
