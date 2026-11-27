"""Repository for Knowledge Base sources, items, mappings, and rule packs.

Requirements: FR-K-1, FR-K-2.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from tmp.core.kb.orm import KBSourceORM


class KBRepository:
    """Repository for global shared knowledge-base metadata."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def upsert_source(
        self,
        *,
        id: str,
        name: str | None = None,
        version: str | None = None,
        license: str | None = None,
    ) -> KBSourceORM:
        existing = self._session.scalar(select(KBSourceORM).where(KBSourceORM.id == id))
        if existing is not None:
            existing.name = name
            existing.version = version
            existing.license = license
            self._session.flush()
            return existing
        row = KBSourceORM(id=id, name=name, version=version, license=license)
        self._session.add(row)
        self._session.flush()
        return row

    def get_source(self, source_id: str) -> KBSourceORM | None:
        return self._session.scalar(select(KBSourceORM).where(KBSourceORM.id == source_id))

    def list_sources(self) -> list[KBSourceORM]:
        return list(self._session.scalars(select(KBSourceORM)).all())
