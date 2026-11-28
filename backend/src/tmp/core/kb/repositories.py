"""Repository for Knowledge Base sources, items, mappings, and rule packs.

Requirements: FR-K-1, FR-K-2, FR-K-4.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from tmp.core.kb.orm import KBItemORM, KBMappingORM, KBSourceORM, RulePackORM


class KBRepository:
    """Repository for global shared knowledge-base metadata and rule-pack manifests."""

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

    def list_sources(self) -> list[tuple[KBSourceORM, int]]:
        counts_rows = self._session.execute(
            select(KBItemORM.source_id, func.count(KBItemORM.code)).group_by(KBItemORM.source_id)
        ).all()
        counts = {str(src): int(cnt) for src, cnt in counts_rows}
        sources = list(
            self._session.scalars(select(KBSourceORM).order_by(KBSourceORM.id.asc())).all()
        )
        return [(s, counts.get(s.id, 0)) for s in sources]

    def upsert_item(
        self,
        *,
        source_id: str,
        code: str,
        title: str | None = None,
        body: dict[str, Any] | None = None,
    ) -> KBItemORM:
        existing = self._session.scalar(
            select(KBItemORM).where(KBItemORM.source_id == source_id, KBItemORM.code == code)
        )
        if existing is not None:
            existing.title = title
            existing.body = body
            self._session.flush()
            return existing
        row = KBItemORM(source_id=source_id, code=code, title=title, body=body)
        self._session.add(row)
        self._session.flush()
        return row

    def search_items(
        self,
        *,
        source_id: str | None = None,
        q: str | None = None,
        limit: int = 100,
    ) -> list[KBItemORM]:
        stmt = select(KBItemORM)
        if source_id:
            stmt = stmt.where(KBItemORM.source_id == source_id)
        if q:
            pattern = f"%{q.strip()}%"
            stmt = stmt.where(or_(KBItemORM.code.ilike(pattern), KBItemORM.title.ilike(pattern)))
        stmt = stmt.order_by(KBItemORM.source_id.asc(), KBItemORM.code.asc()).limit(
            max(1, min(limit, 500))
        )
        return list(self._session.scalars(stmt).all())

    def upsert_mapping(
        self,
        *,
        from_source: str,
        from_code: str,
        to_source: str,
        to_code: str,
        kind: str,
    ) -> KBMappingORM:
        existing = self._session.scalar(
            select(KBMappingORM).where(
                KBMappingORM.from_source == from_source,
                KBMappingORM.from_code == from_code,
                KBMappingORM.to_source == to_source,
                KBMappingORM.to_code == to_code,
                KBMappingORM.kind == kind,
            )
        )
        if existing is not None:
            return existing
        row = KBMappingORM(
            from_source=from_source,
            from_code=from_code,
            to_source=to_source,
            to_code=to_code,
            kind=kind,
        )
        self._session.add(row)
        self._session.flush()
        return row

    def list_mappings(
        self, *, from_source: str | None = None, from_code: str | None = None
    ) -> list[KBMappingORM]:
        stmt = select(KBMappingORM)
        if from_source:
            stmt = stmt.where(KBMappingORM.from_source == from_source)
        if from_code:
            stmt = stmt.where(KBMappingORM.from_code == from_code)
        stmt = stmt.order_by(
            KBMappingORM.from_source.asc(),
            KBMappingORM.from_code.asc(),
            KBMappingORM.to_source.asc(),
            KBMappingORM.to_code.asc(),
        )
        return list(self._session.scalars(stmt).all())

    def upsert_rule_pack(
        self,
        *,
        pack_id: str,
        version: str,
        manifest_hash: str,
        enabled: bool = True,
    ) -> RulePackORM:
        existing = self._session.scalar(
            select(RulePackORM).where(RulePackORM.id == pack_id, RulePackORM.version == version)
        )
        if existing is not None:
            existing.manifest_hash = manifest_hash
            existing.enabled = enabled
            self._session.flush()
            return existing
        row = RulePackORM(
            id=pack_id,
            version=version,
            manifest_hash=manifest_hash,
            enabled=enabled,
        )
        self._session.add(row)
        self._session.flush()
        return row

    def list_rule_packs(self) -> list[RulePackORM]:
        return list(
            self._session.scalars(
                select(RulePackORM).order_by(RulePackORM.id.asc(), RulePackORM.version.asc())
            ).all()
        )
