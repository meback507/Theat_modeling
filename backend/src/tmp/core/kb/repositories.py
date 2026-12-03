"""Repository for Knowledge Base sources, items, mappings, revisions, rule packs, and drafts.

Requirements: FR-K-1, FR-K-2, FR-K-4, FR-K-5, FR-C-14.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session

from tmp.core.kb.orm import (
    DraftRuleORM,
    KBImportRevisionORM,
    KBItemORM,
    KBMappingORM,
    KBSourceORM,
    RulePackORM,
)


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

    def list_items_for_source(self, source_id: str) -> list[KBItemORM]:
        return list(
            self._session.scalars(
                select(KBItemORM)
                .where(KBItemORM.source_id == source_id)
                .order_by(KBItemORM.code.asc())
            ).all()
        )

    def delete_item(self, *, source_id: str, code: str) -> None:
        self._session.execute(
            delete(KBItemORM).where(KBItemORM.source_id == source_id, KBItemORM.code == code)
        )
        self._session.flush()

    def delete_mapping(
        self,
        *,
        from_source: str,
        from_code: str,
        to_source: str,
        to_code: str,
        kind: str,
    ) -> None:
        self._session.execute(
            delete(KBMappingORM).where(
                KBMappingORM.from_source == from_source,
                KBMappingORM.from_code == from_code,
                KBMappingORM.to_source == to_source,
                KBMappingORM.to_code == to_code,
                KBMappingORM.kind == kind,
            )
        )
        self._session.flush()

    def create_import_revision(
        self,
        *,
        actor_user_id: uuid.UUID | None,
        sources_summary: list[dict[str, Any]],
        diff_summary: dict[str, Any],
        previous_bundles: list[dict[str, Any]],
    ) -> KBImportRevisionORM:
        row = KBImportRevisionORM(
            actor_user_id=actor_user_id,
            sources_summary=sources_summary,
            diff_summary=diff_summary,
            previous_bundles=previous_bundles,
        )
        self._session.add(row)
        self._session.flush()
        return row

    def get_import_revision(self, revision_id: uuid.UUID) -> KBImportRevisionORM | None:
        return self._session.scalar(
            select(KBImportRevisionORM).where(KBImportRevisionORM.id == revision_id)
        )

    def mark_revision_rolled_back(
        self, *, revision: KBImportRevisionORM, at: dt.datetime
    ) -> KBImportRevisionORM:
        revision.rolled_back_at = at
        self._session.flush()
        return revision

    def create_draft_rule(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID | None,
        rule_id: str,
        pack: str,
        title: str,
        rule_yaml: str,
        positive_cases: list[dict[str, Any]],
        negative_cases: list[dict[str, Any]],
        rationale: str,
        source_fact_key: str | None,
        evidence_refs: list[dict[str, Any]],
        status: str,
        tests_passed: bool,
        test_results: dict[str, Any],
        proposed_by: uuid.UUID | None,
    ) -> DraftRuleORM:
        row = DraftRuleORM(
            tenant_id=tenant_id,
            project_id=project_id,
            rule_id=rule_id,
            pack=pack,
            title=title,
            rule_yaml=rule_yaml,
            positive_cases=positive_cases,
            negative_cases=negative_cases,
            rationale=rationale,
            source_fact_key=source_fact_key,
            evidence_refs=evidence_refs,
            status=status,
            tests_passed=tests_passed,
            test_results=test_results,
            proposed_by=proposed_by,
        )
        self._session.add(row)
        self._session.flush()
        return row

    def get_draft_rule(self, draft_id: uuid.UUID) -> DraftRuleORM | None:
        return self._session.scalar(select(DraftRuleORM).where(DraftRuleORM.id == draft_id))

    def get_draft_rule_by_rule_id(self, rule_id: str) -> DraftRuleORM | None:
        return self._session.scalar(select(DraftRuleORM).where(DraftRuleORM.rule_id == rule_id))

    def list_draft_rules(
        self, *, status: str | None = None, project_id: uuid.UUID | None = None
    ) -> list[DraftRuleORM]:
        stmt = select(DraftRuleORM)
        if status:
            stmt = stmt.where(DraftRuleORM.status == status)
        if project_id is not None:
            stmt = stmt.where(DraftRuleORM.project_id == project_id)
        stmt = stmt.order_by(DraftRuleORM.created_at.desc(), DraftRuleORM.rule_id.asc())
        return list(self._session.scalars(stmt).all())

    def list_approved_draft_rules(self) -> list[DraftRuleORM]:
        """Return only human-approved, test-passing draft rules under current tenant RLS."""
        return list(
            self._session.scalars(
                select(DraftRuleORM)
                .where(
                    DraftRuleORM.status == "approved",
                    DraftRuleORM.tests_passed.is_(True),
                    DraftRuleORM.approved_by.is_not(None),
                )
                .order_by(DraftRuleORM.rule_id.asc())
            ).all()
        )
