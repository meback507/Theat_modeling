"""Read-only Knowledge Base & Rule Pack query service (`08-API-SPEC.md` §8).

Requirements: FR-K-1, FR-K-2, FR-K-4.
"""

from __future__ import annotations

import datetime as dt
import uuid
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy.orm import Session, sessionmaker

from tmp.core.common.db import system_session
from tmp.core.common.exceptions import ServiceUnavailableError
from tmp.core.kb.importer import (
    KBImportBundleInput,
    KBImportDiffReport,
    apply_kb_import,
    compute_kb_import_diff,
    default_kb_dir,
    import_builtin_kb,
    rollback_kb_import,
)
from tmp.core.kb.repositories import KBRepository
from tmp.core.kb.rules_loader import (
    SignedRulePackManifest,
    compute_rule_pack_manifests,
    default_rules_dir,
    load_all_starter_rules,
    sign_rule_pack_manifest,
    sync_rule_packs_to_db,
)


class KBSourceDTO(BaseModel):
    id: str
    name: str | None = None
    version: str | None = None
    license: str | None = None
    imported_at: dt.datetime | None = None
    item_count: int = 0


class KBItemDTO(BaseModel):
    source_id: str
    code: str
    title: str | None = None
    body: dict[str, Any] = Field(default_factory=dict)


class RulePackDTO(BaseModel):
    id: str
    version: str
    manifest_hash: str | None = None
    enabled: bool = True
    rule_count: int = 0


class KBQueryService:
    """DB-backed read and bootstrap service for KB catalogs and Rule Packs."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session] | None,
        kb_dir: Path | None = None,
        rules_dir: Path | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._kb_dir = kb_dir or default_kb_dir()
        self._rules_dir = rules_dir or default_rules_dir()

    def _require_factory(self) -> sessionmaker[Session]:
        if self._session_factory is None:
            raise ServiceUnavailableError("Database is not configured")
        return self._session_factory

    def list_sources(self) -> list[KBSourceDTO]:
        with system_session(self._require_factory()) as session:
            repo = KBRepository(session)
            rows = repo.list_sources()
            if not rows and self._kb_dir.is_dir():
                import_builtin_kb(session=session, kb_dir=self._kb_dir)
                session.commit()
                rows = repo.list_sources()
            return [
                KBSourceDTO(
                    id=src.id,
                    name=src.name,
                    version=src.version,
                    license=src.license,
                    imported_at=src.imported_at,
                    item_count=count,
                )
                for src, count in rows
            ]

    def search_items(
        self, *, source: str | None = None, q: str | None = None, limit: int = 100
    ) -> list[KBItemDTO]:
        with system_session(self._require_factory()) as session:
            repo = KBRepository(session)
            if not repo.list_sources() and self._kb_dir.is_dir():
                import_builtin_kb(session=session, kb_dir=self._kb_dir)
                session.commit()
            rows = repo.search_items(source_id=source, q=q, limit=limit)
            return [
                KBItemDTO(
                    source_id=r.source_id,
                    code=r.code,
                    title=r.title,
                    body=dict(r.body) if isinstance(r.body, dict) else {},
                )
                for r in rows
            ]

    def list_rule_packs(self) -> list[RulePackDTO]:
        rules = load_all_starter_rules(self._rules_dir)
        manifests = compute_rule_pack_manifests(rules)
        counts = {p.id: p.rule_count for p in manifests.packs}
        with system_session(self._require_factory()) as session:
            sync_rule_packs_to_db(session=session, manifests=manifests)
            session.commit()
            rows = KBRepository(session).list_rule_packs()
            return [
                RulePackDTO(
                    id=r.id,
                    version=r.version,
                    manifest_hash=r.manifest_hash,
                    enabled=bool(r.enabled) if r.enabled is not None else True,
                    rule_count=counts.get(r.id, 0),
                )
                for r in rows
            ]

    def import_bundles(
        self,
        *,
        bundles: list[KBImportBundleInput],
        dry_run: bool = True,
        replace_source: bool = True,
        actor_user_id: uuid.UUID | None = None,
    ) -> KBImportDiffReport:
        """Preview KB update diffs (`dry_run=True`) or apply reversibly (`FR-K-5`)."""
        seed_bundles = [b.to_seed_bundle() for b in bundles]
        with system_session(self._require_factory()) as session:
            if dry_run:
                return compute_kb_import_diff(
                    session=session,
                    bundles=seed_bundles,
                    replace_source=replace_source,
                )
            report = apply_kb_import(
                session=session,
                bundles=seed_bundles,
                actor_user_id=actor_user_id,
                replace_source=replace_source,
            )
            session.commit()
            return report

    def rollback_import(self, *, revision_id: uuid.UUID) -> KBImportDiffReport:
        """Revert an applied KB import revision back to prior items and mappings (`FR-K-5`)."""
        with system_session(self._require_factory()) as session:
            report = rollback_kb_import(session=session, revision_id=revision_id)
            session.commit()
            return report

    def get_signed_rule_pack_manifest(
        self,
        *,
        hmac_key: bytes,
        signer_id: str = "platform-default",
    ) -> SignedRulePackManifest:
        """Compute active rule-pack manifests and return HMAC-SHA256 signed envelope (FR-K-3)."""
        rules = load_all_starter_rules(self._rules_dir)
        manifests = compute_rule_pack_manifests(rules)
        return sign_rule_pack_manifest(manifests, hmac_key=hmac_key, signer_id=signer_id)
