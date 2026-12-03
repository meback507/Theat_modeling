"""KB bundle schema validation, dry-run diff, and reversible importer (FR-K-1, FR-K-4, FR-K-5)."""

from __future__ import annotations

import datetime as dt
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete
from sqlalchemy.orm import Session

from tmp.core.common.exceptions import ConflictError, NotFoundError, ValidationError
from tmp.core.kb.orm import KBSourceORM
from tmp.core.kb.repositories import KBRepository

MAX_KB_TITLE_CHARS = 240
MAX_KB_SUMMARY_CHARS = 500


class KBSourceSpec(BaseModel):
    """Metadata describing an imported KB catalog and its license (FR-K-4)."""

    model_config = ConfigDict(frozen=True)

    id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    version: str = ""
    license: str = ""


class KBItemSpec(BaseModel):
    """Compact identifier + short paraphrased summary for a KB catalog item."""

    model_config = ConfigDict(frozen=True)

    code: str = Field(min_length=1)
    title: str = Field(min_length=1)
    body: dict[str, Any] = Field(default_factory=dict)


class KBMappingSpec(BaseModel):
    """Directed relationship mapping between codes across KB catalogs."""

    model_config = ConfigDict(frozen=True)

    from_source: str = Field(min_length=1)
    from_code: str = Field(min_length=1)
    to_source: str = Field(min_length=1)
    to_code: str = Field(min_length=1)
    kind: str = Field(min_length=1)


class KBSeedBundle(BaseModel):
    """Typed import bundle holding a KB source, concise items, and cross-mappings."""

    model_config = ConfigDict(frozen=True)

    source: KBSourceSpec
    items: list[KBItemSpec] = Field(default_factory=list)
    mappings: list[KBMappingSpec] = Field(default_factory=list)


class KBImportSummary(BaseModel):
    """Counts recorded after importing one or more KB bundles."""

    sources_upserted: int = 0
    items_upserted: int = 0
    mappings_upserted: int = 0


class KBImportBundleInput(BaseModel):
    """API/UI bundle payload reusing canonical KBSeedBundle structure (FR-K-5)."""

    source: KBSourceSpec
    items: list[KBItemSpec] = Field(default_factory=list)
    mappings: list[KBMappingSpec] = Field(default_factory=list)

    def to_seed_bundle(self) -> KBSeedBundle:
        return KBSeedBundle(source=self.source, items=self.items, mappings=self.mappings)


class KBSourceDiff(BaseModel):
    """Per-source delta produced by dry-run or apply KB import (FR-K-5)."""

    source_id: str
    previous_version: str | None = None
    incoming_version: str
    source_changed: bool = False
    items_added: list[str] = Field(default_factory=list)
    items_updated: list[str] = Field(default_factory=list)
    items_removed: list[str] = Field(default_factory=list)
    items_unchanged_count: int = 0
    mappings_added_count: int = 0
    mappings_removed_count: int = 0
    mappings_unchanged_count: int = 0


class KBImportDiffReport(BaseModel):
    """Aggregate KB dry-run or applied revision report (FR-K-5)."""

    dry_run: bool
    applied: bool
    revision_id: uuid.UUID | None = None
    diffs: list[KBSourceDiff] = Field(default_factory=list)


def default_kb_dir() -> Path:
    """Return built-in backend/kb directory."""
    return Path(__file__).resolve().parents[4] / "kb"


def validate_kb_bundle(bundle: KBSeedBundle) -> None:
    """Enforce license/version presence and reject pasted copyrighted prose (FR-K-4)."""
    if not bundle.source.version.strip():
        raise ValidationError(f"KB source '{bundle.source.id}' must record a non-empty version")
    if not bundle.source.license.strip():
        raise ValidationError(f"KB source '{bundle.source.id}' must record a non-empty license")

    for item in bundle.items:
        if len(item.title) > MAX_KB_TITLE_CHARS:
            raise ValidationError(
                f"KB item '{bundle.source.id}:{item.code}' title exceeds {MAX_KB_TITLE_CHARS} chars"
            )
        summary = item.body.get("summary")
        if isinstance(summary, str) and len(summary) > MAX_KB_SUMMARY_CHARS:
            raise ValidationError(
                f"KB item '{bundle.source.id}:{item.code}' summary exceeds "
                f"{MAX_KB_SUMMARY_CHARS} chars; store concise codes and titles only"
            )


def load_builtin_kb_bundles(kb_dir: Path | None = None) -> list[KBSeedBundle]:
    """Load and validate all YAML KB seed bundles from kb_dir."""
    root = kb_dir or default_kb_dir()
    if not root.is_dir():
        return []

    bundles: list[KBSeedBundle] = []
    for path in sorted([*root.glob("*.yaml"), *root.glob("*.yml")]):
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if raw is None:
            continue
        if isinstance(raw, dict) and "bundles" in raw:
            entries = raw["bundles"]
        else:
            entries = [raw]
        if not isinstance(entries, list):
            raise ValidationError(f"Invalid KB seed structure in {path.name}")
        for entry in entries:
            bundle = KBSeedBundle.model_validate(entry)
            validate_kb_bundle(bundle)
            bundles.append(bundle)
    return bundles


def import_kb_bundle(*, session: Session, bundle: KBSeedBundle) -> KBImportSummary:
    """Idempotently upsert one KB bundle into kb_sources, kb_items, and kb_mappings."""
    validate_kb_bundle(bundle)
    repo = KBRepository(session)
    repo.upsert_source(
        id=bundle.source.id,
        name=bundle.source.name,
        version=bundle.source.version,
        license=bundle.source.license,
    )
    items_count = 0
    for item in bundle.items:
        repo.upsert_item(
            source_id=bundle.source.id,
            code=item.code,
            title=item.title,
            body=dict(item.body),
        )
        items_count += 1

    mappings_count = 0
    for mapping in bundle.mappings:
        repo.upsert_mapping(
            from_source=mapping.from_source,
            from_code=mapping.from_code,
            to_source=mapping.to_source,
            to_code=mapping.to_code,
            kind=mapping.kind,
        )
        mappings_count += 1

    return KBImportSummary(
        sources_upserted=1,
        items_upserted=items_count,
        mappings_upserted=mappings_count,
    )


def import_builtin_kb(*, session: Session, kb_dir: Path | None = None) -> KBImportSummary:
    """Import all validated starter KB bundles cleanly into the database."""
    bundles = load_builtin_kb_bundles(kb_dir)
    total = KBImportSummary()
    for bundle in bundles:
        res = import_kb_bundle(session=session, bundle=bundle)
        total.sources_upserted += res.sources_upserted
        total.items_upserted += res.items_upserted
        total.mappings_upserted += res.mappings_upserted
    return total


@dataclass(frozen=True)
class _PlannedSourceDelta:
    diff: KBSourceDiff
    bundle: KBSeedBundle
    existing_existed: bool
    previous_snapshot: dict[str, Any] | None
    removed_item_codes: tuple[str, ...]
    added_mappings: tuple[KBMappingSpec, ...]
    removed_mappings: tuple[tuple[str, str, str, str, str], ...]


def _mapping_key(m: KBMappingSpec) -> tuple[str, str, str, str, str]:
    return (m.from_source, m.from_code, m.to_source, m.to_code, m.kind)


def _plan_source_delta(
    *,
    repo: KBRepository,
    bundle: KBSeedBundle,
    replace_source: bool,
) -> _PlannedSourceDelta:
    validate_kb_bundle(bundle)
    sid = bundle.source.id
    prev_src = repo.get_source(sid)
    prev_items = repo.list_items_for_source(sid)
    prev_mappings = repo.list_mappings(from_source=sid)

    prev_item_map = {item.code: item for item in prev_items}
    incoming_item_map = {item.code: item for item in bundle.items}

    items_added: list[str] = []
    items_updated: list[str] = []
    items_unchanged = 0
    for code in sorted(incoming_item_map):
        inc = incoming_item_map[code]
        old = prev_item_map.get(code)
        if old is None:
            items_added.append(code)
        elif (old.title or "") != inc.title or dict(old.body or {}) != dict(inc.body):
            items_updated.append(code)
        else:
            items_unchanged += 1

    removed_codes = (
        tuple(sorted(c for c in prev_item_map if c not in incoming_item_map))
        if replace_source
        else ()
    )

    prev_map_keys = {
        (m.from_source, m.from_code, m.to_source, m.to_code, m.kind) for m in prev_mappings
    }
    incoming_map_by_key = {_mapping_key(m): m for m in bundle.mappings}
    added_mappings = tuple(
        incoming_map_by_key[k] for k in sorted(incoming_map_by_key) if k not in prev_map_keys
    )
    removed_mappings = (
        tuple(sorted(k for k in prev_map_keys if k not in incoming_map_by_key))
        if replace_source
        else ()
    )
    unchanged_mappings = sum(1 for k in incoming_map_by_key if k in prev_map_keys)

    prev_snapshot: dict[str, Any] | None = None
    if prev_src is not None:
        prev_snapshot = {
            "source": {
                "id": prev_src.id,
                "name": prev_src.name or prev_src.id,
                "version": prev_src.version or "",
                "license": prev_src.license or "",
            },
            "items": [
                {
                    "code": it.code,
                    "title": it.title or it.code,
                    "body": dict(it.body or {}),
                }
                for it in prev_items
            ],
            "mappings": [
                {
                    "from_source": mp.from_source,
                    "from_code": mp.from_code,
                    "to_source": mp.to_source,
                    "to_code": mp.to_code,
                    "kind": mp.kind,
                }
                for mp in prev_mappings
            ],
        }

    src_changed = prev_src is None or (
        (prev_src.version or "") != bundle.source.version
        or (prev_src.name or "") != bundle.source.name
        or (prev_src.license or "") != bundle.source.license
    )
    diff = KBSourceDiff(
        source_id=sid,
        previous_version=prev_src.version if prev_src is not None else None,
        incoming_version=bundle.source.version,
        source_changed=src_changed,
        items_added=items_added,
        items_updated=items_updated,
        items_removed=list(removed_codes),
        items_unchanged_count=items_unchanged,
        mappings_added_count=len(added_mappings),
        mappings_removed_count=len(removed_mappings),
        mappings_unchanged_count=unchanged_mappings,
    )
    return _PlannedSourceDelta(
        diff=diff,
        bundle=bundle,
        existing_existed=prev_src is not None,
        previous_snapshot=prev_snapshot,
        removed_item_codes=removed_codes,
        added_mappings=added_mappings,
        removed_mappings=removed_mappings,
    )


def compute_kb_import_diff(
    *,
    session: Session,
    bundles: list[KBSeedBundle],
    replace_source: bool = True,
) -> KBImportDiffReport:
    """Preview KB source/item/mapping deltas without mutating DB state (FR-K-5)."""
    if not bundles:
        raise ValidationError("At least one KB bundle is required")
    repo = KBRepository(session)
    plans = [
        _plan_source_delta(repo=repo, bundle=bundle, replace_source=replace_source)
        for bundle in bundles
    ]
    return KBImportDiffReport(
        dry_run=True,
        applied=False,
        revision_id=None,
        diffs=[p.diff for p in plans],
    )


def _apply_planned_deltas(*, session: Session, plans: list[_PlannedSourceDelta]) -> None:
    repo = KBRepository(session)
    for plan in plans:
        for mk in plan.removed_mappings:
            repo.delete_mapping(
                from_source=mk[0],
                from_code=mk[1],
                to_source=mk[2],
                to_code=mk[3],
                kind=mk[4],
            )
        for code in plan.removed_item_codes:
            repo.delete_item(source_id=plan.bundle.source.id, code=code)
        import_kb_bundle(session=session, bundle=plan.bundle)


def apply_kb_import(
    *,
    session: Session,
    bundles: list[KBSeedBundle],
    actor_user_id: uuid.UUID | None,
    replace_source: bool = True,
) -> KBImportDiffReport:
    """Validate, record reversible previous snapshot, and apply KB updates atomically (FR-K-5)."""
    if not bundles:
        raise ValidationError("At least one KB bundle is required")
    repo = KBRepository(session)
    plans = [
        _plan_source_delta(repo=repo, bundle=bundle, replace_source=replace_source)
        for bundle in bundles
    ]
    previous_bundles = [
        {
            "source_id": p.diff.source_id,
            "existed": p.existing_existed,
            "bundle": p.previous_snapshot,
        }
        for p in plans
    ]
    diff_summary = {
        "sources": [p.diff.model_dump(mode="json") for p in plans],
    }
    rev = repo.create_import_revision(
        actor_user_id=actor_user_id,
        sources_summary=[
            {
                "source_id": p.diff.source_id,
                "previous_version": p.diff.previous_version,
                "incoming_version": p.diff.incoming_version,
            }
            for p in plans
        ],
        diff_summary=diff_summary,
        previous_bundles=previous_bundles,
    )
    _apply_planned_deltas(session=session, plans=plans)
    return KBImportDiffReport(
        dry_run=False,
        applied=True,
        revision_id=rev.id,
        diffs=[p.diff for p in plans],
    )


def rollback_kb_import(
    *,
    session: Session,
    revision_id: uuid.UUID,
) -> KBImportDiffReport:
    """Revert an applied KB import revision back to its captured previous bundles (FR-K-5)."""
    repo = KBRepository(session)
    rev = repo.get_import_revision(revision_id)
    if rev is None:
        raise NotFoundError(f"KB import revision {revision_id} was not found")
    if rev.rolled_back_at is not None:
        raise ConflictError(f"KB import revision {revision_id} was already rolled back")

    diffs: list[KBSourceDiff] = []
    for entry in rev.previous_bundles:
        sid = str(entry.get("source_id") or "")
        existed = bool(entry.get("existed", False))
        prev_bundle_raw = entry.get("bundle")
        if existed and isinstance(prev_bundle_raw, dict):
            prev_bundle = KBSeedBundle.model_validate(prev_bundle_raw)
            plan = _plan_source_delta(repo=repo, bundle=prev_bundle, replace_source=True)
            _apply_planned_deltas(session=session, plans=[plan])
            diffs.append(plan.diff)
        elif sid:
            cur_src = repo.get_source(sid)
            prev_items = [it.code for it in repo.list_items_for_source(sid)]
            prev_maps = repo.list_mappings(from_source=sid)
            for mp in prev_maps:
                repo.delete_mapping(
                    from_source=mp.from_source,
                    from_code=mp.from_code,
                    to_source=mp.to_source,
                    to_code=mp.to_code,
                    kind=mp.kind,
                )
            for code in prev_items:
                repo.delete_item(source_id=sid, code=code)
            if cur_src is not None:
                session.execute(delete(KBSourceORM).where(KBSourceORM.id == sid))
                session.flush()
            diffs.append(
                KBSourceDiff(
                    source_id=sid,
                    previous_version=cur_src.version if cur_src is not None else None,
                    incoming_version="removed",
                    source_changed=cur_src is not None,
                    items_removed=prev_items,
                    mappings_removed_count=len(prev_maps),
                )
            )

    repo.mark_revision_rolled_back(revision=rev, at=dt.datetime.now(dt.UTC))
    return KBImportDiffReport(
        dry_run=False,
        applied=True,
        revision_id=rev.id,
        diffs=diffs,
    )
