"""Knowledge base bundle schema validation and idempotent importer (FR-K-1, FR-K-4)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from tmp.core.common.exceptions import ValidationError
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
