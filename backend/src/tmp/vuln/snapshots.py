"""Immutable Vulnerability Context snapshot freezing & OTM parser (FR-X-4, FR-X-5).

Stores self-contained JSONB snapshots in `vuln_snapshots` (`platform_model`, `otm_import`,
or `none`) so subsequent canonical model edits never affect past mappings or decisions.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from typing import Any

import yaml

from tmp.core.common.exceptions import ValidationError


def compute_snapshot_hash(otm_doc: dict[str, Any]) -> str:
    """Compute a deterministic canonical SHA-256 content hash for a frozen snapshot."""
    canonical = json.dumps(otm_doc, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def parse_otm_snapshot(
    *,
    snapshot_id: uuid.UUID,
    filename: str,
    content: bytes,
    max_bytes: int = 20 * 1024 * 1024,
) -> tuple[dict[str, Any], str]:
    """Validate and freeze an uploaded OTM YAML/JSON file with deterministic node UUIDs."""
    if not content or not content.strip():
        raise ValidationError(f"OTM file '{filename}' is empty")
    if len(content) > max_bytes:
        raise ValidationError(f"OTM file '{filename}' exceeds maximum allowed size")

    try:
        raw_text = content.decode("utf-8")
        stripped = raw_text.lstrip()
        loaded = json.loads(raw_text) if stripped.startswith("{") else yaml.safe_load(raw_text)
    except (UnicodeDecodeError, json.JSONDecodeError, yaml.YAMLError) as exc:
        raise ValidationError(f"Malformed OTM file '{filename}'") from exc

    if not isinstance(loaded, dict):
        raise ValidationError(f"OTM file '{filename}' must parse to an object")
    if "otmVersion" not in loaded or not isinstance(loaded.get("project"), dict):
        raise ValidationError(
            f"OTM file '{filename}' must declare 'otmVersion' and a 'project' mapping"
        )

    doc: dict[str, Any] = json.loads(json.dumps(loaded, default=str))
    for section_key, default_type in (
        ("components", "component"),
        ("assets", "data_asset"),
        ("trustZones", "trust_boundary"),
    ):
        raw_items = doc.get(section_key)
        if raw_items is None:
            doc[section_key] = []
            continue
        if not isinstance(raw_items, list):
            raise ValidationError(f"OTM '{section_key}' must be a list")
        for idx, item in enumerate(raw_items):
            if not isinstance(item, dict):
                raise ValidationError(f"Invalid OTM entry at {section_key}[{idx}]")
            elem_id = str(item.get("id") or f"{section_key}_{idx}").strip()
            raw_attrs = item.get("attributes")
            attrs: dict[str, Any] = dict(raw_attrs) if isinstance(raw_attrs, dict) else {}
            raw_tmp = attrs.get("tmp")
            tmp_meta: dict[str, Any] = dict(raw_tmp) if isinstance(raw_tmp, dict) else {}
            stable_key = str(tmp_meta.get("stable_key") or elem_id).strip()
            node_id_str = str(tmp_meta.get("node_id") or "").strip()
            if not node_id_str:
                node_id_str = str(uuid.uuid5(snapshot_id, stable_key))
            tmp_meta["node_id"] = node_id_str
            tmp_meta["stable_key"] = stable_key
            tmp_meta.setdefault("node_type", str(item.get("type") or default_type))
            attrs["tmp"] = tmp_meta
            item["attributes"] = attrs

    return doc, compute_snapshot_hash(doc)


def build_none_snapshot(*, project_id: uuid.UUID | None = None) -> tuple[dict[str, Any], str]:
    """Create explicit no-architectural-context snapshot payload (FR-X-5)."""
    doc: dict[str, Any] = {
        "otmVersion": "0.2.0",
        "mode": "none",
        "banner": "No architectural context. Ranking uses exploit data only.",
        "project": {"id": str(project_id) if project_id else None, "name": "No Context"},
        "trustZones": [],
        "components": [],
        "assets": [],
        "dataflows": [],
        "threats": [],
    }
    return doc, compute_snapshot_hash(doc)
