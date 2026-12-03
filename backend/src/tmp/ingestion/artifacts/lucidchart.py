"""Lucidchart JSON, .lucid archive, and CSV diagram export parser (FR-D-4).

Requirements: FR-D-4, FR-M-1, FR-M-2, AGENTS.md Rules 1, 2, 5.
"""

from __future__ import annotations

import csv
import io
import json
import re
from typing import Any

from tmp.core.common.exceptions import ValidationError
from tmp.ingestion.artifacts.models import (
    DEFAULT_MAX_ARTIFACT_BYTES,
    ArtifactEvidenceSpec,
    ArtifactParseResult,
    ParsedArtifactNode,
    UnresolvedArtifactShape,
    classify_known_element_token,
    finalize_diagram_elements,
    layer_for_node_type,
    make_unresolved_node_and_fact,
    safe_read_zip_entries,
)


def _classify_lucid_shape(*tokens: str) -> tuple[str | None, str]:
    non_empty = [t.strip() for t in tokens if t and t.strip()]
    for tok in non_empty:
        direct = classify_known_element_token(tok)
        if direct is not None:
            return direct, tok
        parts = [p for p in re.split(r"[.\s:/_-]+", tok.lower()) if p]
        for part in reversed(parts):
            matched = classify_known_element_token(part)
            if matched is not None:
                return matched, tok
    return None, (non_empty[0] if non_empty else "unknown_lucid_shape")


def _extract_text_value(item: dict[str, Any], default: str) -> str:
    for key in ("text", "label", "title", "name"):
        val = item.get(key)
        if isinstance(val, str) and val.strip():
            return " ".join(val.split())
        if isinstance(val, dict) and isinstance(val.get("text"), str):
            txt = " ".join(str(val["text"]).split())
            if txt:
                return txt
    return default


def _parse_lucid_json_doc(
    doc: dict[str, Any],
    *,
    filename: str,
) -> ArtifactParseResult:
    pages_raw = doc.get("pages")
    pages: list[dict[str, Any]]
    if isinstance(pages_raw, list) and pages_raw:
        pages = [p for p in pages_raw if isinstance(p, dict)]
    elif isinstance(doc.get("shapes"), list) or isinstance(doc.get("lines"), list):
        pages = [doc]
    else:
        raise ValidationError(
            f"Lucidchart JSON '{filename}' must contain 'pages' or 'shapes'/'lines'"
        )

    nodes: list[ParsedArtifactNode] = []
    raw_edges: list[tuple[str, str, str, str, dict[str, Any], ArtifactEvidenceSpec]] = []
    unresolved: list[UnresolvedArtifactShape] = []
    facts: list[Any] = []

    for page in pages:
        for shape in page.get("shapes") or []:
            if not isinstance(shape, dict):
                continue
            sid = str(shape.get("id") or "").strip()
            if not sid:
                continue
            label = _extract_text_value(shape, sid)
            parent_raw = (
                shape.get("containedBy")
                or shape.get("parentId")
                or shape.get("parent")
                or shape.get("groupId")
            )
            parent_id = str(parent_raw).strip() if parent_raw else None
            raw_custom = shape.get("customData")
            custom: dict[str, Any] = raw_custom if isinstance(raw_custom, dict) else {}
            type_hint = str(
                custom.get("element_type")
                or shape.get("class")
                or shape.get("shapeType")
                or shape.get("shape")
                or shape.get("type")
                or shape.get("name")
                or ""
            )
            node_type, raw_shape = _classify_lucid_shape(type_hint)
            if node_type is None:
                unk, unk_node, unk_fact = make_unresolved_node_and_fact(
                    filename=filename,
                    element_id=sid,
                    label=label,
                    raw_shape=raw_shape,
                    reason=f"Unrecognized Lucidchart shape '{raw_shape}'",
                    extractor="artifact:lucidchart",
                    searched=("lucid.class", "lucid.shapeType", "lucid.customData"),
                    parent_identity=parent_id,
                    excerpt=f"Lucid shape id={sid} class={raw_shape!r} label={label!r}",
                )
                unresolved.append(unk)
                nodes.append(unk_node)
                facts.append(unk_fact)
                continue

            ev = ArtifactEvidenceSpec(
                kind="diagram",
                ref=f"{filename}#{sid}",
                element_id=sid,
                excerpt=f"Lucid shape id={sid} ({node_type}): {label}",
            )
            nodes.append(
                ParsedArtifactNode(
                    stable_identity=sid,
                    node_type=node_type,
                    name=label,
                    parent_identity=parent_id,
                    layer=layer_for_node_type(node_type),
                    attrs={
                        "element_id": sid,
                        "raw_shape": raw_shape,
                        "diagram_format": "lucidchart",
                    },
                    evidence=ev,
                    confidence=0.9 if node_type != "component" else 0.85,
                )
            )

        for line in page.get("lines") or []:
            if not isinstance(line, dict):
                continue
            lid = str(line.get("id") or "").strip()
            ep1 = line.get("endpoint1")
            ep2 = line.get("endpoint2")
            src = (
                ep1.get("shapeId")
                if isinstance(ep1, dict)
                else (line.get("source") or line.get("from"))
            )
            dst = (
                ep2.get("shapeId")
                if isinstance(ep2, dict)
                else (line.get("target") or line.get("to"))
            )
            src_id = str(src or "").strip()
            dst_id = str(dst or "").strip()
            if not lid or not src_id or not dst_id:
                continue
            flow_label = _extract_text_value(line, "")
            ev = ArtifactEvidenceSpec(
                kind="diagram",
                ref=f"{filename}#{lid}",
                element_id=lid,
                excerpt=f"{src_id} -> {dst_id}: {flow_label or 'flow'}",
            )
            raw_edges.append((lid, src_id, dst_id, flow_label, {}, ev))

    return finalize_diagram_elements(
        fmt="lucidchart",
        filename=filename,
        extractor="artifact:lucidchart",
        nodes=nodes,
        raw_edges=raw_edges,
        unresolved=unresolved,
        extra_facts=facts,
    )


def _parse_lucid_csv_text(text: str, *, filename: str) -> ArtifactParseResult:
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None:
        raise ValidationError(f"Lucidchart CSV '{filename}' is missing header row")
    cols_lower = {c.strip().lower(): c for c in reader.fieldnames if c}
    id_col = cols_lower.get("id")
    name_col = cols_lower.get("name")
    if id_col is None or name_col is None:
        raise ValidationError(f"Lucidchart CSV '{filename}' must contain 'Id' and 'Name' columns")

    lib_col = cols_lower.get("shape library")
    parent_col = cols_lower.get("contained by")
    src_col = cols_lower.get("line source")
    dst_col = cols_lower.get("line destination")
    text_col = cols_lower.get("text area 1") or cols_lower.get("text")

    nodes: list[ParsedArtifactNode] = []
    raw_edges: list[tuple[str, str, str, str, dict[str, Any], ArtifactEvidenceSpec]] = []
    unresolved: list[UnresolvedArtifactShape] = []
    facts: list[Any] = []

    for row_idx, row in enumerate(reader, start=2):
        rid = str(row.get(id_col) or "").strip()
        rname = str(row.get(name_col) or "").strip()
        if not rid:
            continue
        label = str((row.get(text_col) if text_col else "") or rname or rid).strip()
        src = str((row.get(src_col) if src_col else "") or "").strip()
        dst = str((row.get(dst_col) if dst_col else "") or "").strip()
        if rname.lower() == "line" or (src and dst):
            if src and dst:
                ev = ArtifactEvidenceSpec(
                    kind="diagram",
                    ref=f"{filename}#{rid}",
                    element_id=rid,
                    line_start=row_idx,
                    line_end=row_idx,
                    excerpt=f"{src} -> {dst}: {label}",
                )
                raw_edges.append((rid, src, dst, label, {}, ev))
            continue

        parent_id = str((row.get(parent_col) if parent_col else "") or "").strip() or None
        shape_lib = str((row.get(lib_col) if lib_col else "") or "").strip()
        node_type, raw_shape = _classify_lucid_shape(rname, shape_lib)
        if node_type is None:
            unk, unk_node, unk_fact = make_unresolved_node_and_fact(
                filename=filename,
                element_id=rid,
                label=label,
                raw_shape=raw_shape,
                reason=f"Unrecognized Lucidchart CSV shape '{raw_shape}'",
                extractor="artifact:lucidchart",
                searched=("lucid.csv.Name", "lucid.csv.ShapeLibrary"),
                line_start=row_idx,
                line_end=row_idx,
                parent_identity=parent_id,
                excerpt=f"CSV row {row_idx} id={rid} name={rname!r} label={label!r}",
            )
            unresolved.append(unk)
            nodes.append(unk_node)
            facts.append(unk_fact)
            continue

        ev = ArtifactEvidenceSpec(
            kind="diagram",
            ref=f"{filename}#{rid}",
            element_id=rid,
            line_start=row_idx,
            line_end=row_idx,
            excerpt=f"CSV row {row_idx} id={rid} ({node_type}): {label}",
        )
        nodes.append(
            ParsedArtifactNode(
                stable_identity=rid,
                node_type=node_type,
                name=label,
                parent_identity=parent_id,
                layer=layer_for_node_type(node_type),
                attrs={
                    "element_id": rid,
                    "raw_shape": raw_shape,
                    "diagram_format": "lucidchart",
                },
                evidence=ev,
                confidence=0.88 if node_type != "component" else 0.85,
            )
        )

    return finalize_diagram_elements(
        fmt="lucidchart",
        filename=filename,
        extractor="artifact:lucidchart",
        nodes=nodes,
        raw_edges=raw_edges,
        unresolved=unresolved,
        extra_facts=facts,
    )


def parse_lucidchart_bytes(
    *,
    filename: str,
    content: bytes,
    max_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES,
    max_compression_ratio: int = 50,
) -> ArtifactParseResult:
    """Parse Lucidchart JSON, `.lucid` ZIP archive, or CSV export safely (FR-D-4)."""
    if not content:
        raise ValidationError(f"Lucidchart file '{filename}' is empty")
    if len(content) > max_bytes:
        raise ValidationError(f"Lucidchart file '{filename}' exceeds size limit")

    if filename.lower().endswith(".lucid") or content[:2] == b"PK":
        entries = safe_read_zip_entries(
            content,
            filename=filename,
            max_bytes=max_bytes,
            max_compression_ratio=max_compression_ratio,
        )
        doc_key = (
            "document.json"
            if "document.json" in entries
            else next((k for k in sorted(entries) if k.lower().endswith(".json")), None)
        )
        if doc_key is None:
            raise ValidationError(f"Lucidchart archive '{filename}' does not contain document.json")
        content = entries[doc_key]

    try:
        text = content.decode("utf-8-sig").lstrip()
    except UnicodeDecodeError as exc:
        raise ValidationError(f"Lucidchart file '{filename}' must be valid UTF-8") from exc

    if not text:
        raise ValidationError(f"Lucidchart file '{filename}' is empty")

    if text.startswith("{"):
        try:
            loaded = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"Invalid Lucidchart JSON in '{filename}': {exc.msg}") from exc
        if not isinstance(loaded, dict):
            raise ValidationError(f"Lucidchart JSON '{filename}' must be a JSON object")
        return _parse_lucid_json_doc(loaded, filename=filename)

    return _parse_lucid_csv_text(text, filename=filename)
