"""XXE- and zip-bomb-safe Visio (.vsdx OOXML ZIP and .vdx XML) diagram parser (FR-D-4).

Requirements: FR-D-4, FR-M-1, FR-M-2, AGENTS.md Rules 1, 2, 5.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, cast

import defusedxml.ElementTree as DefusedET
from defusedxml import DefusedXmlException

if TYPE_CHECKING:
    from xml.etree.ElementTree import Element  # nosec B405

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

_MAX_VISIO_XML_BYTES = 10 * 1024 * 1024
_STEREOTYPE_RE = re.compile(r"<<\s*([A-Za-z0-9_.-]+)\s*>>")
_PAGE_ENTRY_RE = re.compile(r"^visio/pages/page\d+\.xml$", re.IGNORECASE)


def _local_tag(elem: Element) -> str:
    return elem.tag.rsplit("}", 1)[-1]


def _parse_visio_xml_bytes(raw_bytes: bytes, *, label: str) -> Element:
    if len(raw_bytes) > _MAX_VISIO_XML_BYTES:
        raise ValidationError(f"Visio XML entry '{label}' exceeds size limit")
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValidationError(f"Visio XML entry '{label}' is not valid UTF-8") from exc
    upper = text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise ValidationError(f"DOCTYPE/ENTITY declarations are forbidden in '{label}'")
    try:
        return cast(
            "Element",
            DefusedET.fromstring(raw_bytes, forbid_dtd=True, forbid_entities=True),
        )
    except (DefusedXmlException, DefusedET.ParseError) as exc:
        raise ValidationError(f"Malformed or unsafe Visio XML in '{label}'") from exc


def _extract_shape_properties(shape_elem: Element) -> dict[str, str]:
    props: dict[str, str] = {}
    for child in list(shape_elem):
        if _local_tag(child) == "Section" and child.attrib.get("N") in {
            "Property",
            "User",
        }:
            for row in list(child):
                if _local_tag(row) != "Row":
                    continue
                row_key = (row.attrib.get("N") or row.attrib.get("NameU") or "").strip().lower()
                if not row_key:
                    continue
                for cell in list(row):
                    if _local_tag(cell) == "Cell" and cell.attrib.get("N") == "Value":
                        val = (cell.attrib.get("V") or "").strip()
                        if val:
                            props[row_key] = val
    return props


def _extract_shape_text(shape_elem: Element) -> str:
    for child in list(shape_elem):
        if _local_tag(child) == "Text":
            raw = " ".join("".join(child.itertext()).split())
            if raw:
                return raw
    return ""


def _classify_visio_shape(
    *,
    name_u: str,
    name: str,
    master: str,
    label: str,
    props: dict[str, str],
) -> tuple[str | None, str]:
    candidates: list[str] = []
    for key in ("element_type", "stereotype", "type", "role", "kind"):
        if props.get(key):
            candidates.append(props[key])
    for val in (name_u, master):
        if val.strip():
            candidates.append(val.strip())
    if not name_u.strip() and name.strip():
        candidates.append(name.strip())
    stereo = _STEREOTYPE_RE.search(label)
    if stereo:
        candidates.append(stereo.group(1))

    for token in candidates:
        resolved = classify_known_element_token(token)
        if resolved is not None:
            return resolved, token

    # Dotted Visio Master/NameU tokens like `AWS.ECS.Service` or `Container.VPC`
    for token in candidates:
        if any(sep in token for sep in (".", "/", ":")):
            parts = [p for p in re.split(r"[./:_-]+", token.strip().lower()) if p]
            for part in reversed(parts):
                resolved = classify_known_element_token(part)
                if resolved is not None:
                    return resolved, token

    fallback = name_u.strip() or master.strip() or name.strip() or "unknown_visio_shape"
    return None, (candidates[0] if candidates else fallback)


def _extract_page_connects(page_elem: Element) -> dict[str, tuple[str | None, str | None]]:
    endpoints: dict[str, list[str | None]] = {}
    for child in list(page_elem):
        if _local_tag(child) != "Connects":
            continue
        for conn in list(child):
            if _local_tag(conn) != "Connect":
                continue
            sheet_id = (conn.attrib.get("FromSheet") or "").strip()
            target_id = (conn.attrib.get("ToSheet") or "").strip()
            from_cell = (conn.attrib.get("FromCell") or "").strip().lower()
            from_part = (conn.attrib.get("FromPart") or "").strip()
            if not sheet_id or not target_id:
                continue
            pair = endpoints.setdefault(sheet_id, [None, None])
            if from_cell.startswith("begin") or from_cell == "from" or from_part == "9":
                pair[0] = target_id
            elif from_cell.startswith("end") or from_cell == "to" or from_part == "12":
                pair[1] = target_id
            elif pair[0] is None:
                pair[0] = target_id
            elif pair[1] is None:
                pair[1] = target_id
    return {k: (v[0], v[1]) for k, v in endpoints.items()}


def _walk_visio_shapes(
    *,
    container: Element,
    filename: str,
    page_ref: str,
    parent_id: str | None,
    connects: dict[str, tuple[str | None, str | None]],
    nodes: list[ParsedArtifactNode],
    raw_edges: list[tuple[str, str, str, str, dict[str, Any], ArtifactEvidenceSpec]],
    unresolved: list[UnresolvedArtifactShape],
    facts: list[Any],
) -> None:
    for elem in list(container):
        if _local_tag(elem) != "Shape":
            continue
        shape_id = (elem.attrib.get("ID") or elem.attrib.get("id") or "").strip()
        if not shape_id:
            continue
        name_u = (elem.attrib.get("NameU") or "").strip()
        name = (elem.attrib.get("Name") or "").strip()
        master = (elem.attrib.get("Master") or "").strip()
        props = _extract_shape_properties(elem)
        raw_text = _extract_shape_text(elem)
        clean_label = _STEREOTYPE_RE.sub("", raw_text).strip() or name or name_u or shape_id

        conn_pair = connects.get(shape_id)
        is_connector = (
            conn_pair is not None or "connector" in name_u.lower() or "connector" in name.lower()
        )
        if is_connector:
            if conn_pair and conn_pair[0] and conn_pair[1]:
                ev = ArtifactEvidenceSpec(
                    kind="diagram",
                    ref=f"{filename}:{page_ref}#{shape_id}",
                    element_id=shape_id,
                    excerpt=f"{conn_pair[0]} -> {conn_pair[1]}: {clean_label}",
                )
                raw_edges.append(
                    (
                        shape_id,
                        conn_pair[0],
                        conn_pair[1],
                        clean_label,
                        {"visio_name": name_u or name},
                        ev,
                    )
                )
            continue

        node_type, raw_shape = _classify_visio_shape(
            name_u=name_u,
            name=name,
            master=master,
            label=raw_text,
            props=props,
        )
        if node_type is None:
            unk, unk_node, unk_fact = make_unresolved_node_and_fact(
                filename=f"{filename}:{page_ref}",
                element_id=shape_id,
                label=clean_label,
                raw_shape=raw_shape,
                reason=f"Unrecognized Visio shape '{raw_shape}'",
                extractor="artifact:visio",
                searched=("visio.property.element_type", "visio.nameu", "visio.name"),
                parent_identity=parent_id,
                excerpt=f"Visio shape id={shape_id} nameU={name_u!r} label={clean_label!r}",
            )
            unresolved.append(unk)
            nodes.append(unk_node)
            facts.append(unk_fact)
        else:
            ev = ArtifactEvidenceSpec(
                kind="diagram",
                ref=f"{filename}:{page_ref}#{shape_id}",
                element_id=shape_id,
                excerpt=f"Visio shape id={shape_id} ({node_type}): {clean_label}",
            )
            nodes.append(
                ParsedArtifactNode(
                    stable_identity=shape_id,
                    node_type=node_type,
                    name=clean_label,
                    parent_identity=parent_id,
                    layer=layer_for_node_type(node_type),
                    attrs={
                        "element_id": shape_id,
                        "raw_shape": raw_shape,
                        "diagram_format": "visio",
                    },
                    evidence=ev,
                    confidence=0.9 if node_type != "component" else 0.85,
                )
            )

        for nested in list(elem):
            if _local_tag(nested) == "Shapes":
                _walk_visio_shapes(
                    container=nested,
                    filename=filename,
                    page_ref=page_ref,
                    parent_id=shape_id,
                    connects=connects,
                    nodes=nodes,
                    raw_edges=raw_edges,
                    unresolved=unresolved,
                    facts=facts,
                )


def _process_visio_page_element(
    *,
    page_elem: Element,
    filename: str,
    page_ref: str,
    nodes: list[ParsedArtifactNode],
    raw_edges: list[tuple[str, str, str, str, dict[str, Any], ArtifactEvidenceSpec]],
    unresolved: list[UnresolvedArtifactShape],
    facts: list[Any],
) -> None:
    connects = _extract_page_connects(page_elem)
    for child in list(page_elem):
        if _local_tag(child) == "Shapes":
            _walk_visio_shapes(
                container=child,
                filename=filename,
                page_ref=page_ref,
                parent_id=None,
                connects=connects,
                nodes=nodes,
                raw_edges=raw_edges,
                unresolved=unresolved,
                facts=facts,
            )


def parse_visio_bytes(
    *,
    filename: str,
    content: bytes,
    max_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES,
    max_compression_ratio: int = 50,
) -> ArtifactParseResult:
    """Parse Visio `.vsdx` ZIP OOXML packages or `.vdx` XML drawings safely (FR-D-4)."""
    if not content:
        raise ValidationError(f"Visio file '{filename}' is empty")
    if len(content) > max_bytes:
        raise ValidationError(f"Visio file '{filename}' exceeds size limit")

    nodes: list[ParsedArtifactNode] = []
    raw_edges: list[tuple[str, str, str, str, dict[str, Any], ArtifactEvidenceSpec]] = []
    unresolved: list[UnresolvedArtifactShape] = []
    facts: list[Any] = []

    is_vsdx = filename.lower().endswith(".vsdx") or content[:2] == b"PK"
    if is_vsdx:
        entries = safe_read_zip_entries(
            content,
            filename=filename,
            max_bytes=max_bytes,
            max_compression_ratio=max_compression_ratio,
        )
        page_paths = sorted(p for p in entries if _PAGE_ENTRY_RE.match(p))
        if not page_paths:
            raise ValidationError(
                f"Visio .vsdx archive '{filename}' contains no visio/pages/page*.xml files"
            )
        for ppath in page_paths:
            page_name = ppath.rsplit("/", 1)[-1]
            root = _parse_visio_xml_bytes(entries[ppath], label=f"{filename}:{ppath}")
            _process_visio_page_element(
                page_elem=root,
                filename=filename,
                page_ref=page_name,
                nodes=nodes,
                raw_edges=raw_edges,
                unresolved=unresolved,
                facts=facts,
            )
    else:
        root = _parse_visio_xml_bytes(content, label=filename)
        if _local_tag(root) != "VisioDocument":
            raise ValidationError(f"Expected <VisioDocument> root in Visio XML '{filename}'")
        page_count = 0
        for child in list(root):
            if _local_tag(child) == "Pages":
                for page in list(child):
                    if _local_tag(page) == "Page":
                        page_count += 1
                        pid = page.attrib.get("ID") or str(page_count)
                        _process_visio_page_element(
                            page_elem=page,
                            filename=filename,
                            page_ref=f"page{pid}",
                            nodes=nodes,
                            raw_edges=raw_edges,
                            unresolved=unresolved,
                            facts=facts,
                        )
        if page_count == 0:
            raise ValidationError(f"Visio VDX '{filename}' contains no <Page> elements")

    return finalize_diagram_elements(
        fmt="visio",
        filename=filename,
        extractor="artifact:visio",
        nodes=nodes,
        raw_edges=raw_edges,
        unresolved=unresolved,
        extra_facts=facts,
    )
