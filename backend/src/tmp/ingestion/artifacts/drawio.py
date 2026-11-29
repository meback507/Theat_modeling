"""XXE-safe draw.io (`mxfile` / `mxGraphModel`) XML diagram parser (FR-D-1).

Requirements: FR-D-1, FR-M-1, FR-M-2, AGENTS.md Rules 1, 2, 5.
"""

from __future__ import annotations

import base64
import re
import zlib
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import unquote

import defusedxml.ElementTree as DefusedET
from defusedxml import DefusedXmlException

if TYPE_CHECKING:
    from xml.etree.ElementTree import Element  # nosec B405

from tmp.core.common.exceptions import ValidationError
from tmp.core.model.enums import FactStatus, Layer, SourceType
from tmp.ingestion.artifacts.models import (
    ArtifactEvidenceSpec,
    ArtifactParseResult,
    ParsedArtifactEdge,
    ParsedArtifactFact,
    ParsedArtifactNode,
    UnresolvedArtifactShape,
    classify_known_element_token,
    extract_flow_attributes,
    layer_for_node_type,
    make_unresolved_node_and_fact,
    sort_parse_result,
)

_MAX_DRAWIO_XML_BYTES = 10 * 1024 * 1024
_MAX_DECOMPRESSED_BYTES = 5 * 1024 * 1024
_STEREOTYPE_RE = re.compile(r"<<\s*([A-Za-z0-9_.-]+)\s*>>")
_HTML_TAG_RE = re.compile(r"(?<!<)<(?!/?>|<)[^<>]+>(?!>)")


def _strip_html_label(raw: str) -> str:
    text = raw.replace("<br>", " ").replace("<br/>", " ").replace("<br />", " ")
    text = re.sub(r"</?(?:b|i|u|div|span|p|font|strong|em|sub|sup)\b[^>]*>", " ", text, flags=re.I)
    text = _HTML_TAG_RE.sub(" ", text)
    return " ".join(text.split())


def _parse_style_dict(style: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for token in style.split(";"):
        part = token.strip()
        if not part:
            continue
        if "=" in part:
            k, v = part.split("=", 1)
            parsed[k.strip()] = v.strip()
        else:
            parsed[part] = "1"
    return parsed


def _decode_compressed_diagram(raw_text: str, *, filename: str) -> Element:
    text = raw_text.strip()
    if text.startswith("<"):
        try:
            return cast(
                "Element", DefusedET.fromstring(text, forbid_dtd=True, forbid_entities=True)
            )
        except (DefusedXmlException, DefusedET.ParseError) as exc:
            raise ValidationError(f"Malformed draw.io XML in '{filename}'") from exc

    try:
        compressed = base64.b64decode(text.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValidationError(
            f"Malformed compressed draw.io diagram payload in '{filename}'"
        ) from exc

    try:
        decomp = zlib.decompressobj(-zlib.MAX_WBITS)
        inflated = decomp.decompress(compressed, _MAX_DECOMPRESSED_BYTES + 1)
        if len(inflated) > _MAX_DECOMPRESSED_BYTES or decomp.unconsumed_tail:
            raise ValidationError(
                f"Compressed draw.io diagram '{filename}' exceeds decompressed limit"
            )
    except zlib.error:
        try:
            decomp_z = zlib.decompressobj()
            inflated = decomp_z.decompress(compressed, _MAX_DECOMPRESSED_BYTES + 1)
            if len(inflated) > _MAX_DECOMPRESSED_BYTES or decomp_z.unconsumed_tail:
                raise ValidationError(
                    f"Compressed draw.io diagram '{filename}' exceeds decompressed limit"
                )
        except zlib.error as exc:
            raise ValidationError(f"Corrupt compressed draw.io stream in '{filename}'") from exc

    decoded = unquote(inflated.decode("utf-8", errors="strict"))
    try:
        return cast("Element", DefusedET.fromstring(decoded, forbid_dtd=True, forbid_entities=True))
    except (DefusedXmlException, DefusedET.ParseError) as exc:
        raise ValidationError(f"Invalid inner draw.io XML in '{filename}'") from exc


def _classify_drawio_vertex(
    *,
    style: str,
    label: str,
    explicit_type: str | None,
) -> tuple[str | None, str]:
    """Return `(node_type_or_None, raw_shape_descriptor)`. Never guesses unknown shapes."""
    style_map = _parse_style_dict(style)
    if explicit_type:
        mapped = classify_known_element_token(explicit_type)
        if mapped is not None:
            return mapped, f"attr:type={explicit_type}"
        return None, f"attr:type={explicit_type}"

    stereo_match = _STEREOTYPE_RE.search(label)
    if stereo_match:
        token = stereo_match.group(1)
        mapped = classify_known_element_token(token)
        if mapped is not None:
            return mapped, f"stereotype:{token}"
        return None, f"stereotype:{token}"

    shape_val = style_map.get("shape", "")
    if shape_val:
        mapped = classify_known_element_token(shape_val)
        if mapped is not None:
            return mapped, f"shape={shape_val}"
        return None, f"shape={shape_val}"

    if "swimlane" in style_map or style_map.get("container") == "1":
        return "trust_boundary", "swimlane/container"
    if style_map.get("dashed") == "1" and (
        style_map.get("fillColor") == "none" or "group" in style_map
    ):
        return "trust_boundary", "dashed_boundary"
    if "rounded" in style_map or "whiteSpace" in style_map or "process" in style_map:
        return "component", "rounded/process"
    if "ellipse" in style_map and "actor" in label.lower():
        return "actor", "ellipse_actor"

    return None, style.strip() or "unstyled_vertex"


def _iter_diagram_roots(root_elem: Element, *, filename: str) -> list[Element]:
    tag = root_elem.tag.rsplit("}", 1)[-1]
    if tag == "mxGraphModel":
        return [root_elem]
    if tag != "mxfile":
        raise ValidationError(f"Expected <mxfile> or <mxGraphModel> root in '{filename}'")
    models: list[Element] = []
    for diagram in root_elem.findall("diagram"):
        inner_model = diagram.find("mxGraphModel")
        if inner_model is not None:
            models.append(inner_model)
        elif diagram.text and diagram.text.strip():
            models.append(_decode_compressed_diagram(diagram.text, filename=filename))
    if not models:
        raise ValidationError(f"draw.io file '{filename}' contains no diagram models")
    return models


def parse_drawio_xml(*, filename: str, content: str) -> ArtifactParseResult:
    """Parse draw.io XML (`mxfile`/`mxGraphModel`) into canonical model nodes, edges, and facts."""
    if len(content.encode("utf-8")) > _MAX_DRAWIO_XML_BYTES:
        raise ValidationError(f"draw.io file '{filename}' exceeds size limit")
    if "<!DOCTYPE" in content.upper() or "<!ENTITY" in content.upper():
        raise ValidationError(f"DOCTYPE/ENTITY declarations are forbidden in '{filename}'")

    try:
        root_elem = DefusedET.fromstring(
            content.encode("utf-8"),
            forbid_dtd=True,
            forbid_entities=True,
        )
    except (DefusedXmlException, DefusedET.ParseError) as exc:
        raise ValidationError(f"Malformed or unsafe draw.io XML in '{filename}'") from exc

    models = _iter_diagram_roots(root_elem, filename=filename)

    nodes: list[ParsedArtifactNode] = []
    edges: list[ParsedArtifactEdge] = []
    facts: list[ParsedArtifactFact] = []
    unresolved: list[UnresolvedArtifactShape] = []
    vertex_records: dict[str, ParsedArtifactNode] = {}
    raw_edges: list[tuple[str, str, str, str, str]] = []

    for model in models:
        graph_root = model.find("root")
        container = graph_root if graph_root is not None else model
        for elem in list(container):
            elem_tag = elem.tag.rsplit("}", 1)[-1]
            wrapper_attrs: dict[str, str] = {}
            cell: Element | None = elem
            if elem_tag in {"object", "UserObject"}:
                wrapper_attrs = dict(elem.attrib)
                cell = elem.find("mxCell")
            elif elem_tag != "mxCell":
                continue

            if cell is None:
                continue

            cell_id = (wrapper_attrs.get("id") or cell.attrib.get("id") or "").strip()
            if not cell_id or cell_id in {"0", "1"}:
                continue

            raw_value = wrapper_attrs.get("label") or cell.attrib.get("value") or ""
            label = _strip_html_label(raw_value)
            clean_label = _STEREOTYPE_RE.sub("", label).strip() or label or cell_id
            style = cell.attrib.get("style", "")
            parent_id = cell.attrib.get("parent", "").strip()
            is_edge = cell.attrib.get("edge") == "1" or (
                bool(cell.attrib.get("source")) and bool(cell.attrib.get("target"))
            )

            if is_edge:
                src_id = cell.attrib.get("source", "").strip()
                dst_id = cell.attrib.get("target", "").strip()
                if src_id and dst_id:
                    raw_edges.append((cell_id, src_id, dst_id, clean_label, style))
                continue

            explicit_type = wrapper_attrs.get("type") or wrapper_attrs.get("stereotype")
            node_type, raw_shape = _classify_drawio_vertex(
                style=style,
                label=label,
                explicit_type=explicit_type,
            )

            if node_type is None:
                unk, unk_node, unk_fact = make_unresolved_node_and_fact(
                    filename=filename,
                    element_id=cell_id,
                    label=clean_label,
                    raw_shape=raw_shape,
                    reason=f"Unrecognized draw.io shape '{raw_shape}'",
                    extractor="artifact:drawio",
                    searched=("drawio.style", "drawio.stereotype", "drawio.object_type"),
                    parent_identity=parent_id if parent_id not in {"", "0", "1"} else None,
                    excerpt=f"mxCell id={cell_id} style={style!r} value={clean_label!r}",
                )
                unresolved.append(unk)
                nodes.append(unk_node)
                facts.append(unk_fact)
                vertex_records[cell_id] = unk_node
                continue

            ev = ArtifactEvidenceSpec(
                kind="diagram",
                ref=f"{filename}#{cell_id}",
                element_id=cell_id,
                excerpt=f"mxCell id={cell_id} ({node_type}): {clean_label}",
            )
            node = ParsedArtifactNode(
                stable_identity=cell_id,
                node_type=node_type,
                name=clean_label,
                parent_identity=parent_id if parent_id not in {"", "0", "1"} else None,
                layer=layer_for_node_type(node_type),
                attrs={
                    "element_id": cell_id,
                    "raw_shape": raw_shape,
                    "diagram_format": "drawio",
                },
                evidence=ev,
                confidence=0.9 if node_type != "component" else 0.85,
            )
            nodes.append(node)
            vertex_records[cell_id] = node

    # Resolve parent containment and data_flow edges after collecting vertices
    updated_nodes: list[ParsedArtifactNode] = []
    for node in nodes:
        pid = node.parent_identity
        if pid and pid in vertex_records:
            parent_node = vertex_records[pid]
            updated_nodes.append(
                node.model_copy(update={"parent_node_type": parent_node.node_type})
            )
            edges.append(
                ParsedArtifactEdge(
                    edge_type="contains",
                    src_node_type=parent_node.node_type,
                    src_identity=parent_node.stable_identity,
                    dst_node_type=node.node_type,
                    dst_identity=node.stable_identity,
                    attrs={"element_id": node.stable_identity},
                    evidence=node.evidence,
                    confidence=0.9,
                )
            )
        else:
            updated_nodes.append(node.model_copy(update={"parent_identity": None}))

    for edge_id, src_id, dst_id, flow_label, style in raw_edges:
        src_node = vertex_records.get(src_id)
        dst_node = vertex_records.get(dst_id)
        if src_node is None or dst_node is None:
            continue
        flow_attrs: dict[str, Any] = {
            "element_id": edge_id,
            "diagram_format": "drawio",
        }
        flow_attrs.update(extract_flow_attributes(flow_label))
        if style:
            flow_attrs["style"] = style
        ev = ArtifactEvidenceSpec(
            kind="diagram",
            ref=f"{filename}#{edge_id}",
            element_id=edge_id,
            excerpt=f"{src_id} -> {dst_id}: {flow_label or 'flow'}",
        )
        edges.append(
            ParsedArtifactEdge(
                edge_type="data_flow",
                src_node_type=src_node.node_type,
                src_identity=src_node.stable_identity,
                dst_node_type=dst_node.node_type,
                dst_identity=dst_node.stable_identity,
                attrs=flow_attrs,
                evidence=ev,
                confidence=0.85,
            )
        )
        if "encrypted" in flow_attrs:
            facts.append(
                ParsedArtifactFact(
                    subject_kind="edge",
                    edge_type="data_flow",
                    edge_src_type=src_node.node_type,
                    edge_src_identity=src_node.stable_identity,
                    edge_dst_type=dst_node.node_type,
                    edge_dst_identity=dst_node.stable_identity,
                    key="transport.encrypted",
                    value=bool(flow_attrs["encrypted"]),
                    status=FactStatus.PROPOSED,
                    confidence=0.8,
                    source_type=SourceType.DETERMINISTIC,
                    extractor="artifact:drawio",
                    layer=Layer.APIS_INTEGRATIONS,
                    evidence=(ev,),
                )
            )

    return sort_parse_result(
        fmt="drawio",
        filename=filename,
        nodes=updated_nodes,
        edges=edges,
        facts=facts,
        unresolved=unresolved,
    )
