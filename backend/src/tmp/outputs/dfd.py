"""Data-Flow Diagram (DFD) exporters in Mermaid, SVG, and draw.io XML formats (FR-O-3, FR-O-9).

Requirements: FR-O-3, FR-O-9, FR-M-1.
"""

from __future__ import annotations

import html
import re
import uuid
from collections.abc import Sequence
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from tmp.core.common.redaction import Redactor
from tmp.core.model.enums import Layer
from tmp.outputs.exporters import ExportBundleMetadata

_DFD_REDACTOR = Redactor()
_MERMAID_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9_]+")


class DfdNodeInput(BaseModel):
    """Canonical node representation fed into DFD and OTM exporters."""

    model_config = ConfigDict(frozen=True)

    id: uuid.UUID
    stable_key: str
    node_type: str
    name: str
    parent_node_id: uuid.UUID | None = None
    layer: Layer | None = None
    attrs: dict[str, Any] = Field(default_factory=dict)
    content_hash: str = ""
    threat_count: int = 0
    evidence_refs: list[str] = Field(default_factory=list)
    facts: list[dict[str, Any]] = Field(default_factory=list)


class DfdEdgeInput(BaseModel):
    """Canonical edge representation fed into DFD and OTM exporters."""

    model_config = ConfigDict(frozen=True)

    stable_key: str
    edge_type: str
    src_stable_key: str
    dst_stable_key: str
    attrs: dict[str, Any] = Field(default_factory=dict)
    content_hash: str = ""
    evidence_refs: list[str] = Field(default_factory=list)
    facts: list[dict[str, Any]] = Field(default_factory=list)


class DfdGraphInput(BaseModel):
    """Graph snapshot bundle used by Mermaid, SVG, draw.io, and OTM exporters."""

    model_config = ConfigDict(frozen=True)

    nodes: list[DfdNodeInput] = Field(default_factory=list)
    edges: list[DfdEdgeInput] = Field(default_factory=list)


def _xml_escape(text: str) -> str:
    return html.escape(text, quote=True)


def _clean_text(text: str) -> str:
    return _DFD_REDACTOR.redact(text).text


def _unique_mermaid_ids(nodes: Sequence[DfdNodeInput]) -> dict[str, str]:
    mapping: dict[str, str] = {}
    used: set[str] = set()
    for n in sorted(nodes, key=lambda x: x.stable_key):
        base = _MERMAID_SAFE_ID_RE.sub("_", n.stable_key).strip("_") or "node"
        if base[0].isdigit():
            base = f"n_{base}"
        cand = base
        idx = 2
        while cand in used:
            cand = f"{base}_{idx}"
            idx += 1
        used.add(cand)
        mapping[n.stable_key] = cand
    return mapping


def _mermaid_node_decl(mid: str, node: DfdNodeInput) -> str:
    label = _clean_text(node.name).replace('"', "'").replace("\n", " ")
    if node.threat_count > 0:
        label = f"{label} ({node.threat_count} threats)"
    nt = node.node_type.lower()
    if nt == "datastore":
        return f'{mid}[("{label}")]'
    if nt == "actor":
        return f'{mid}(["{label}"])'
    if nt == "queue":
        return f'{mid}{{{{"{label}"}}}}'
    if nt == "external_system":
        return f'{mid}["<<external>> {label}"]'
    return f'{mid}["{label}"]'


def _flow_label(edge: DfdEdgeInput) -> str:
    proto = str(edge.attrs.get("protocol") or "").strip()
    enc = edge.attrs.get("encrypted")
    parts: list[str] = []
    if proto:
        parts.append(proto)
    if enc is True:
        parts.append("encrypted")
    elif enc is False:
        parts.append("cleartext")
    if not parts:
        parts.append(edge.edge_type.replace("_", " "))
    return _clean_text(" / ".join(parts)).replace('"', "'").replace("|", "/")


def _parent_children_index(
    nodes: Sequence[DfdNodeInput], edges: Sequence[DfdEdgeInput]
) -> dict[uuid.UUID | None, list[DfdNodeInput]]:
    by_id = {n.id: n for n in nodes}
    by_key = {n.stable_key: n for n in nodes}
    inferred_parent: dict[uuid.UUID, uuid.UUID] = {}
    for n in nodes:
        if n.parent_node_id is not None and n.parent_node_id in by_id:
            inferred_parent[n.id] = n.parent_node_id
    for e in edges:
        if e.edge_type == "contains":
            src = by_key.get(e.src_stable_key)
            dst = by_key.get(e.dst_stable_key)
            if src is not None and dst is not None and dst.id not in inferred_parent:
                inferred_parent[dst.id] = src.id

    grouped: dict[uuid.UUID | None, list[DfdNodeInput]] = {}
    for n in sorted(nodes, key=lambda x: x.stable_key):
        pid = inferred_parent.get(n.id)
        grouped.setdefault(pid, []).append(n)
    return grouped


def render_mermaid_dfd(
    *,
    meta: ExportBundleMetadata,
    graph: DfdGraphInput,
) -> tuple[bytes, str, str]:
    """Render versioned Mermaid DFD flowchart preserving trust boundaries (FR-O-3, FR-O-9)."""
    ids = _unique_mermaid_ids(graph.nodes)
    grouped = _parent_children_index(graph.nodes, graph.edges)
    lines: list[str] = [
        f"%% Project: {_clean_text(meta.project_name)} ({meta.project_id})",
        f"%% model_version_id: {meta.version_id} ({meta.version_label or 'unlabeled'})",
        f"%% run_id: {meta.run_id or 'none'}",
        f"%% completeness_score: {round(meta.completeness_score, 4)} "
        f"({meta.assessed_layers}/{meta.total_layers} layers)",
        f"%% confidence_summary: min={meta.min_confidence}, avg={meta.avg_confidence}, "
        f"max={meta.max_confidence}",
    ]
    if meta.unconfirmed_model or not meta.is_confirmed:
        lines.append("%% UNCONFIRMED MODEL: assumptions/facts remain unconfirmed")
    lines.append("flowchart LR")

    emitted: set[str] = set()

    def _emit_node(node: DfdNodeInput, indent: str) -> None:
        if node.stable_key in emitted:
            return
        emitted.add(node.stable_key)
        mid = ids[node.stable_key]
        if node.node_type == "trust_boundary":
            safe_name = _clean_text(node.name).replace('"', "'")
            lines.append(f'{indent}subgraph {mid}["{safe_name}"]')
            for child in grouped.get(node.id, []):
                _emit_node(child, indent + "    ")
            lines.append(f"{indent}end")
        else:
            lines.append(f"{indent}{_mermaid_node_decl(mid, node)}")

    for top_node in grouped.get(None, []):
        _emit_node(top_node, "    ")
    for node in sorted(graph.nodes, key=lambda x: x.stable_key):
        _emit_node(node, "    ")

    for edge in sorted(graph.edges, key=lambda x: x.stable_key):
        if edge.edge_type == "contains":
            continue
        src_mid = ids.get(edge.src_stable_key)
        dst_mid = ids.get(edge.dst_stable_key)
        if not src_mid or not dst_mid:
            continue
        lbl = _flow_label(edge)
        lines.append(f'    {src_mid} -->|"{lbl}"| {dst_mid}')

    return "\n".join(lines).encode("utf-8"), "text/vnd.mermaid; charset=utf-8", "mmd"


def render_svg_dfd(
    *,
    meta: ExportBundleMetadata,
    graph: DfdGraphInput,
) -> tuple[bytes, str, str]:
    """Render self-contained XML-safe SVG DFD with zero external scripts/assets (FR-O-3)."""
    nodes = [
        n
        for n in sorted(graph.nodes, key=lambda x: x.stable_key)
        if n.node_type != "trust_boundary"
    ]
    boundaries = [
        n
        for n in sorted(graph.nodes, key=lambda x: x.stable_key)
        if n.node_type == "trust_boundary"
    ]
    grouped = _parent_children_index(graph.nodes, graph.edges)
    unconfirmed = meta.unconfirmed_model or not meta.is_confirmed

    # Simple deterministic multi-column grid layout grouped by boundary
    positions: dict[str, tuple[int, int]] = {}
    boundary_boxes: list[tuple[DfdNodeInput, int, int, int, int]] = []
    cursor_x = 40
    top_y = 96

    def _place_nodes(items: Sequence[DfdNodeInput], start_x: int, start_y: int) -> int:
        y = start_y
        for item in items:
            if item.node_type == "trust_boundary":
                continue
            positions[item.stable_key] = (start_x, y)
            y += 96
        return max(start_y + 96, y)

    unbounded = [n for n in grouped.get(None, []) if n.node_type != "trust_boundary"]
    if unbounded:
        _place_nodes(unbounded, cursor_x, top_y)
        cursor_x += 250

    for bnd in boundaries:
        children = [c for c in grouped.get(bnd.id, []) if c.node_type != "trust_boundary"]
        end_y = _place_nodes(children, cursor_x + 20, top_y + 36)
        box_h = max(140, end_y - top_y + 12)
        boundary_boxes.append((bnd, cursor_x, top_y, 220, box_h))
        cursor_x += 260

    for n in nodes:
        if n.stable_key not in positions:
            positions[n.stable_key] = (cursor_x, top_y)
            cursor_x += 220

    max_y = max([y + 80 for _, y in positions.values()] + [420])
    width = max(760, cursor_x + 40)
    height = max_y + 60

    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}">',
        "<defs>",
        '<marker id="arrow" markerWidth="10" markerHeight="7" refX="9" refY="3.5" orient="auto">',
        '<polygon points="0 0, 10 3.5, 0 7" fill="#475569"/>',
        "</marker>",
        "</defs>",
        f'<rect width="{width}" height="{height}" fill="#f8fafc"/>',
        f'<text x="24" y="30" font-family="sans-serif" font-size="16" font-weight="bold" '
        f'fill="#0f172a">DFD: {_xml_escape(_clean_text(meta.project_name))}</text>',
        f'<text x="24" y="50" font-family="monospace" font-size="11" fill="#334155">'
        f"version={_xml_escape(str(meta.version_id))} "
        f"run={_xml_escape(str(meta.run_id or 'none'))} "
        f"completeness={round(meta.completeness_score, 4)} "
        f"({meta.assessed_layers}/{meta.total_layers})</text>",
    ]
    if unconfirmed:
        parts.append(
            f'<rect x="24" y="60" width="{width - 48}" height="24" rx="4" '
            'fill="#fef3c7" stroke="#d97706"/>'
        )
        parts.append(
            '<text x="34" y="76" font-family="sans-serif" font-size="12" font-weight="bold" '
            'fill="#92400e">UNCONFIRMED MODEL: assumptions and facts remain unconfirmed</text>'
        )

    for bnd, bx, by, bw, bh in boundary_boxes:
        parts.append(
            f'<rect x="{bx}" y="{by}" width="{bw}" height="{bh}" rx="8" '
            'fill="#eff6ff" fill-opacity="0.45" stroke="#2563eb" '
            'stroke-dasharray="6,4" stroke-width="1.5"/>'
        )
        parts.append(
            f'<text x="{bx + 10}" y="{by + 20}" font-family="sans-serif" font-size="12" '
            f'font-weight="bold" fill="#1d4ed8">{_xml_escape(_clean_text(bnd.name))}</text>'
        )

    for edge in sorted(graph.edges, key=lambda x: x.stable_key):
        if edge.edge_type == "contains":
            continue
        p1 = positions.get(edge.src_stable_key)
        p2 = positions.get(edge.dst_stable_key)
        if not p1 or not p2:
            continue
        x1, y1 = p1[0] + 180, p1[1] + 28
        x2, y2 = p2[0], p2[1] + 28
        mx, my = (x1 + x2) // 2, (y1 + y2) // 2 - 6
        parts.append(
            f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="#475569" '
            'stroke-width="1.5" marker-end="url(#arrow)"/>'
        )
        parts.append(
            f'<text x="{mx}" y="{my}" font-family="monospace" font-size="10" text-anchor="middle" '
            f'fill="#1e293b">{_xml_escape(_flow_label(edge))}</text>'
        )

    for node in nodes:
        nx, ny = positions[node.stable_key]
        fill = "#dcfce7" if node.node_type == "datastore" else "#ffffff"
        stroke = "#166534" if node.node_type == "datastore" else "#334155"
        rx = "24" if node.node_type == "actor" else "6"
        parts.append(
            f'<rect x="{nx}" y="{ny}" width="180" height="56" rx="{rx}" '
            f'fill="{fill}" stroke="{stroke}" stroke-width="1.5"/>'
        )
        parts.append(
            f'<text x="{nx + 90}" y="{ny + 24}" font-family="sans-serif" font-size="12" '
            f'font-weight="bold" text-anchor="middle" fill="#0f172a">'
            f"{_xml_escape(_clean_text(node.name)[:24])}</text>"
        )
        parts.append(
            f'<text x="{nx + 90}" y="{ny + 42}" font-family="monospace" font-size="10" '
            f'text-anchor="middle" fill="#475569">{_xml_escape(node.node_type)}</text>'
        )
        if node.threat_count > 0:
            parts.append(f'<circle cx="{nx + 172}" cy="{ny + 8}" r="10" fill="#dc2626"/>')
            parts.append(
                f'<text x="{nx + 172}" y="{ny + 12}" font-family="sans-serif" font-size="10" '
                f'font-weight="bold" text-anchor="middle" fill="#ffffff">{node.threat_count}</text>'
            )

    parts.append("</svg>")
    return "\n".join(parts).encode("utf-8"), "image/svg+xml; charset=utf-8", "svg"


def _drawio_style_for(node_type: str) -> str:
    nt = node_type.lower()
    if nt == "trust_boundary":
        return "swimlane;whiteSpace=wrap;html=1;"
    if nt == "datastore":
        return "shape=cylinder3;whiteSpace=wrap;html=1;"
    if nt == "actor":
        return "shape=umlActor;whiteSpace=wrap;html=1;"
    if nt == "queue":
        return "shape=hexagon;whiteSpace=wrap;html=1;"
    if nt == "external_system":
        return "shape=cloud;whiteSpace=wrap;html=1;"
    return "rounded=1;whiteSpace=wrap;html=1;"


def render_drawio_dfd(
    *,
    meta: ExportBundleMetadata,
    graph: DfdGraphInput,
) -> tuple[bytes, str, str]:
    """Render valid draw.io `mxfile` XML compatible with Step 21 parser (FR-O-3)."""
    grouped = _parent_children_index(graph.nodes, graph.edges)
    cell_id_by_key: dict[str, str] = {}
    next_id = 2

    def _alloc(key: str) -> str:
        nonlocal next_id
        cid = f"cell-{next_id}"
        next_id += 1
        cell_id_by_key[key] = cid
        return cid

    for n in sorted(graph.nodes, key=lambda x: x.stable_key):
        _alloc(n.stable_key)

    unconfirmed_flag = (
        "UNCONFIRMED MODEL" if (meta.unconfirmed_model or not meta.is_confirmed) else "CONFIRMED"
    )
    header_comment = (
        f"<!-- Project={_xml_escape(_clean_text(meta.project_name))} "
        f"model_version_id={meta.version_id} run_id={meta.run_id or 'none'} "
        f"status={unconfirmed_flag} completeness={round(meta.completeness_score, 4)} -->"
    )
    cells: list[str] = [
        '<mxCell id="0"/>',
        '<mxCell id="1" parent="0"/>',
    ]

    id_lookup = {n.id: n for n in graph.nodes}
    col = 0
    for n in sorted(graph.nodes, key=lambda x: x.stable_key):
        cid = cell_id_by_key[n.stable_key]
        parent_cell = "1"
        if n.parent_node_id is not None and n.parent_node_id in id_lookup:
            parent_cell = cell_id_by_key[id_lookup[n.parent_node_id].stable_key]
        style = _drawio_style_for(n.node_type)
        val = _xml_escape(_clean_text(n.name))
        x = 40 + (col % 4) * 200
        y = 60 + (col // 4) * 140
        w = 240 if n.node_type == "trust_boundary" else 160
        h = 220 if n.node_type == "trust_boundary" else 70
        col += 1
        cells.append(
            f'<mxCell id="{cid}" value="{val}" style="{style}" vertex="1" parent="{parent_cell}">'
            f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/>'
            "</mxCell>"
        )
        _ = grouped

    for edge in sorted(graph.edges, key=lambda x: x.stable_key):
        if edge.edge_type == "contains":
            continue
        src_cid = cell_id_by_key.get(edge.src_stable_key)
        dst_cid = cell_id_by_key.get(edge.dst_stable_key)
        if not src_cid or not dst_cid:
            continue
        eid = f"edge-{next_id}"
        next_id += 1
        lbl = _xml_escape(_flow_label(edge))
        cells.append(
            f'<mxCell id="{eid}" value="{lbl}" edge="1" parent="1" '
            f'source="{src_cid}" target="{dst_cid}">'
            '<mxGeometry relative="1" as="geometry"/>'
            "</mxCell>"
        )

    xml_str = "\n".join(
        [
            '<?xml version="1.0" encoding="UTF-8"?>',
            header_comment,
            '<mxfile host="threat-modeling-platform" modified="export">',
            f'  <diagram id="dfd-{meta.version_id}" name="DFD ({unconfirmed_flag})">',
            '    <mxGraphModel dx="1200" dy="800" grid="1" gridSize="10">',
            "      <root>",
            *[f"        {c}" for c in cells],
            "      </root>",
            "    </mxGraphModel>",
            "  </diagram>",
            "</mxfile>",
        ]
    )
    return xml_str.encode("utf-8"), "application/xml; charset=utf-8", "drawio"
