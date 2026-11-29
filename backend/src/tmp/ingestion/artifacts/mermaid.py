"""Mermaid flowchart and sequenceDiagram parser (FR-D-1).

Requirements: FR-D-1, FR-M-1, FR-M-2, AGENTS.md Rules 1, 2.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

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

_STEREOTYPE_RE = re.compile(r"<<\s*([A-Za-z0-9_.-]+)\s*>>")
_SUBGRAPH_RE = re.compile(
    r"^\s*subgraph\s+([A-Za-z0-9_.-]+)(?:\s*\[([^\]]+)\])?\s*$|^\s*subgraph\s+\"?([^\"]+)\"?\s*$",
    re.IGNORECASE,
)
_V11_SHAPE_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*@\{\s*(.+?)\s*\}\s*$")
_EDGE_SPLIT_RE = re.compile(
    r"(?P<arrow><-+>|<-+|-+>|==+>|<==+>|-\.-+>|-\.-+|\.-+>)\s*(?:\|(?P<label>[^|]+)\|)?\s*"
)
_SEQ_PARTICIPANT_RE = re.compile(
    r"^\s*(actor|participant)\s+([A-Za-z0-9_.-]+)(?:\s+as\s+(.+))?$",
    re.IGNORECASE,
)
_SEQ_MSG_RE = re.compile(
    r"^\s*([A-Za-z0-9_.-]+)\s*(?:->>|-->>|->|-->|-x|--x)\s*([A-Za-z0-9_.-]+)\s*:\s*(.*)$"
)
_NODE_SHAPE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("datastore", re.compile(r"^([A-Za-z0-9_.-]+)\s*\[\((.+)\)\](?::::([A-Za-z0-9_.-]+))?$")),
    ("subroutine", re.compile(r"^([A-Za-z0-9_.-]+)\s*\[\[(.+)\]\](?::::([A-Za-z0-9_.-]+))?$")),
    ("stadium", re.compile(r"^([A-Za-z0-9_.-]+)\s*\(\[(.+)\]\)(?::::([A-Za-z0-9_.-]+))?$")),
    ("hexagon", re.compile(r"^([A-Za-z0-9_.-]+)\s*\{\{(.+)\}\}(?::::([A-Za-z0-9_.-]+))?$")),
    ("component", re.compile(r"^([A-Za-z0-9_.-]+)\s*\[(.+)\](?::::([A-Za-z0-9_.-]+))?$")),
    ("component", re.compile(r"^([A-Za-z0-9_.-]+)\s*\((.+)\)(?::::([A-Za-z0-9_.-]+))?$")),
    ("diamond", re.compile(r"^([A-Za-z0-9_.-]+)\s*\{(.+)\}(?::::([A-Za-z0-9_.-]+))?$")),
)
_BARE_ID_RE = re.compile(r"^([A-Za-z0-9_.-]+)(?::::([A-Za-z0-9_.-]+))?$")


@dataclass
class _NodeEntry:
    node_type: str
    name: str
    line: int
    raw_shape: str
    parent_boundary: str | None = None
    resolved: bool = True
    unresolved_reason: str | None = None


def _strip_quotes_and_stereo(raw_label: str) -> tuple[str, str | None]:
    stereo_match = _STEREOTYPE_RE.search(raw_label)
    stereo = stereo_match.group(1) if stereo_match else None
    cleaned = _STEREOTYPE_RE.sub("", raw_label).strip()
    if len(cleaned) >= 2 and (
        (cleaned[0] == '"' and cleaned[-1] == '"') or (cleaned[0] == "'" and cleaned[-1] == "'")
    ):
        cleaned = cleaned[1:-1]
    return cleaned.strip(), stereo


def _resolve_mermaid_shape(
    *,
    shape_hint: str,
    stereo: str | None,
    class_tag: str | None,
) -> tuple[str | None, str]:
    if class_tag:
        mapped = classify_known_element_token(class_tag)
        if mapped is not None:
            return mapped, f"class:{class_tag}"
        return None, f"class:{class_tag}"
    if stereo:
        mapped = classify_known_element_token(stereo)
        if mapped is not None:
            return mapped, f"stereotype:{stereo}"
        return None, f"stereotype:{stereo}"
    if shape_hint in {"hexagon", "diamond"}:
        # Hexagon / diamond without stereotype are ambiguous in architecture diagrams
        return None, shape_hint
    mapped = classify_known_element_token(shape_hint)
    if mapped is not None:
        return mapped, shape_hint
    return None, shape_hint


def _parse_node_token(token: str) -> tuple[str, str, str | None, str | None] | None:
    """Return `(node_id, label, resolved_type_or_None, raw_shape)` or None if empty."""
    part = token.strip()
    if not part:
        return None
    for hint, pat in _NODE_SHAPE_PATTERNS:
        m = pat.match(part)
        if m:
            nid, raw_label, class_tag = m.group(1), m.group(2), m.group(3)
            label, stereo = _strip_quotes_and_stereo(raw_label)
            ntype, raw_shape = _resolve_mermaid_shape(
                shape_hint=hint, stereo=stereo, class_tag=class_tag
            )
            return nid, label or nid, ntype, raw_shape

    bare = _BARE_ID_RE.match(part)
    if bare:
        nid, class_tag = bare.group(1), bare.group(2)
        if class_tag:
            ntype, raw_shape = _resolve_mermaid_shape(
                shape_hint="component", stereo=None, class_tag=class_tag
            )
            return nid, nid, ntype, raw_shape
        return nid, nid, "bare_ref", "bare_ref"
    return None


def _parse_v11_shape(line: str, line_no: int) -> tuple[str, _NodeEntry] | None:
    m = _V11_SHAPE_RE.match(line)
    if not m:
        return None
    nid = m.group(1)
    body = m.group(2)
    shape_m = re.search(r"shape\s*:\s*\"?([A-Za-z0-9_.-]+)\"?", body)
    label_m = re.search(r"label\s*:\s*\"([^\"]+)\"", body)
    raw_shape = shape_m.group(1) if shape_m else "unknown"
    label = label_m.group(1) if label_m else nid
    mapped = classify_known_element_token(raw_shape)
    if mapped is None:
        return nid, _NodeEntry(
            node_type="artifact.unresolved_shape",
            name=label,
            line=line_no,
            raw_shape=f"mermaid@{raw_shape}",
            resolved=False,
            unresolved_reason=f"Unrecognized Mermaid v11 shape '{raw_shape}'",
        )
    return nid, _NodeEntry(
        node_type=mapped,
        name=label,
        line=line_no,
        raw_shape=f"mermaid@{raw_shape}",
        resolved=True,
    )


def _register_token_node(
    registry: dict[str, _NodeEntry],
    *,
    token: str,
    line_no: int,
    active_boundary: str | None,
) -> list[str]:
    ids: list[str] = []
    for sub_tok in token.split("&"):
        parsed = _parse_node_token(sub_tok)
        if parsed is None:
            continue
        nid, label, rtype, raw_shape = parsed
        ids.append(nid)
        if rtype == "bare_ref":
            if nid not in registry:
                registry[nid] = _NodeEntry(
                    node_type="component",
                    name=label,
                    line=line_no,
                    raw_shape="bare_ref",
                    parent_boundary=active_boundary,
                )
            elif active_boundary and registry[nid].parent_boundary is None:
                registry[nid].parent_boundary = active_boundary
            continue

        resolved = rtype is not None
        node_type = rtype or "artifact.unresolved_shape"
        reason = None if resolved else f"Unrecognized Mermaid shape '{raw_shape}'"
        existing = registry.get(nid)
        if existing is None or existing.raw_shape == "bare_ref":
            registry[nid] = _NodeEntry(
                node_type=node_type,
                name=label,
                line=line_no,
                raw_shape=raw_shape or "unknown",
                parent_boundary=active_boundary or (existing.parent_boundary if existing else None),
                resolved=resolved,
                unresolved_reason=reason,
            )
    return ids


def _parse_mermaid_sequence(filename: str, lines: list[str]) -> ArtifactParseResult:
    registry: dict[str, _NodeEntry] = {}
    raw_edges: list[tuple[str, str, str, int]] = []
    nodes: list[ParsedArtifactNode] = []
    edges: list[ParsedArtifactEdge] = []
    facts: list[ParsedArtifactFact] = []
    unresolved: list[UnresolvedArtifactShape] = []

    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("%%") or line.lower().startswith("sequencediagram"):
            continue
        pm = _SEQ_PARTICIPANT_RE.match(line)
        if pm:
            kind_kw = pm.group(1).lower()
            pid = pm.group(2)
            raw_alias = pm.group(3) or pid
            label, stereo = _strip_quotes_and_stereo(raw_alias)
            if stereo:
                mapped = classify_known_element_token(stereo)
                if mapped is None:
                    registry[pid] = _NodeEntry(
                        node_type="artifact.unresolved_shape",
                        name=label or pid,
                        line=idx,
                        raw_shape=f"stereotype:{stereo}",
                        resolved=False,
                        unresolved_reason=f"Unrecognized Mermaid stereotype '{stereo}'",
                    )
                    continue
                node_type = mapped
            else:
                node_type = "actor" if kind_kw == "actor" else "component"
            registry[pid] = _NodeEntry(
                node_type=node_type,
                name=label or pid,
                line=idx,
                raw_shape=kind_kw,
            )
            continue

        mm = _SEQ_MSG_RE.match(line)
        if mm:
            src, dst, msg = mm.group(1), mm.group(2), mm.group(3).strip()
            registry.setdefault(
                src, _NodeEntry(node_type="component", name=src, line=idx, raw_shape="implicit")
            )
            registry.setdefault(
                dst, _NodeEntry(node_type="component", name=dst, line=idx, raw_shape="implicit")
            )
            raw_edges.append((src, dst, msg, idx))

    for nid, entry in registry.items():
        if not entry.resolved:
            unk, unk_node, unk_fact = make_unresolved_node_and_fact(
                filename=filename,
                element_id=nid,
                label=entry.name,
                raw_shape=entry.raw_shape,
                reason=entry.unresolved_reason or "Unrecognized Mermaid element",
                extractor="artifact:mermaid",
                searched=("mermaid.participant", "mermaid.stereotype"),
                line_start=entry.line,
                line_end=entry.line,
            )
            unresolved.append(unk)
            nodes.append(unk_node)
            facts.append(unk_fact)
            continue
        nodes.append(
            ParsedArtifactNode(
                stable_identity=nid,
                node_type=entry.node_type,
                name=entry.name,
                layer=layer_for_node_type(entry.node_type),
                attrs={"element_id": nid, "diagram_format": "mermaid"},
                evidence=ArtifactEvidenceSpec(
                    kind="diagram",
                    ref=f"{filename}#{nid}",
                    element_id=nid,
                    line_start=entry.line,
                    line_end=entry.line,
                    excerpt=f"{entry.node_type} {nid} ({entry.name})",
                ),
            )
        )

    for src, dst, msg, line_no in raw_edges:
        edge_id = f"{src}->{dst}@{line_no}"
        flow_attrs: dict[str, Any] = {"element_id": edge_id, "diagram_format": "mermaid"}
        flow_attrs.update(extract_flow_attributes(msg))
        edges.append(
            ParsedArtifactEdge(
                edge_type="data_flow",
                src_node_type=registry[src].node_type,
                src_identity=src,
                dst_node_type=registry[dst].node_type,
                dst_identity=dst,
                attrs=flow_attrs,
                evidence=ArtifactEvidenceSpec(
                    kind="diagram",
                    ref=f"{filename}#{edge_id}",
                    element_id=edge_id,
                    line_start=line_no,
                    line_end=line_no,
                    excerpt=f"{src}->>{dst}: {msg}",
                ),
            )
        )

    return sort_parse_result(
        fmt="mermaid",
        filename=filename,
        nodes=nodes,
        edges=edges,
        facts=facts,
        unresolved=unresolved,
    )


def parse_mermaid_diagram(*, filename: str, content: str) -> ArtifactParseResult:
    """Parse Mermaid flowchart or sequenceDiagram into canonical nodes, flows, and boundaries."""
    lines = content.splitlines()
    non_empty = [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("%%")]
    if not non_empty:
        raise ValidationError(f"Mermaid diagram '{filename}' is empty")

    header = non_empty[0].lower()
    if header.startswith("sequencediagram"):
        return _parse_mermaid_sequence(filename, lines)
    if not re.match(r"^(?:flowchart|graph)\b", header):
        raise ValidationError(f"Unsupported or invalid Mermaid header in '{filename}'")

    registry: dict[str, _NodeEntry] = {}
    boundary_stack: list[str] = []
    raw_edges: list[tuple[str, str, str, int]] = []

    for idx, raw_line in enumerate(lines[1:], start=2):
        line = raw_line.strip()
        if not line or line.startswith("%%"):
            continue
        lower = line.lower()
        if lower.startswith(("classdef ", "class ", "style ", "linkstyle ", "click ")):
            continue
        if lower == "end":
            if boundary_stack:
                boundary_stack.pop()
            continue

        sg_m = _SUBGRAPH_RE.match(line)
        if sg_m:
            raw_bid = sg_m.group(1) or sg_m.group(3) or f"subgraph_{idx}"
            b_label = sg_m.group(2) or sg_m.group(3) or raw_bid
            bid = re.sub(r"\s+", "_", raw_bid.strip())
            parent_b = boundary_stack[-1] if boundary_stack else None
            registry[bid] = _NodeEntry(
                node_type="trust_boundary",
                name=b_label.strip(),
                line=idx,
                raw_shape="subgraph",
                parent_boundary=parent_b,
            )
            boundary_stack.append(bid)
            continue

        active_boundary = boundary_stack[-1] if boundary_stack else None
        v11 = _parse_v11_shape(line, idx)
        if v11 is not None:
            nid, entry = v11
            entry.parent_boundary = active_boundary
            registry[nid] = entry
            continue

        matches = list(_EDGE_SPLIT_RE.finditer(line))
        if matches:
            pos = 0
            segments: list[str] = []
            labels: list[str] = []
            for m in matches:
                segments.append(line[pos : m.start()].strip())
                labels.append((m.group("label") or "").strip())
                pos = m.end()
            segments.append(line[pos:].strip())

            seg_ids = [
                _register_token_node(
                    registry, token=seg, line_no=idx, active_boundary=active_boundary
                )
                for seg in segments
            ]
            for i, label in enumerate(labels):
                for s_id in seg_ids[i]:
                    for d_id in seg_ids[i + 1]:
                        raw_edges.append((s_id, d_id, label, idx))
            continue

        _register_token_node(
            registry, token=line.rstrip(";"), line_no=idx, active_boundary=active_boundary
        )

    nodes: list[ParsedArtifactNode] = []
    edges: list[ParsedArtifactEdge] = []
    facts: list[ParsedArtifactFact] = []
    unresolved: list[UnresolvedArtifactShape] = []

    for nid, entry in registry.items():
        if not entry.resolved:
            unk, unk_node, unk_fact = make_unresolved_node_and_fact(
                filename=filename,
                element_id=nid,
                label=entry.name,
                raw_shape=entry.raw_shape,
                reason=entry.unresolved_reason or "Unrecognized Mermaid shape",
                extractor="artifact:mermaid",
                searched=("mermaid.node_shape", "mermaid.stereotype", "mermaid.v11_shape"),
                line_start=entry.line,
                line_end=entry.line,
                parent_identity=entry.parent_boundary,
                parent_node_type=(
                    registry[entry.parent_boundary].node_type
                    if entry.parent_boundary and entry.parent_boundary in registry
                    else None
                ),
            )
            unresolved.append(unk)
            nodes.append(unk_node)
            facts.append(unk_fact)
            continue

        ev = ArtifactEvidenceSpec(
            kind="diagram",
            ref=f"{filename}#{nid}",
            element_id=nid,
            line_start=entry.line,
            line_end=entry.line,
            excerpt=f"{entry.node_type} {nid} ({entry.name})",
        )
        parent_id = entry.parent_boundary if entry.parent_boundary in registry else None
        parent_type = registry[parent_id].node_type if parent_id else None
        node = ParsedArtifactNode(
            stable_identity=nid,
            node_type=entry.node_type,
            name=entry.name,
            parent_identity=parent_id,
            parent_node_type=parent_type,
            layer=layer_for_node_type(entry.node_type),
            attrs={
                "element_id": nid,
                "raw_shape": entry.raw_shape,
                "diagram_format": "mermaid",
            },
            evidence=ev,
        )
        nodes.append(node)
        if parent_id and parent_type:
            edges.append(
                ParsedArtifactEdge(
                    edge_type="contains",
                    src_node_type=parent_type,
                    src_identity=parent_id,
                    dst_node_type=entry.node_type,
                    dst_identity=nid,
                    attrs={"element_id": nid},
                    evidence=ev,
                )
            )

    for src, dst, label, line_no in raw_edges:
        if src not in registry or dst not in registry:
            continue
        edge_id = f"{src}->{dst}@{line_no}"
        flow_attrs: dict[str, Any] = {"element_id": edge_id, "diagram_format": "mermaid"}
        flow_attrs.update(extract_flow_attributes(label))
        ev = ArtifactEvidenceSpec(
            kind="diagram",
            ref=f"{filename}#{edge_id}",
            element_id=edge_id,
            line_start=line_no,
            line_end=line_no,
            excerpt=f"{src} --> {dst}: {label}" if label else f"{src} --> {dst}",
        )
        edges.append(
            ParsedArtifactEdge(
                edge_type="data_flow",
                src_node_type=registry[src].node_type,
                src_identity=src,
                dst_node_type=registry[dst].node_type,
                dst_identity=dst,
                attrs=flow_attrs,
                evidence=ev,
            )
        )
        if "encrypted" in flow_attrs:
            facts.append(
                ParsedArtifactFact(
                    subject_kind="edge",
                    edge_type="data_flow",
                    edge_src_type=registry[src].node_type,
                    edge_src_identity=src,
                    edge_dst_type=registry[dst].node_type,
                    edge_dst_identity=dst,
                    key="transport.encrypted",
                    value=bool(flow_attrs["encrypted"]),
                    status=FactStatus.PROPOSED,
                    confidence=0.8,
                    source_type=SourceType.DETERMINISTIC,
                    extractor="artifact:mermaid",
                    layer=Layer.APIS_INTEGRATIONS,
                    evidence=(ev,),
                )
            )

    return sort_parse_result(
        fmt="mermaid",
        filename=filename,
        nodes=nodes,
        edges=edges,
        facts=facts,
        unresolved=unresolved,
    )
