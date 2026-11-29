"""PlantUML component/deployment/sequence diagram parser (FR-D-1).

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

_CONTAINER_OPEN_RE = re.compile(
    r"^\s*(boundary|package|node|frame|Enterprise_Boundary|System_Boundary|Container_Boundary)"
    r"\s+(?:\"([^\"]+)\"|([A-Za-z0-9_.-]+))(?:\s+as\s+([A-Za-z0-9_.-]+))?(?:\s*<<([^>]+)>>)?\s*\{\s*$",
    re.IGNORECASE,
)
_ELEMENT_RE = re.compile(
    r"^\s*(actor|participant|component|database|storage|queue|collections|cloud|control|"
    r"rectangle|agent|node|boundary|([A-Za-z_][A-Za-z0-9_]*))\s+"
    r"(?:\"([^\"]+)\"|\[([^\]]+)\]|([A-Za-z0-9_.-]+))"
    r"(?:\s+as\s+([A-Za-z0-9_.-]+))?"
    r"(?:\s*<<\s*([A-Za-z0-9_.-]+)\s*>>)?\s*$",
    re.IGNORECASE,
)
_C4_MACRO_RE = re.compile(
    r"^\s*(Person|Person_Ext|System|System_Ext|Container|ContainerDb|Container_Ext|"
    r"ContainerQueue|Component)\s*\(\s*([A-Za-z0-9_.-]+)\s*,\s*\"([^\"]+)\"",
    re.IGNORECASE,
)
_C4_BOUNDARY_RE = re.compile(
    r"^\s*(Enterprise_Boundary|System_Boundary|Container_Boundary|Boundary)\s*\(\s*"
    r"([A-Za-z0-9_.-]+)\s*,\s*\"([^\"]+)\"\s*\)\s*\{\s*$",
    re.IGNORECASE,
)
_C4_REL_RE = re.compile(
    r"^\s*Rel(?:_D|_U|_L|_R)?\s*\(\s*([A-Za-z0-9_.-]+)\s*,\s*([A-Za-z0-9_.-]+)\s*,\s*"
    r"\"([^\"]*)\"(?:\s*,\s*\"([^\"]*)\")?\s*\)",
    re.IGNORECASE,
)
_ARROW_RE = re.compile(
    r"^\s*([A-Za-z0-9_.-]+)\s*(?:\.{1,2}|-{1,2}|={1,2})[<>]?[>]\s*([A-Za-z0-9_.-]+)"
    r"(?:\s*:\s*(.*))?$"
)
_SKIP_PREFIXES = (
    "@startuml",
    "@enduml",
    "skinparam",
    "title",
    "hide ",
    "show ",
    "left to right",
    "top to bottom",
    "'",
    "!",
)


@dataclass
class _PumlNode:
    node_type: str
    name: str
    line: int
    raw_shape: str
    parent_boundary: str | None = None
    resolved: bool = True
    unresolved_reason: str | None = None


def parse_plantuml_diagram(*, filename: str, content: str) -> ArtifactParseResult:
    """Parse PlantUML diagram syntax into canonical elements, boundaries, and flows."""
    lines = content.splitlines()
    if not any(ln.strip() for ln in lines):
        raise ValidationError(f"PlantUML diagram '{filename}' is empty")

    registry: dict[str, _PumlNode] = {}
    boundary_stack: list[str] = []
    raw_edges: list[tuple[str, str, str, int]] = []

    for idx, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.lower().startswith(_SKIP_PREFIXES):
            continue
        if line == "}":
            if boundary_stack:
                boundary_stack.pop()
            continue

        parent_id = boundary_stack[-1] if boundary_stack else None

        c4_b = _C4_BOUNDARY_RE.match(line)
        if c4_b:
            bid, bname = c4_b.group(2), c4_b.group(3)
            registry[bid] = _PumlNode(
                node_type="trust_boundary",
                name=bname,
                line=idx,
                raw_shape=c4_b.group(1),
                parent_boundary=parent_id,
            )
            boundary_stack.append(bid)
            continue

        c_open = _CONTAINER_OPEN_RE.match(line)
        if c_open:
            kw, quoted_name, bare_name, alias, stereo = (
                c_open.group(1),
                c_open.group(2),
                c_open.group(3),
                c_open.group(4),
                c_open.group(5),
            )
            name = quoted_name or bare_name or alias or f"boundary_{idx}"
            bid = alias or re.sub(r"\s+", "_", (bare_name or name).strip())
            resolved_type = classify_known_element_token(stereo) if stereo else "trust_boundary"
            registry[bid] = _PumlNode(
                node_type=resolved_type or "artifact.unresolved_shape",
                name=name,
                line=idx,
                raw_shape=stereo or kw,
                parent_boundary=parent_id,
                resolved=resolved_type is not None,
                unresolved_reason=(
                    None if resolved_type else f"Unrecognized PlantUML stereotype '{stereo}'"
                ),
            )
            boundary_stack.append(bid)
            continue

        c4_rel = _C4_REL_RE.match(line)
        if c4_rel:
            src, dst, desc, tech = (
                c4_rel.group(1),
                c4_rel.group(2),
                c4_rel.group(3),
                c4_rel.group(4) or "",
            )
            label = f"{desc} {tech}".strip()
            raw_edges.append((src, dst, label, idx))
            continue

        arr_m = _ARROW_RE.match(line)
        if arr_m:
            src, dst, msg = arr_m.group(1), arr_m.group(2), (arr_m.group(3) or "").strip()
            registry.setdefault(
                src,
                _PumlNode(
                    node_type="component",
                    name=src,
                    line=idx,
                    raw_shape="implicit",
                    parent_boundary=parent_id,
                ),
            )
            registry.setdefault(
                dst,
                _PumlNode(
                    node_type="component",
                    name=dst,
                    line=idx,
                    raw_shape="implicit",
                    parent_boundary=parent_id,
                ),
            )
            raw_edges.append((src, dst, msg, idx))
            continue

        c4_m = _C4_MACRO_RE.match(line)
        if c4_m:
            macro, nid, label = c4_m.group(1), c4_m.group(2), c4_m.group(3)
            mapped = classify_known_element_token(macro)
            if macro.lower() == "containerqueue":
                mapped = "queue"
            registry[nid] = _PumlNode(
                node_type=mapped or "artifact.unresolved_shape",
                name=label,
                line=idx,
                raw_shape=macro,
                parent_boundary=parent_id,
                resolved=mapped is not None,
                unresolved_reason=None if mapped else f"Unrecognized C4 PlantUML macro '{macro}'",
            )
            continue

        el_m = _ELEMENT_RE.match(line)
        if el_m:
            kw = el_m.group(1)
            name = el_m.group(3) or el_m.group(4) or el_m.group(5) or ""
            alias = el_m.group(6)
            stereo = el_m.group(7)
            nid = alias or re.sub(r"\s+", "_", name.strip())
            if stereo:
                mapped = classify_known_element_token(stereo)
                raw_shape = f"stereotype:{stereo}"
            else:
                mapped = classify_known_element_token(kw)
                raw_shape = kw
            registry[nid] = _PumlNode(
                node_type=mapped or "artifact.unresolved_shape",
                name=name.strip() or nid,
                line=idx,
                raw_shape=raw_shape,
                parent_boundary=parent_id,
                resolved=mapped is not None,
                unresolved_reason=(
                    None if mapped else f"Unrecognized PlantUML shape or stereotype '{raw_shape}'"
                ),
            )

    nodes: list[ParsedArtifactNode] = []
    edges: list[ParsedArtifactEdge] = []
    facts: list[ParsedArtifactFact] = []
    unresolved: list[UnresolvedArtifactShape] = []

    for nid, entry in registry.items():
        parent_type = (
            registry[entry.parent_boundary].node_type
            if entry.parent_boundary and entry.parent_boundary in registry
            else None
        )
        if not entry.resolved:
            unk, unk_node, unk_fact = make_unresolved_node_and_fact(
                filename=filename,
                element_id=nid,
                label=entry.name,
                raw_shape=entry.raw_shape,
                reason=entry.unresolved_reason or "Unrecognized PlantUML shape",
                extractor="artifact:plantuml",
                searched=("plantuml.keyword", "plantuml.stereotype"),
                line_start=entry.line,
                line_end=entry.line,
                parent_identity=entry.parent_boundary,
                parent_node_type=parent_type,
            )
            unresolved.append(unk)
            nodes.append(unk_node)
            facts.append(unk_fact)
            if entry.parent_boundary and parent_type:
                edges.append(
                    ParsedArtifactEdge(
                        edge_type="contains",
                        src_node_type=parent_type,
                        src_identity=entry.parent_boundary,
                        dst_node_type=unk_node.node_type,
                        dst_identity=nid,
                        attrs={"element_id": nid},
                        evidence=unk_node.evidence,
                    )
                )
            continue

        ev = ArtifactEvidenceSpec(
            kind="diagram",
            ref=f"{filename}#{nid}",
            element_id=nid,
            line_start=entry.line,
            line_end=entry.line,
            excerpt=f"{entry.raw_shape} {nid} ({entry.name})",
        )
        nodes.append(
            ParsedArtifactNode(
                stable_identity=nid,
                node_type=entry.node_type,
                name=entry.name,
                parent_identity=entry.parent_boundary,
                parent_node_type=parent_type,
                layer=layer_for_node_type(entry.node_type),
                attrs={
                    "element_id": nid,
                    "raw_shape": entry.raw_shape,
                    "diagram_format": "plantuml",
                },
                evidence=ev,
            )
        )
        if entry.parent_boundary and parent_type:
            edges.append(
                ParsedArtifactEdge(
                    edge_type="contains",
                    src_node_type=parent_type,
                    src_identity=entry.parent_boundary,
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
        flow_attrs: dict[str, Any] = {"element_id": edge_id, "diagram_format": "plantuml"}
        flow_attrs.update(extract_flow_attributes(label))
        ev = ArtifactEvidenceSpec(
            kind="diagram",
            ref=f"{filename}#{edge_id}",
            element_id=edge_id,
            line_start=line_no,
            line_end=line_no,
            excerpt=f"{src} -> {dst}: {label}" if label else f"{src} -> {dst}",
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
                    extractor="artifact:plantuml",
                    layer=Layer.APIS_INTEGRATIONS,
                    evidence=(ev,),
                )
            )

    return sort_parse_result(
        fmt="plantuml",
        filename=filename,
        nodes=nodes,
        edges=edges,
        facts=facts,
        unresolved=unresolved,
    )
