"""Structurizr DSL workspace/model parser (FR-D-1).

Requirements: FR-D-1, FR-M-1, FR-M-2, AGENTS.md Rules 1, 2.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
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

_REL_RE = re.compile(r"^\s*([A-Za-z0-9_.*-]+)\s*->\s*([A-Za-z0-9_.*-]+)(.*)$")
_ASSIGN_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*=\s*([A-Za-z_][A-Za-z0-9_]*)\s*(.*)$")
_BARE_ELEM_RE = re.compile(
    r"^\s*(person|softwareSystem|container|component|deploymentNode|group|enterprise)\s+(.*)$",
    re.IGNORECASE,
)


@dataclass
class _StructNode:
    ident: str
    node_type: str
    name: str
    line: int
    raw_kind: str
    parent_ident: str | None = None
    attrs: dict[str, Any] = field(default_factory=dict)
    resolved: bool = True
    unresolved_reason: str | None = None


def _split_dsl_tokens(tail: str) -> list[str]:
    clean = tail.rstrip("{").strip()
    if not clean:
        return []
    try:
        return shlex.split(clean)
    except ValueError:
        return re.findall(r'"([^"]*)"|(\S+)', clean)


def _flat_tokens(tail: str) -> list[str]:
    raw = _split_dsl_tokens(tail)
    out: list[str] = []
    for item in raw:
        if isinstance(item, tuple):
            val = item[0] or item[1]
            if val:
                out.append(val)
        elif item:
            out.append(item)
    return out


def _classify_structurizr_element(
    *,
    keyword: str,
    technology: str | None,
    tags_raw: str | None,
) -> tuple[str | None, str]:
    kw_low = keyword.lower()
    tags = [t.strip().lower() for t in (tags_raw or "").split(",") if t.strip()]

    for tag in tags:
        mapped_tag = classify_known_element_token(tag)
        if mapped_tag is not None:
            return mapped_tag, f"{keyword}[tag:{tag}]"
        if tag in {"unknown", "unknownshape"}:
            return None, f"{keyword}[tag:{tag}]"

    if technology:
        for tech_part in re.split(r"[,/\s]+", technology.lower()):
            if tech_part in {
                "postgresql",
                "postgres",
                "mysql",
                "mariadb",
                "mongodb",
                "redis",
                "dynamodb",
                "sqlite",
                "rds",
                "s3",
            }:
                return "datastore", f"{keyword}[tech:{technology}]"
            if tech_part in {"kafka", "rabbitmq", "sqs", "activemq", "nats", "pubsub"}:
                return "queue", f"{keyword}[tech:{technology}]"

    mapped_kw = classify_known_element_token(kw_low)
    if mapped_kw is not None:
        return mapped_kw, keyword
    return None, keyword


def parse_structurizr_dsl(*, filename: str, content: str) -> ArtifactParseResult:
    """Parse Structurizr DSL workspaces into canonical elements, groups, and relationships."""
    lines = content.splitlines()
    if not any(ln.strip() for ln in lines):
        raise ValidationError(f"Structurizr DSL '{filename}' is empty")

    registry: dict[str, _StructNode] = {}
    scope_stack: list[tuple[str, str | None]] = []
    raw_edges: list[tuple[str, str, str, str, int]] = []
    seen_workspace_or_model = False

    for idx, raw_line in enumerate(lines, start=1):
        line = re.sub(r"//.*$", "", raw_line).strip()
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        opens_block = line.endswith("{")

        if line == "}":
            if scope_stack:
                scope_stack.pop()
            continue

        lower = line.lower()
        if lower.startswith(("views ", "views{", "styles ", "styles{", "configuration")):
            if opens_block:
                scope_stack.append(("ignored", None))
            continue
        if scope_stack and scope_stack[-1][0] == "ignored":
            if opens_block:
                scope_stack.append(("ignored", None))
            continue

        if lower.startswith("workspace"):
            seen_workspace_or_model = True
            if opens_block:
                scope_stack.append(("workspace", None))
            continue
        if lower.startswith("model"):
            seen_workspace_or_model = True
            if opens_block:
                scope_stack.append(("model", None))
            continue

        current_parent = next(
            (parent for kind, parent in reversed(scope_stack) if parent is not None),
            None,
        )

        group_m = re.match(r"^\s*group\s+\"([^\"]+)\"\s*\{\s*$", line, re.IGNORECASE)
        if group_m:
            gname = group_m.group(1).strip()
            gid = f"group_{re.sub(r'[^A-Za-z0-9_.-]+', '_', gname.lower()).strip('_')}_{idx}"
            registry[gid] = _StructNode(
                ident=gid,
                node_type="trust_boundary",
                name=gname,
                line=idx,
                raw_kind="group",
                parent_ident=current_parent,
            )
            scope_stack.append(("group", gid))
            continue

        ent_m = re.match(r"^\s*enterprise\s+\"([^\"]+)\"\s*\{\s*$", line, re.IGNORECASE)
        if ent_m:
            ename = ent_m.group(1).strip()
            eid = f"enterprise_{re.sub(r'[^A-Za-z0-9_.-]+', '_', ename.lower()).strip('_')}_{idx}"
            registry[eid] = _StructNode(
                ident=eid,
                node_type="trust_boundary",
                name=ename,
                line=idx,
                raw_kind="enterprise",
                parent_ident=current_parent,
            )
            scope_stack.append(("enterprise", eid))
            continue

        rel_m = _REL_RE.match(line)
        if rel_m:
            src, dst, tail = rel_m.group(1), rel_m.group(2), rel_m.group(3)
            toks = _flat_tokens(tail)
            desc = toks[0] if len(toks) >= 1 else ""
            tech = toks[1] if len(toks) >= 2 else ""
            raw_edges.append((src, dst, desc, tech, idx))
            if opens_block:
                scope_stack.append(("rel", None))
            continue

        assign_m = _ASSIGN_RE.match(line)
        if assign_m:
            ident, kw, tail = assign_m.group(1), assign_m.group(2), assign_m.group(3)
            toks = _flat_tokens(tail)
            name = toks[0] if toks else ident
            elem_desc: str | None = toks[1] if len(toks) >= 2 else None
            elem_tech: str | None = toks[2] if len(toks) >= 3 else None
            elem_tags: str | None = toks[3] if len(toks) >= 4 else None
            if kw.lower() in {"person", "softwaresystem"} and len(toks) >= 3 and elem_tags is None:
                elem_tags = elem_tech
                elem_tech = None
            resolved_type, raw_kind = _classify_structurizr_element(
                keyword=kw,
                technology=elem_tech,
                tags_raw=elem_tags,
            )
            extra_attrs: dict[str, Any] = {}
            if elem_desc:
                extra_attrs["description"] = elem_desc
            if elem_tech:
                extra_attrs["technology"] = elem_tech
            registry[ident] = _StructNode(
                ident=ident,
                node_type=resolved_type or "artifact.unresolved_shape",
                name=name,
                line=idx,
                raw_kind=raw_kind,
                parent_ident=current_parent,
                attrs=extra_attrs,
                resolved=resolved_type is not None,
                unresolved_reason=(
                    None
                    if resolved_type is not None
                    else f"Unrecognized Structurizr element '{raw_kind}'"
                ),
            )
            if opens_block:
                scope_stack.append(("element", ident))
            continue

        bare_m = _BARE_ELEM_RE.match(line)
        if bare_m:
            kw, tail = bare_m.group(1), bare_m.group(2)
            toks = _flat_tokens(tail)
            name = toks[0] if toks else f"{kw}_{idx}"
            ident = re.sub(r"[^A-Za-z0-9_.-]+", "_", name.lower()).strip("_") or f"{kw}_{idx}"
            resolved_type, raw_kind = _classify_structurizr_element(
                keyword=kw,
                technology=toks[2] if len(toks) >= 3 else None,
                tags_raw=toks[3] if len(toks) >= 4 else None,
            )
            registry[ident] = _StructNode(
                ident=ident,
                node_type=resolved_type or "artifact.unresolved_shape",
                name=name,
                line=idx,
                raw_kind=raw_kind,
                parent_ident=current_parent,
                resolved=resolved_type is not None,
                unresolved_reason=(
                    None if resolved_type else f"Unrecognized Structurizr element '{raw_kind}'"
                ),
            )
            if opens_block:
                scope_stack.append(("element", ident))
            continue

        if opens_block:
            scope_stack.append(("unknown_block", current_parent))

    if not seen_workspace_or_model and not registry:
        raise ValidationError(f"Input '{filename}' is not valid Structurizr DSL")

    nodes: list[ParsedArtifactNode] = []
    edges: list[ParsedArtifactEdge] = []
    facts: list[ParsedArtifactFact] = []
    unresolved: list[UnresolvedArtifactShape] = []

    for ident, entry in registry.items():
        parent_type = (
            registry[entry.parent_ident].node_type
            if entry.parent_ident and entry.parent_ident in registry
            else None
        )
        if not entry.resolved:
            unk, unk_node, unk_fact = make_unresolved_node_and_fact(
                filename=filename,
                element_id=ident,
                label=entry.name,
                raw_shape=entry.raw_kind,
                reason=entry.unresolved_reason or "Unrecognized Structurizr construct",
                extractor="artifact:structurizr",
                searched=(
                    "structurizr.element_keyword",
                    "structurizr.tags",
                    "structurizr.technology",
                ),
                line_start=entry.line,
                line_end=entry.line,
                parent_identity=entry.parent_ident,
                parent_node_type=parent_type,
            )
            unresolved.append(unk)
            nodes.append(unk_node)
            facts.append(unk_fact)
            if entry.parent_ident and parent_type:
                edges.append(
                    ParsedArtifactEdge(
                        edge_type="contains",
                        src_node_type=parent_type,
                        src_identity=entry.parent_ident,
                        dst_node_type=unk_node.node_type,
                        dst_identity=ident,
                        attrs={"element_id": ident},
                        evidence=unk_node.evidence,
                    )
                )
            continue

        ev = ArtifactEvidenceSpec(
            kind="diagram",
            ref=f"{filename}#{ident}",
            element_id=ident,
            line_start=entry.line,
            line_end=entry.line,
            excerpt=f"{entry.raw_kind} {ident} ({entry.name})",
        )
        node_attrs = {
            "element_id": ident,
            "raw_shape": entry.raw_kind,
            "diagram_format": "structurizr",
            **entry.attrs,
        }
        nodes.append(
            ParsedArtifactNode(
                stable_identity=ident,
                node_type=entry.node_type,
                name=entry.name,
                parent_identity=entry.parent_ident,
                parent_node_type=parent_type,
                layer=layer_for_node_type(entry.node_type),
                attrs=node_attrs,
                evidence=ev,
                confidence=0.9,
            )
        )
        if entry.parent_ident and parent_type:
            edges.append(
                ParsedArtifactEdge(
                    edge_type="contains",
                    src_node_type=parent_type,
                    src_identity=entry.parent_ident,
                    dst_node_type=entry.node_type,
                    dst_identity=ident,
                    attrs={"element_id": ident},
                    evidence=ev,
                )
            )

    for src, dst, desc, tech, line_no in raw_edges:
        if src not in registry or dst not in registry:
            continue
        edge_id = f"{src}->{dst}@{line_no}"
        combined = " ".join(part for part in (desc, tech) if part)
        flow_attrs: dict[str, Any] = {
            "element_id": edge_id,
            "diagram_format": "structurizr",
        }
        flow_attrs.update(extract_flow_attributes(combined))
        if tech:
            flow_attrs["technology"] = tech
        ev = ArtifactEvidenceSpec(
            kind="diagram",
            ref=f"{filename}#{edge_id}",
            element_id=edge_id,
            line_start=line_no,
            line_end=line_no,
            excerpt=f"{src} -> {dst}: {combined or 'relationship'}",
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
                confidence=0.9,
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
                    confidence=0.85,
                    source_type=SourceType.DETERMINISTIC,
                    extractor="artifact:structurizr",
                    layer=Layer.APIS_INTEGRATIONS,
                    evidence=(ev,),
                )
            )

    return sort_parse_result(
        fmt="structurizr",
        filename=filename,
        nodes=nodes,
        edges=edges,
        facts=facts,
        unresolved=unresolved,
    )
