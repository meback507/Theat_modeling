"""Tier-1/Tier-2 contextual graph slicer for LLM threat reasoning (FR-T-2, FR-T-3)."""

from __future__ import annotations

import json
import uuid
from collections.abc import Mapping, Sequence
from typing import Any

from pydantic import BaseModel, Field

from tmp.core.llm.prompts import DataBlock
from tmp.core.model.entities import Edge, Fact, Node
from tmp.core.model.keys import normalize_edge_type, normalize_node_type
from tmp.core.model.orm import EdgeORM, FactORM, NodeORM
from tmp.core.model.provenance import EvidenceInput
from tmp.engine.candidates import ThreatCandidate


class ReasoningSlice(BaseModel):
    """Compact bounded architectural slice supplied to `P-THREAT-CONTEXT` / `P-ABUSE-CASE`."""

    slice_id: str
    focus_node_id: uuid.UUID
    focus_stable_key: str
    focus_kind: str
    slice_json: str
    facts_json: str
    candidates_json: str
    data_blocks: list[DataBlock] = Field(default_factory=list)
    valid_fact_ids: set[uuid.UUID] = Field(default_factory=set)
    valid_target_keys: set[str] = Field(default_factory=set)


def _node_evidence(
    node: Node | NodeORM,
    ev_map: Mapping[tuple[str, uuid.UUID], Sequence[EvidenceInput]],
) -> Sequence[EvidenceInput]:
    mapped = ev_map.get(("node", node.id))
    if mapped is not None:
        return mapped
    if isinstance(node, Node):
        return node.evidence
    return ()


def _fact_evidence(
    fact: Fact | FactORM,
    ev_map: Mapping[tuple[str, uuid.UUID], Sequence[EvidenceInput]],
) -> Sequence[EvidenceInput]:
    mapped = ev_map.get(("fact", fact.id))
    if mapped is not None:
        return mapped
    if isinstance(fact, Fact):
        return fact.provenance.evidence
    return ()


def _fact_dict(fact: Fact | FactORM) -> dict[str, Any]:
    if isinstance(fact, Fact):
        return {
            "id": str(fact.id),
            "subject_kind": fact.subject_kind,
            "subject_id": str(fact.subject_id),
            "key": fact.key,
            "value": fact.value,
            "status": fact.provenance.status.value,
            "confidence": float(fact.provenance.confidence),
            "searched": fact.provenance.searched,
        }
    return {
        "id": str(fact.id),
        "subject_kind": fact.subject_kind,
        "subject_id": str(fact.subject_id),
        "key": fact.key,
        "value": fact.value,
        "status": fact.status.value,
        "confidence": float(fact.confidence),
        "searched": fact.searched,
    }


def _to_data_block(ev: EvidenceInput) -> DataBlock:
    range_dict = ev.range or {}
    start_line = range_dict.get("start_line")
    end_line = range_dict.get("end_line")
    content = ev.excerpt_redacted or f"[reference: {ev.kind}:{ev.ref}]"
    return DataBlock(
        kind=ev.kind,
        ref=ev.ref,
        start_line=int(start_line) if isinstance(start_line, int) else None,
        end_line=int(end_line) if isinstance(end_line, int) else None,
        content=content,
    )


def build_reasoning_slices(
    *,
    nodes: Sequence[Node | NodeORM],
    edges: Sequence[Edge | EdgeORM],
    facts: Sequence[Fact | FactORM],
    candidates: Sequence[ThreatCandidate],
    evidence_by_owner: Mapping[tuple[str, uuid.UUID], Sequence[EvidenceInput]] | None = None,
    max_excerpts: int = 3,
    max_slices: int = 20,
    focus_node_keys: set[str] | None = None,
) -> list[ReasoningSlice]:
    """Partition canonical model into compact per-component / per-boundary slices."""
    if not nodes:
        return []
    if focus_node_keys is not None and len(focus_node_keys) == 0:
        return []

    ev_map = evidence_by_owner or {}
    node_by_id = {n.id: n for n in nodes}
    focus_nodes = [
        n
        for n in sorted(nodes, key=lambda item: item.stable_key)
        if normalize_node_type(n.type) in {"component", "trust_boundary"}
        and (focus_node_keys is None or n.stable_key in focus_node_keys)
    ]
    if not focus_nodes:
        if focus_node_keys is not None:
            focus_nodes = [
                n
                for n in sorted(nodes, key=lambda item: item.stable_key)
                if n.stable_key in focus_node_keys
            ]
        else:
            focus_nodes = list(sorted(nodes, key=lambda item: item.stable_key)[:1])
    focus_nodes = focus_nodes[:max_slices]

    slices: list[ReasoningSlice] = []
    for focus in focus_nodes:
        slice_node_ids: set[uuid.UUID] = {focus.id}
        for candidate_node in nodes:
            if candidate_node.parent_node_id == focus.id:
                slice_node_ids.add(candidate_node.id)

        touching_edges: list[Edge | EdgeORM] = []
        for edge in edges:
            if edge.src_node_id in slice_node_ids or edge.dst_node_id in slice_node_ids:
                touching_edges.append(edge)
                if normalize_edge_type(edge.type) != "contains":
                    slice_node_ids.add(edge.src_node_id)
                    slice_node_ids.add(edge.dst_node_id)

        slice_edge_ids = {e.id for e in touching_edges}
        valid_targets = {node_by_id[nid].stable_key for nid in slice_node_ids if nid in node_by_id}
        valid_targets.update(e.stable_key for e in touching_edges)

        slice_facts = [
            f
            for f in facts
            if (f.subject_kind == "node" and f.subject_id in slice_node_ids)
            or (f.subject_kind == "edge" and f.subject_id in slice_edge_ids)
            or f.subject_kind == "project"
        ]
        slice_candidates = [
            c
            for c in candidates
            if c.target_stable_key in valid_targets
            or any(tid in slice_node_ids for _, tid in c.target_links)
        ]

        blocks: list[DataBlock] = []
        seen_sigs: set[tuple[str, str, str]] = set()
        for f in slice_facts:
            for ev in _fact_evidence(f, ev_map):
                sig = (ev.kind, ev.ref, str(ev.range))
                if sig not in seen_sigs and len(blocks) < max_excerpts:
                    seen_sigs.add(sig)
                    blocks.append(_to_data_block(ev))
        for nid in sorted(slice_node_ids):
            node = node_by_id.get(nid)
            if node is None:
                continue
            for ev in _node_evidence(node, ev_map):
                sig = (ev.kind, ev.ref, str(ev.range))
                if sig not in seen_sigs and len(blocks) < max_excerpts:
                    seen_sigs.add(sig)
                    blocks.append(_to_data_block(ev))

        slice_payload = {
            "focus": {
                "stable_key": focus.stable_key,
                "type": focus.type,
                "name": focus.name,
            },
            "nodes": [
                {
                    "stable_key": node_by_id[nid].stable_key,
                    "type": node_by_id[nid].type,
                    "name": node_by_id[nid].name,
                    "attrs": dict(node_by_id[nid].attrs),
                }
                for nid in sorted(slice_node_ids)
                if nid in node_by_id
            ],
            "edges": [
                {
                    "stable_key": e.stable_key,
                    "type": e.type,
                    "src": node_by_id[e.src_node_id].stable_key
                    if e.src_node_id in node_by_id
                    else str(e.src_node_id),
                    "dst": node_by_id[e.dst_node_id].stable_key
                    if e.dst_node_id in node_by_id
                    else str(e.dst_node_id),
                }
                for e in sorted(touching_edges, key=lambda item: item.stable_key)
            ],
        }
        facts_payload = [_fact_dict(f) for f in slice_facts]
        candidates_payload = [
            {
                "candidate_id": c.canonical_threat_key,
                "rule_id": c.rule_id,
                "title": c.title,
                "weakness_class": c.weakness_class,
                "target_stable_key": c.target_stable_key,
                "confidence": c.confidence,
                "needs_info": c.needs_info,
            }
            for c in slice_candidates
        ]

        slices.append(
            ReasoningSlice(
                slice_id=f"slice:{focus.stable_key}",
                focus_node_id=focus.id,
                focus_stable_key=focus.stable_key,
                focus_kind=normalize_node_type(focus.type),
                slice_json=json.dumps(slice_payload, sort_keys=True),
                facts_json=json.dumps(facts_payload, sort_keys=True),
                candidates_json=json.dumps(candidates_payload, sort_keys=True),
                data_blocks=blocks,
                valid_fact_ids={f.id for f in slice_facts},
                valid_target_keys=valid_targets,
            )
        )

    return slices


def extract_workflow_payload(facts: Sequence[Fact | FactORM]) -> list[dict[str, Any]]:
    """Collect project workflow and business-invariant facts for `P-ABUSE-CASE`."""
    workflows: list[dict[str, Any]] = []
    for f in facts:
        if f.key in {"biz.invariant", "biz.workflow"}:
            workflows.append({"fact_id": str(f.id), "key": f.key, "value": f.value})
    return workflows
