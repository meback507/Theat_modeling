"""Contextual threat reasoning (`P-THREAT-CONTEXT`) and abuse-case (`P-ABUSE-CASE`) integration.

Requirements: FR-T-2, FR-T-3, FR-T-5, FR-V-7.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Mapping, Sequence
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from tmp.core.llm.gateway import GatewayRequest, LLMGateway
from tmp.core.model.entities import Edge, Fact, Node
from tmp.core.model.enums import Layer, Severity
from tmp.core.model.orm import EdgeORM, FactORM, NodeORM
from tmp.core.model.provenance import EvidenceInput, EvidenceKind
from tmp.engine.candidates import RuleTagRef, ThreatCandidate, canonical_threat_key_for
from tmp.engine.slicer import ReasoningSlice, extract_workflow_payload


class ReasoningOutput(BaseModel):
    """Validated LLM-generated candidates plus token/rejection telemetry."""

    candidates: list[ThreatCandidate] = Field(default_factory=list)
    rejected_count: int = 0
    tokens_in: int = 0
    tokens_out: int = 0
    cost_usd: float = 0.0
    calls_made: int = 0


def _index_evidence(
    *,
    nodes: Sequence[Node | NodeORM],
    edges: Sequence[Edge | EdgeORM],
    facts: Sequence[Fact | FactORM],
    ev_map: Mapping[tuple[str, uuid.UUID], Sequence[EvidenceInput]],
) -> dict[tuple[str, uuid.UUID], list[EvidenceInput]]:
    indexed: dict[tuple[str, uuid.UUID], list[EvidenceInput]] = {
        k: list(v) for k, v in ev_map.items()
    }
    for n in nodes:
        if isinstance(n, Node) and ("node", n.id) not in indexed:
            indexed[("node", n.id)] = list(n.evidence)
    for e in edges:
        if isinstance(e, Edge) and ("edge", e.id) not in indexed:
            indexed[("edge", e.id)] = list(e.evidence)
    for f in facts:
        if isinstance(f, Fact) and ("fact", f.id) not in indexed:
            indexed[("fact", f.id)] = list(f.provenance.evidence)
    return indexed


def _fact_confidence(fact: Fact | FactORM) -> float:
    if isinstance(fact, Fact):
        return float(fact.provenance.confidence)
    return float(fact.confidence)


def _block_to_evidence(block_id: str, slc: ReasoningSlice) -> EvidenceInput | None:
    if not block_id.startswith("E"):
        return None
    try:
        idx = int(block_id[1:]) - 1
    except ValueError:
        return None
    if idx < 0 or idx >= len(slc.data_blocks):
        return None
    block = slc.data_blocks[idx]
    kind_lit: EvidenceKind = block.kind  # type: ignore[assignment]
    rng: dict[str, Any] | None = None
    if block.start_line is not None or block.end_line is not None:
        rng = {}
        if block.start_line is not None:
            rng["start_line"] = block.start_line
        if block.end_line is not None:
            rng["end_line"] = block.end_line
    return EvidenceInput(
        kind=kind_lit,
        ref=block.ref,
        range=rng,
        excerpt_redacted=block.content[:600],
    )


def _parse_valid_uuids(raw_ids: Sequence[str], allowed: set[uuid.UUID]) -> list[uuid.UUID]:
    parsed: list[uuid.UUID] = []
    for raw in raw_ids:
        try:
            uid = uuid.UUID(str(raw).strip())
        except ValueError:
            continue
        if uid in allowed and uid not in parsed:
            parsed.append(uid)
    return parsed


def run_contextual_reasoning(
    *,
    gateway: LLMGateway,
    slices: Sequence[ReasoningSlice],
    nodes: Sequence[Node | NodeORM],
    edges: Sequence[Edge | EdgeORM],
    facts: Sequence[Fact | FactORM],
    evidence_by_owner: Mapping[tuple[str, uuid.UUID], Sequence[EvidenceInput]] | None = None,
    methodology: str = "stride",
    taxonomies: Sequence[str] | None = None,
    run_id: uuid.UUID | None = None,
    session: Session | None = None,
) -> ReasoningOutput:
    """Invoke `P-THREAT-CONTEXT` per component/boundary slice and validate grounding (FR-T-2)."""
    if not slices:
        return ReasoningOutput()

    ev_index = _index_evidence(
        nodes=nodes, edges=edges, facts=facts, ev_map=evidence_by_owner or {}
    )
    node_by_key = {n.stable_key: n for n in nodes}
    edge_by_key = {e.stable_key: e for e in edges}
    fact_by_id = {f.id: f for f in facts}
    all_fact_ids = set(fact_by_id.keys())

    taxonomy_label = ", ".join(taxonomies) if taxonomies else "STRIDE, OWASP-API, CWE"
    out = ReasoningOutput()

    for slc in slices:
        req = GatewayRequest(
            prompt_id="P-THREAT-CONTEXT",
            prompt_version="v1",
            variables={
                "methodology": methodology or "stride",
                "taxonomies": taxonomy_label,
                "slice_json": slc.slice_json,
                "facts_json": slc.facts_json,
                "candidates_json": slc.candidates_json,
            },
            data_blocks=list(slc.data_blocks),
            run_id=run_id,
            stage="threat_generation",
        )
        outcome = gateway.invoke(req, session=session)
        out.calls_made += 1
        out.tokens_in += outcome.tokens_in
        out.tokens_out += outcome.tokens_out
        out.cost_usd += outcome.cost_usd

        if outcome.status != "ok":
            continue

        raw_threats = outcome.data.get("new_threats") or []
        for item in raw_threats:
            if not isinstance(item, dict):
                out.rejected_count += 1
                continue
            target_ref = str(item.get("target_ref", "")).strip()
            target_node = node_by_key.get(target_ref)
            target_edge = edge_by_key.get(target_ref)
            if target_node is None and target_edge is None:
                out.rejected_count += 1
                continue

            cited_facts = _parse_valid_uuids(item.get("fact_ids") or [], all_fact_ids)
            cited_ev: list[EvidenceInput] = []
            for eid in item.get("evidence_ids") or []:
                ev = _block_to_evidence(str(eid), slc)
                if ev is not None:
                    cited_ev.append(ev)

            # FR-T-2 & 09-LLM-PROMPTS: Require at least one valid fact_id or evidence_id
            if not cited_facts and not cited_ev:
                out.rejected_count += 1
                continue

            for fid in cited_facts:
                for ev in ev_index.get(("fact", fid), ()):
                    if ev not in cited_ev:
                        cited_ev.append(ev)

            if target_node is not None:
                tkind = "node"
                tid = target_node.id
                tkey = target_node.stable_key
                tname = target_node.name
                if not cited_ev:
                    cited_ev.extend(ev_index.get(("node", tid), ()))
            elif target_edge is not None:
                tkind = "edge"
                tid = target_edge.id
                tkey = target_edge.stable_key
                tname = target_edge.stable_key
                if not cited_ev:
                    cited_ev.extend(ev_index.get(("edge", tid), ()))
            else:
                out.rejected_count += 1
                continue

            if not cited_ev:
                out.rejected_count += 1
                continue

            llm_conf = float(item.get("confidence", 0.5))
            min_fact_conf = min(
                [
                    llm_conf,
                    *(
                        _fact_confidence(fact_by_id[fid])
                        for fid in cited_facts
                        if fid in fact_by_id
                    ),
                ]
            )
            weakness = str(item.get("weakness_class", "contextual_weakness"))
            vector = str(item.get("attack_vector", "architectural_exposure"))
            tags = [
                RuleTagRef(scheme=str(t["scheme"]), code=str(t["code"]))
                for t in (item.get("tags") or [])
                if isinstance(t, dict) and t.get("scheme") and t.get("code")
            ] or [RuleTagRef(scheme="STRIDE", code="T")]

            out.candidates.append(
                ThreatCandidate(
                    canonical_threat_key=canonical_threat_key_for(
                        target_stable_key=tkey,
                        weakness_class=weakness,
                        attack_vector=vector,
                    ),
                    rule_id="P-THREAT-CONTEXT",
                    rule_version=1,
                    pack="llm_reasoning",
                    title=str(item.get("title", "Contextual Threat"))[:200],
                    scenario=str(item.get("scenario", ""))[:800],
                    layer=Layer(str(item.get("layer", "design_code"))),
                    weakness_class=weakness,
                    attack_vector=vector,
                    severity_hint=Severity.HIGH,
                    target_kind=tkind,  # type: ignore[arg-type]
                    target_id=tid,
                    target_stable_key=tkey,
                    target_name=tname,
                    target_links=[(tkind, tid)],
                    supporting_fact_ids=cited_facts,
                    evidence=cited_ev,
                    confidence=round(max(0.0, min(1.0, min_fact_conf)), 2),
                    needs_info=False,
                    tags=tags,
                    mitigation_refs=["MIT-AUTHZ-OBJ", "MIT-INPUT-PARAM"],
                )
            )

    return out


def run_abuse_case_reasoning(
    *,
    gateway: LLMGateway,
    business_rules: Sequence[Any],
    slices: Sequence[ReasoningSlice],
    nodes: Sequence[Node | NodeORM],
    edges: Sequence[Edge | EdgeORM],
    facts: Sequence[Fact | FactORM],
    evidence_by_owner: Mapping[tuple[str, uuid.UUID], Sequence[EvidenceInput]] | None = None,
    run_id: uuid.UUID | None = None,
    session: Session | None = None,
) -> ReasoningOutput:
    """Invoke `P-ABUSE-CASE` using project business rules & workflows (FR-T-3)."""
    workflows = extract_workflow_payload(facts)
    if (not business_rules and not workflows) or not slices:
        return ReasoningOutput()

    ev_index = _index_evidence(
        nodes=nodes, edges=edges, facts=facts, ev_map=evidence_by_owner or {}
    )
    node_by_key = {n.stable_key: n for n in nodes}
    edge_by_key = {e.stable_key: e for e in edges}
    fact_by_id = {f.id: f for f in facts}
    all_fact_ids = set(fact_by_id.keys())

    rules_payload = [
        {"rule_id": f"BR-{idx}", "rule": rule} for idx, rule in enumerate(business_rules, start=1)
    ]
    out = ReasoningOutput()

    # Run bounded abuse-case pass across top component slices (up to 3 slices)
    for slc in slices[:3]:
        req = GatewayRequest(
            prompt_id="P-ABUSE-CASE",
            prompt_version="v1",
            variables={
                "business_rules_json": json.dumps(rules_payload, sort_keys=True),
                "workflows_json": json.dumps(workflows, sort_keys=True),
                "slice_json": slc.slice_json,
            },
            data_blocks=list(slc.data_blocks),
            run_id=run_id,
            stage="threat_generation",
        )
        outcome = gateway.invoke(req, session=session)
        out.calls_made += 1
        out.tokens_in += outcome.tokens_in
        out.tokens_out += outcome.tokens_out
        out.cost_usd += outcome.cost_usd

        if outcome.status != "ok":
            continue

        for case in outcome.data.get("abuse_cases") or []:
            if not isinstance(case, dict):
                out.rejected_count += 1
                continue
            target_ref = str(case.get("target_ref", "")).strip()
            target_node = node_by_key.get(target_ref)
            target_edge = edge_by_key.get(target_ref)
            if target_node is None and target_edge is None:
                out.rejected_count += 1
                continue

            invariant = str(case.get("violated_invariant", "")).strip()
            if not invariant:
                out.rejected_count += 1
                continue

            cited_facts = _parse_valid_uuids(case.get("fact_ids") or [], all_fact_ids)
            cited_ev: list[EvidenceInput] = []
            for eid in case.get("evidence_ids") or []:
                ev = _block_to_evidence(str(eid), slc)
                if ev is not None:
                    cited_ev.append(ev)

            if not cited_facts and not cited_ev:
                out.rejected_count += 1
                continue

            for fid in cited_facts:
                for ev in ev_index.get(("fact", fid), ()):
                    if ev not in cited_ev:
                        cited_ev.append(ev)

            if target_node is not None:
                tkind = "node"
                tid = target_node.id
                tkey = target_node.stable_key
                tname = target_node.name
                if not cited_ev:
                    cited_ev.extend(ev_index.get(("node", tid), ()))
            elif target_edge is not None:
                tkind = "edge"
                tid = target_edge.id
                tkey = target_edge.stable_key
                tname = target_edge.stable_key
                if not cited_ev:
                    cited_ev.extend(ev_index.get(("edge", tid), ()))
            else:
                out.rejected_count += 1
                continue

            if not cited_ev:
                out.rejected_count += 1
                continue

            rule_ref = str(case.get("rule_id", "BR-1"))
            steps = [str(s) for s in (case.get("scenario_steps") or [])]
            scenario = (
                f"Violates invariant '{invariant}': {' -> '.join(steps)}"
                if steps
                else f"Violates invariant '{invariant}'"
            )[:800]
            llm_conf = float(case.get("confidence", 0.5))
            min_fact_conf = min(
                [
                    llm_conf,
                    *(
                        _fact_confidence(fact_by_id[fid])
                        for fid in cited_facts
                        if fid in fact_by_id
                    ),
                ]
            )

            out.candidates.append(
                ThreatCandidate(
                    canonical_threat_key=canonical_threat_key_for(
                        target_stable_key=tkey,
                        weakness_class="business_logic_abuse",
                        attack_vector=f"invariant_bypass_{rule_ref.lower()}",
                    ),
                    rule_id="P-ABUSE-CASE",
                    rule_version=1,
                    pack="abuse_cases",
                    title=str(case.get("title", "Business Logic Abuse Case"))[:200],
                    scenario=scenario,
                    layer=Layer.BUSINESS_CONTEXT,
                    weakness_class="business_logic_abuse",
                    attack_vector=f"invariant_bypass_{rule_ref.lower()}",
                    severity_hint=Severity.HIGH,
                    target_kind=tkind,  # type: ignore[arg-type]
                    target_id=tid,
                    target_stable_key=tkey,
                    target_name=tname,
                    target_links=[(tkind, tid)],
                    supporting_fact_ids=cited_facts,
                    evidence=cited_ev,
                    confidence=round(max(0.0, min(1.0, min_fact_conf)), 2),
                    needs_info=bool(case.get("needs_verification", True)),
                    tags=[
                        RuleTagRef(scheme="ABUSE", code=rule_ref),
                        RuleTagRef(scheme="STRIDE", code="E"),
                    ],
                    mitigation_refs=["MIT-AUTHZ-OBJ", "MIT-AUDIT-LOG"],
                )
            )

    return out
