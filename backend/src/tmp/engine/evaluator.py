"""Deterministic YAML rule and graph-query candidate evaluator (FR-K-2, FR-T-1)."""

from __future__ import annotations

import re
import uuid
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from sqlalchemy.orm import Session

from tmp.core.kb.rules_loader import (
    RuleTestEdge,
    RuleTestFact,
    RuleTestNode,
    ThreatRuleSpec,
)
from tmp.core.model.entities import Edge, Fact, Node
from tmp.core.model.enums import Layer, Severity
from tmp.core.model.graph_queries import GraphQueryService
from tmp.core.model.keys import is_entry_point_type, normalize_edge_type, normalize_node_type
from tmp.core.model.orm import EdgeORM, FactORM, NodeORM
from tmp.core.model.provenance import EvidenceInput, EvidenceKind
from tmp.engine.candidates import RuleTagRef, ThreatCandidate, canonical_threat_key_for


@dataclass(frozen=True)
class _EvalNode:
    id: uuid.UUID
    stable_key: str
    type: str
    name: str
    parent_node_id: uuid.UUID | None
    attrs: dict[str, Any]
    evidence: tuple[EvidenceInput, ...]


@dataclass(frozen=True)
class _EvalEdge:
    id: uuid.UUID
    stable_key: str
    type: str
    src_node_id: uuid.UUID
    dst_node_id: uuid.UUID
    attrs: dict[str, Any]
    evidence: tuple[EvidenceInput, ...]


@dataclass(frozen=True)
class _EvalFact:
    id: uuid.UUID
    subject_kind: str
    subject_id: uuid.UUID
    key: str
    value: Any
    status: str
    confidence: float
    searched: tuple[str, ...]
    evidence: tuple[EvidenceInput, ...]


def _coerce_evidence_items(raw: Sequence[Any]) -> tuple[EvidenceInput, ...]:
    items: list[EvidenceInput] = []
    for item in raw:
        if isinstance(item, EvidenceInput):
            items.append(item)
        else:
            kind_lit: EvidenceKind = getattr(item, "kind", "file")
            items.append(
                EvidenceInput(
                    kind=kind_lit,
                    ref=str(getattr(item, "ref", "unknown")),
                    range=getattr(item, "range", None),
                    input_id=getattr(item, "input_id", None),
                    content_hash=getattr(item, "content_hash", None),
                    excerpt_redacted=getattr(item, "excerpt_redacted", None),
                )
            )
    return tuple(items)


def _coerce_nodes(
    nodes: Sequence[Node | NodeORM | RuleTestNode],
    ev_map: Mapping[tuple[str, uuid.UUID], Sequence[EvidenceInput]],
) -> list[_EvalNode]:
    out: list[_EvalNode] = []
    for n in nodes:
        if isinstance(n, Node):
            evs = ev_map.get(("node", n.id), n.evidence)
        elif isinstance(n, RuleTestNode):
            evs = ev_map.get(("node", n.id), _coerce_evidence_items(n.evidence))
        else:
            evs = ev_map.get(("node", n.id), ())
        out.append(
            _EvalNode(
                id=n.id,
                stable_key=n.stable_key,
                type=n.type,
                name=n.name,
                parent_node_id=n.parent_node_id,
                attrs=dict(n.attrs),
                evidence=tuple(evs),
            )
        )
    return out


def _coerce_edges(
    edges: Sequence[Edge | EdgeORM | RuleTestEdge],
    ev_map: Mapping[tuple[str, uuid.UUID], Sequence[EvidenceInput]],
) -> list[_EvalEdge]:
    out: list[_EvalEdge] = []
    for e in edges:
        if isinstance(e, Edge):
            evs = ev_map.get(("edge", e.id), e.evidence)
        elif isinstance(e, RuleTestEdge):
            evs = ev_map.get(("edge", e.id), _coerce_evidence_items(e.evidence))
        else:
            evs = ev_map.get(("edge", e.id), ())
        out.append(
            _EvalEdge(
                id=e.id,
                stable_key=e.stable_key,
                type=e.type,
                src_node_id=e.src_node_id,
                dst_node_id=e.dst_node_id,
                attrs=dict(e.attrs),
                evidence=tuple(evs),
            )
        )
    return out


def _coerce_facts(
    facts: Sequence[Fact | FactORM | RuleTestFact],
    ev_map: Mapping[tuple[str, uuid.UUID], Sequence[EvidenceInput]],
) -> list[_EvalFact]:
    out: list[_EvalFact] = []
    for f in facts:
        if isinstance(f, Fact):
            status = f.provenance.status.value
            conf = float(f.provenance.confidence)
            searched = tuple(f.provenance.searched or ())
            evs = ev_map.get(("fact", f.id), f.provenance.evidence)
        elif isinstance(f, RuleTestFact):
            status = str(f.status)
            conf = float(f.confidence)
            searched = tuple(f.searched or ())
            evs = ev_map.get(("fact", f.id), _coerce_evidence_items(f.evidence))
        else:
            status = f.status.value
            conf = float(f.confidence)
            searched = tuple(f.searched or ())
            evs = ev_map.get(("fact", f.id), ())
        out.append(
            _EvalFact(
                id=f.id,
                subject_kind=str(f.subject_kind),
                subject_id=f.subject_id,
                key=f.key,
                value=f.value,
                status=status,
                confidence=conf,
                searched=searched,
                evidence=tuple(evs),
            )
        )
    return out


def _fact_is_unknown(fact: _EvalFact | None) -> bool:
    if fact is None:
        return True
    if fact.status == "unknown":
        return True
    if isinstance(fact.value, dict) and fact.value.get("unknown") is True:
        return True
    # Rule #2 / 10-KNOWLEDGE-RULES: verified absence (`false`) requires non-empty searched[]
    if fact.value is False and len(fact.searched) == 0:
        return True
    return False


def _node_matches_type(node_type: str, selector_type: str | Sequence[str]) -> bool:
    targets = [selector_type] if isinstance(selector_type, str) else list(selector_type)
    norm_node = normalize_node_type(node_type)
    for target in targets:
        norm_target = normalize_node_type(target)
        if norm_target == "entry_point" and is_entry_point_type(norm_node):
            return True
        if norm_node == norm_target:
            return True
    return False


def _edge_matches_type(edge_type: str, selector_type: str | Sequence[str]) -> bool:
    targets = [selector_type] if isinstance(selector_type, str) else list(selector_type)
    norm_edge = normalize_edge_type(edge_type)
    return any(norm_edge == normalize_edge_type(t) for t in targets)


def _match_value_op(val: Any, pred: dict[str, Any]) -> bool:
    if "equals" in pred:
        return bool(val == pred["equals"])
    if "not_equals" in pred:
        return bool(val != pred["not_equals"])
    if "in" in pred:
        return val in list(pred["in"])
    if "not_in" in pred:
        return val not in list(pred["not_in"])
    if "contains" in pred:
        target = pred["contains"]
        if isinstance(val, list | tuple | set):
            return target in val
        if isinstance(val, str):
            return str(target) in val
        return False
    if "contains_any" in pred:
        options = {str(x).lower() for x in list(pred["contains_any"])}
        if isinstance(val, list | tuple | set):
            return bool({str(v).lower() for v in val} & options)
        if isinstance(val, str):
            return val.lower() in options
        return False
    if "contains_sink" in pred:
        sink = str(pred["contains_sink"]).lower()
        if isinstance(val, list):
            return any(
                isinstance(item, dict) and str(item.get("sink_type", "")).lower() == sink
                for item in val
            )
        return False
    if "matches_regex" in pred:
        return bool(re.search(str(pred["matches_regex"]), str(val)))
    if "non_empty" in pred:
        is_non_empty = bool(val)
        return is_non_empty is bool(pred["non_empty"])
    if pred.get("dict_any_false") is True:
        return isinstance(val, dict) and any(v is False for v in val.values())
    if pred.get("wildcard_privilege") is True:
        if isinstance(val, list):
            return any("*" in str(item) for item in val)
        if isinstance(val, str):
            return "*" in val
        return False
    return False


def _eval_leaf_predicate(
    *,
    pred: dict[str, Any],
    subject_name: str,
    subject_attrs: Mapping[str, Any],
    facts_by_key: Mapping[str, list[_EvalFact]],
) -> tuple[bool, bool, list[_EvalFact]]:
    if pred.get("always_true") is True:
        return True, False, []
    if "name_matches" in pred:
        return bool(re.search(str(pred["name_matches"]), subject_name)), False, []
    if "attr" in pred:
        attr_val = subject_attrs.get(str(pred["attr"]))
        return _match_value_op(attr_val, pred), False, []

    fact_key = str(pred.get("fact", ""))
    if not fact_key:
        return False, False, []
    candidates = facts_by_key.get(fact_key, [])
    fact = candidates[0] if candidates else None

    if "exists" in pred:
        return (fact is not None) is bool(pred["exists"]), False, ([fact] if fact else [])

    is_unk = _fact_is_unknown(fact)
    if "is" in pred:
        targets = pred["is"] if isinstance(pred["is"], list) else [pred["is"]]
        if is_unk or fact is None:
            matched_unk = any(t == "unknown" for t in targets)
            return matched_unk, True, ([fact] if fact else [])
        return any(t != "unknown" and fact.value == t for t in targets), False, [fact]

    if is_unk or fact is None:
        # Unknown fact: wait on condition unknown_handling; mark used_unknown=True
        if "not_equals" in pred:
            return True, True, ([fact] if fact else [])
        return False, True, ([fact] if fact else [])

    return _match_value_op(fact.value, pred), False, [fact]


def _eval_condition_node(
    *,
    node: dict[str, Any],
    subject_name: str,
    subject_attrs: Mapping[str, Any],
    facts_by_key: Mapping[str, list[_EvalFact]],
) -> tuple[bool, bool, list[_EvalFact]]:
    if "all" in node:
        any_unknown = False
        collected: list[_EvalFact] = []
        for child in node["all"]:
            ok, unk, mf = _eval_condition_node(
                node=child,
                subject_name=subject_name,
                subject_attrs=subject_attrs,
                facts_by_key=facts_by_key,
            )
            any_unknown = any_unknown or unk
            collected.extend(mf)
            if not ok:
                return False, any_unknown, collected
        return True, any_unknown, collected

    if "any" in node:
        any_unknown = False
        collected = []
        matched_any = False
        for child in node["any"]:
            ok, unk, mf = _eval_condition_node(
                node=child,
                subject_name=subject_name,
                subject_attrs=subject_attrs,
                facts_by_key=facts_by_key,
            )
            any_unknown = any_unknown or unk
            if ok:
                matched_any = True
                collected.extend(mf)
        return matched_any, any_unknown, collected

    if "none" in node:
        any_unknown = False
        collected = []
        for child in node["none"]:
            ok, unk, mf = _eval_condition_node(
                node=child,
                subject_name=subject_name,
                subject_attrs=subject_attrs,
                facts_by_key=facts_by_key,
            )
            any_unknown = any_unknown or unk
            collected.extend(mf)
            if ok:
                return False, any_unknown, collected
        return True, any_unknown, collected

    return _eval_leaf_predicate(
        pred=node,
        subject_name=subject_name,
        subject_attrs=subject_attrs,
        facts_by_key=facts_by_key,
    )


def _node_trust_zone_map(nodes: Sequence[_EvalNode]) -> dict[uuid.UUID, uuid.UUID | None]:
    by_id = {n.id: n for n in nodes}
    result: dict[uuid.UUID, uuid.UUID | None] = {}
    for node in nodes:
        cur: _EvalNode | None = node
        seen: set[uuid.UUID] = set()
        zone_id: uuid.UUID | None = None
        while cur is not None and cur.id not in seen:
            seen.add(cur.id)
            if normalize_node_type(cur.type) == "trust_boundary":
                zone_id = cur.id
                break
            cur = by_id.get(cur.parent_node_id) if cur.parent_node_id else None
        result[node.id] = zone_id
    return result


def _simple_paths_in_memory(
    *,
    src_id: uuid.UUID,
    dst_id: uuid.UUID,
    adj: Mapping[uuid.UUID, list[uuid.UUID]],
    max_depth: int,
) -> list[list[uuid.UUID]]:
    found: list[list[uuid.UUID]] = []
    queue: deque[list[uuid.UUID]] = deque([[src_id]])
    while queue:
        path = queue.popleft()
        if len(path) - 1 >= max_depth:
            continue
        cur = path[-1]
        for nxt in adj.get(cur, ()):
            if nxt in path:
                continue
            nxt_path = [*path, nxt]
            if nxt == dst_id:
                found.append(nxt_path)
            else:
                queue.append(nxt_path)
    return found


def _evaluate_graph_query_rule(
    *,
    rule: ThreatRuleSpec,
    query_spec: dict[str, Any],
    nodes: Sequence[_EvalNode],
    edges: Sequence[_EvalEdge],
    facts_by_subject: Mapping[tuple[str, uuid.UUID], dict[str, list[_EvalFact]]],
    session: Session | None,
    version_id: uuid.UUID | None,
) -> list[ThreatCandidate]:
    qname = str(query_spec.get("name", ""))
    node_map = {n.id: n for n in nodes}
    edge_map = {e.id: e for e in edges}
    candidates: list[ThreatCandidate] = []

    if qname == "boundary_crossing_flow":
        crossing_edges: list[_EvalEdge] = []
        if session is not None and version_id is not None:
            for bc in GraphQueryService(session).boundary_crossings(version_id=version_id):
                edge = edge_map.get(bc.edge_id)
                if edge is not None:
                    crossing_edges.append(edge)
        else:
            zone_map = _node_trust_zone_map(nodes)
            for edge in sorted(edges, key=lambda e: e.stable_key):
                if normalize_edge_type(edge.type) == "contains":
                    continue
                if zone_map.get(edge.src_node_id) != zone_map.get(edge.dst_node_id):
                    crossing_edges.append(edge)

        for edge in crossing_edges:
            subj_facts = facts_by_subject.get(("edge", edge.id), {})
            ok, used_unk, mf = _eval_condition_node(
                node=rule.condition,
                subject_name=edge.stable_key,
                subject_attrs=edge.attrs,
                facts_by_key=subj_facts,
            )
            if not ok:
                continue
            if used_unk and rule.unknown_handling == "skip":
                continue
            needs_info = bool(used_unk and rule.unknown_handling == "emit_with_needs_info")
            evs = _collect_evidence(facts=mf, fallback=edge.evidence)
            conf = _min_confidence(facts=mf)
            candidates.append(
                _build_candidate(
                    rule=rule,
                    target_kind="edge",
                    target_id=edge.id,
                    target_stable_key=edge.stable_key,
                    target_name=edge.stable_key,
                    target_links=[("edge", edge.id)],
                    supporting_facts=mf,
                    evidence=evs,
                    confidence=conf,
                    needs_info=needs_info,
                )
            )
        return candidates

    if qname == "internet_to_datastore_without_authn":
        target_classes = {str(x).lower() for x in query_spec.get("data_classes_any") or ("pii",)}
        max_depth = int(query_spec.get("max_depth") or 10)
        internet_sources = [
            n
            for n in nodes
            if n.stable_key == "trust_boundary:internet"
            or (
                is_entry_point_type(n.type)
                and any(
                    f.value == "internet"
                    for f in facts_by_subject.get(("node", n.id), {}).get("deploy.exposure", ())
                )
            )
        ]
        sensitive_stores: list[tuple[_EvalNode, list[_EvalFact]]] = []
        for n in sorted(nodes, key=lambda x: x.stable_key):
            if normalize_node_type(n.type) != "datastore":
                continue
            ds_facts = facts_by_subject.get(("node", n.id), {})
            dc_facts = ds_facts.get("data.classes", ())
            matched_dc = [
                f
                for f in dc_facts
                if isinstance(f.value, list)
                and ({str(v).lower() for v in f.value} & target_classes)
            ]
            if matched_dc:
                sensitive_stores.append((n, matched_dc))

        adj: dict[uuid.UUID, list[uuid.UUID]] = {}
        for edge in edges:
            if normalize_edge_type(edge.type) != "contains":
                adj.setdefault(edge.src_node_id, []).append(edge.dst_node_id)

        gq = (
            GraphQueryService(session) if (session is not None and version_id is not None) else None
        )

        for ds_node, dc_facts in sensitive_stores:
            found_unauth_path: list[uuid.UUID] | None = None
            path_used_unknown = False
            path_facts: list[_EvalFact] = list(dc_facts)
            for src_node in sorted(internet_sources, key=lambda x: x.stable_key):
                if gq is not None and version_id is not None:
                    raw_paths = gq.find_paths(
                        version_id=version_id,
                        src_node_id=src_node.id,
                        dst_node_id=ds_node.id,
                        max_depth=max_depth,
                        limit=20,
                    )
                    paths = [p.node_ids for p in raw_paths]
                else:
                    paths = _simple_paths_in_memory(
                        src_id=src_node.id,
                        dst_id=ds_node.id,
                        adj=adj,
                        max_depth=max_depth,
                    )
                for path_ids in paths:
                    eps = [
                        node_map[nid]
                        for nid in path_ids
                        if nid in node_map and is_entry_point_type(node_map[nid].type)
                    ]
                    if not eps:
                        continue
                    has_confirmed_auth = False
                    saw_unknown_auth = False
                    local_facts: list[_EvalFact] = []
                    for ep in eps:
                        authn_list = facts_by_subject.get(("node", ep.id), {}).get(
                            "authn.required", ()
                        )
                        auth_fact = authn_list[0] if authn_list else None
                        if auth_fact is not None:
                            local_facts.append(auth_fact)
                        if auth_fact is not None and not _fact_is_unknown(auth_fact):
                            if auth_fact.value is True:
                                has_confirmed_auth = True
                        else:
                            saw_unknown_auth = True
                    if not has_confirmed_auth:
                        found_unauth_path = path_ids
                        path_used_unknown = saw_unknown_auth
                        path_facts.extend(local_facts)
                        break
                if found_unauth_path is not None:
                    break

            if found_unauth_path is None:
                continue
            if path_used_unknown and rule.unknown_handling == "skip":
                continue
            needs_info = bool(path_used_unknown and rule.unknown_handling == "emit_with_needs_info")
            evs = _collect_evidence(
                facts=path_facts,
                fallback=(
                    *ds_node.evidence,
                    *(
                        ev
                        for nid in found_unauth_path
                        if nid in node_map
                        for ev in node_map[nid].evidence
                    ),
                ),
            )
            candidates.append(
                _build_candidate(
                    rule=rule,
                    target_kind="node",
                    target_id=ds_node.id,
                    target_stable_key=ds_node.stable_key,
                    target_name=ds_node.name,
                    target_links=[("node", nid) for nid in found_unauth_path],
                    supporting_facts=path_facts,
                    evidence=evs,
                    confidence=_min_confidence(facts=path_facts),
                    needs_info=needs_info,
                )
            )
    return candidates


def _collect_evidence(
    *,
    facts: Sequence[_EvalFact],
    fallback: Sequence[EvidenceInput],
) -> list[EvidenceInput]:
    seen: set[tuple[str, str, str]] = set()
    items: list[EvidenceInput] = []
    for f in facts:
        for ev in f.evidence:
            sig = (ev.kind, ev.ref, str(ev.range))
            if sig not in seen:
                seen.add(sig)
                items.append(ev)
    for ev in fallback:
        sig = (ev.kind, ev.ref, str(ev.range))
        if sig not in seen:
            seen.add(sig)
            items.append(ev)
    return items


def _min_confidence(*, facts: Sequence[_EvalFact]) -> float:
    if not facts:
        return 0.5
    return round(min(max(0.0, min(1.0, f.confidence)) for f in facts), 2)


def _build_candidate(
    *,
    rule: ThreatRuleSpec,
    target_kind: str,
    target_id: uuid.UUID,
    target_stable_key: str,
    target_name: str,
    target_links: Sequence[tuple[str, uuid.UUID]],
    supporting_facts: Sequence[_EvalFact],
    evidence: Sequence[EvidenceInput],
    confidence: float,
    needs_info: bool,
) -> ThreatCandidate:
    rendered_scenario = rule.scenario_template.strip()
    for placeholder in (
        "{target.name}",
        "{entry_point.name}",
        "{datastore.name}",
        "{component.name}",
        "{env_item.name}",
    ):
        rendered_scenario = rendered_scenario.replace(placeholder, target_name)

    tk = canonical_threat_key_for(
        target_stable_key=target_stable_key,
        weakness_class=rule.weakness_class,
        attack_vector=rule.attack_vector,
    )
    return ThreatCandidate(
        canonical_threat_key=tk,
        rule_id=rule.id,
        rule_version=rule.version,
        pack=rule.pack,
        title=rule.title,
        scenario=rendered_scenario,
        layer=Layer(rule.layer),
        weakness_class=rule.weakness_class,
        attack_vector=rule.attack_vector,
        severity_hint=Severity(rule.severity_hint),
        target_kind=target_kind,  # type: ignore[arg-type]
        target_id=target_id,
        target_stable_key=target_stable_key,
        target_name=target_name,
        target_links=list(target_links),
        supporting_fact_ids=[f.id for f in supporting_facts],
        evidence=list(evidence),
        confidence=confidence,
        needs_info=needs_info,
        tags=[RuleTagRef(scheme=t.scheme, code=t.code) for t in rule.tags],
        mitigation_refs=list(rule.mitigation_refs),
        test_hints=list(rule.test_hints),
    )


def evaluate_rules_on_graph(
    *,
    rules: Sequence[ThreatRuleSpec],
    nodes: Sequence[Node | NodeORM | RuleTestNode],
    edges: Sequence[Edge | EdgeORM | RuleTestEdge],
    facts: Sequence[Fact | FactORM | RuleTestFact],
    evidence_by_owner: Mapping[tuple[str, uuid.UUID], Sequence[EvidenceInput]] | None = None,
    project_id: uuid.UUID | None = None,
    session: Session | None = None,
    version_id: uuid.UUID | None = None,
) -> list[ThreatCandidate]:
    """Deterministically evaluate loaded YAML rules over canonical model nodes/edges/facts."""
    ev_map = evidence_by_owner or {}
    eval_nodes = _coerce_nodes(nodes, ev_map)
    eval_edges = _coerce_edges(edges, ev_map)
    eval_facts = _coerce_facts(facts, ev_map)

    facts_by_subject: dict[tuple[str, uuid.UUID], dict[str, list[_EvalFact]]] = {}
    for fact in eval_facts:
        facts_by_subject.setdefault((fact.subject_kind, fact.subject_id), {}).setdefault(
            fact.key, []
        ).append(fact)

    candidates: list[ThreatCandidate] = []
    for rule in sorted(rules, key=lambda r: r.id):
        applies = rule.applies_to
        if "query" in applies:
            candidates.extend(
                _evaluate_graph_query_rule(
                    rule=rule,
                    query_spec=dict(applies["query"]),
                    nodes=eval_nodes,
                    edges=eval_edges,
                    facts_by_subject=facts_by_subject,
                    session=session,
                    version_id=version_id,
                )
            )
            continue

        where_preds = list(applies.get("where") or ())
        if "edge_type" in applies:
            edge_sel = applies["edge_type"]
            for edge in sorted(eval_edges, key=lambda e: e.stable_key):
                if not _edge_matches_type(edge.type, edge_sel):
                    continue
                efacts = facts_by_subject.get(("edge", edge.id), {})
                where_facts: list[_EvalFact] = []
                where_ok = True
                for wp in where_preds:
                    w_matched, _, wf = _eval_leaf_predicate(
                        pred=wp,
                        subject_name=edge.stable_key,
                        subject_attrs=edge.attrs,
                        facts_by_key=efacts,
                    )
                    where_facts.extend(wf)
                    if not w_matched:
                        where_ok = False
                        break
                if not where_ok:
                    continue
                ok, used_unk, cond_facts = _eval_condition_node(
                    node=rule.condition,
                    subject_name=edge.stable_key,
                    subject_attrs=edge.attrs,
                    facts_by_key=efacts,
                )
                if not ok:
                    continue
                if used_unk and rule.unknown_handling == "skip":
                    continue
                needs_info = bool(used_unk and rule.unknown_handling == "emit_with_needs_info")
                all_mf = [*where_facts, *cond_facts]
                candidates.append(
                    _build_candidate(
                        rule=rule,
                        target_kind="edge",
                        target_id=edge.id,
                        target_stable_key=edge.stable_key,
                        target_name=edge.stable_key,
                        target_links=[("edge", edge.id)],
                        supporting_facts=all_mf,
                        evidence=_collect_evidence(facts=all_mf, fallback=edge.evidence),
                        confidence=_min_confidence(facts=all_mf),
                        needs_info=needs_info,
                    )
                )
        elif "node_type" in applies:
            node_sel = applies["node_type"]
            project_defaults = (
                facts_by_subject.get(("project", project_id), {}) if project_id is not None else {}
            )
            app_env_defaults: dict[str, list[_EvalFact]] = {}
            for scope_key in ("component:application", "env_item:runtime"):
                scope_node = next((n for n in eval_nodes if n.stable_key == scope_key), None)
                if scope_node is not None:
                    for k, v in facts_by_subject.get(("node", scope_node.id), {}).items():
                        if k.startswith(("deploy.", "env.", "secrets.store", "tls.")):
                            app_env_defaults.setdefault(k, v)
            for node in sorted(eval_nodes, key=lambda n: n.stable_key):
                if not _node_matches_type(node.type, node_sel):
                    continue
                node_only_facts = facts_by_subject.get(("node", node.id), {})
                nfacts = {**project_defaults, **app_env_defaults, **node_only_facts}
                where_facts = []
                where_ok = True
                for wp in where_preds:
                    w_matched, _, wf = _eval_leaf_predicate(
                        pred=wp,
                        subject_name=node.name,
                        subject_attrs=node.attrs,
                        facts_by_key=nfacts,
                    )
                    where_facts.extend(wf)
                    if not w_matched:
                        where_ok = False
                        break
                if not where_ok:
                    continue
                ok, used_unk, cond_facts = _eval_condition_node(
                    node=rule.condition,
                    subject_name=node.name,
                    subject_attrs=node.attrs,
                    facts_by_key=nfacts,
                )
                if not ok:
                    continue
                if used_unk and rule.unknown_handling == "skip":
                    continue
                needs_info = bool(used_unk and rule.unknown_handling == "emit_with_needs_info")
                all_mf = [*where_facts, *cond_facts]
                candidates.append(
                    _build_candidate(
                        rule=rule,
                        target_kind="node",
                        target_id=node.id,
                        target_stable_key=node.stable_key,
                        target_name=node.name,
                        target_links=[("node", node.id)],
                        supporting_facts=all_mf,
                        evidence=_collect_evidence(facts=all_mf, fallback=node.evidence),
                        confidence=_min_confidence(facts=all_mf),
                        needs_info=needs_info,
                    )
                )
        elif project_id is not None and applies.get("subject_kind") == "project":
            pfacts = facts_by_subject.get(("project", project_id), {})
            ok, used_unk, cond_facts = _eval_condition_node(
                node=rule.condition,
                subject_name="project",
                subject_attrs={},
                facts_by_key=pfacts,
            )
            if ok and not (used_unk and rule.unknown_handling == "skip"):
                candidates.append(
                    _build_candidate(
                        rule=rule,
                        target_kind="project",
                        target_id=project_id,
                        target_stable_key=f"project:{project_id}",
                        target_name="project",
                        target_links=[("project", project_id)],
                        supporting_facts=cond_facts,
                        evidence=_collect_evidence(facts=cond_facts, fallback=()),
                        confidence=_min_confidence(facts=cond_facts),
                        needs_info=bool(
                            used_unk and rule.unknown_handling == "emit_with_needs_info"
                        ),
                    )
                )

    candidates.sort(key=lambda c: (c.rule_id, c.target_stable_key))
    return candidates
