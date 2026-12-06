"""IT Estate attack-path scoring, MITRE ATT&CK annotation & ranking engine (FR-IT-4, FR-IT-8)."""

from __future__ import annotations

import uuid
from collections import deque
from collections.abc import Mapping, Sequence
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from tmp.core.model.enums import FactStatus, Layer
from tmp.core.model.graph_queries import EstateRawPath
from tmp.core.model.provenance import EvidenceInput
from tmp.estate.catalog import OPAQUE_APP_DISCLAIMER

ESTATE_ATTACK_EDGE_TYPES: tuple[str, ...] = (
    "reachability",
    "permission_trust",
    "admin_access",
    "data_flow",
)

_VERIFIED_BLOCKING_FACT_KEYS = frozenset(
    {
        "authn.mfa_enforced",
        "network.firewall_deny_present",
        "deploy.network_segmented",
        "endpoint.edr_present",
    }
)

_CRIT_SCORE_MAP: dict[str, float] = {
    "critical": 40.0,
    "high": 30.0,
    "medium": 20.0,
    "low": 10.0,
}


class EstateGraphNode(BaseModel):
    """Lightweight canonical graph node projection used by estate attack-path analysis."""

    model_config = ConfigDict(frozen=True)

    id: uuid.UUID
    stable_key: str
    node_type: str
    name: str
    layer: Layer | None = None
    attrs: dict[str, Any] = Field(default_factory=dict)
    evidence: tuple[EvidenceInput, ...] = ()


class EstateGraphEdge(BaseModel):
    """Lightweight canonical graph edge projection used by estate attack-path analysis."""

    model_config = ConfigDict(frozen=True)

    id: uuid.UUID
    edge_type: str
    src_id: uuid.UUID
    dst_id: uuid.UUID
    attrs: dict[str, Any] = Field(default_factory=dict)
    evidence: tuple[EvidenceInput, ...] = ()


class EstateGraphFact(BaseModel):
    """Lightweight canonical fact projection evaluating verified vs unknown controls."""

    model_config = ConfigDict(frozen=True)

    subject_id: uuid.UUID
    key: str
    value: Any
    status: FactStatus
    searched: tuple[str, ...] | None = None


class EstateAttackHop(BaseModel):
    """Single directed step along a ranked IT Estate attack path."""

    model_config = ConfigDict(frozen=True)

    hop_index: int
    edge_type: str
    src_key: str
    src_name: str
    dst_key: str
    dst_name: str
    techniques: list[str]
    evidence_refs: list[str]
    mitigated_by: list[str] = Field(default_factory=list)
    unknown_gaps: list[str] = Field(default_factory=list)


class RankedAttackPath(BaseModel):
    """Ranked multi-hop attack path reaching an IT Estate crown jewel (FR-IT-4, FR-IT-8)."""

    model_config = ConfigDict(frozen=True)

    rank: int
    path_id: str
    score: float
    severity: str
    hop_count: int
    privilege_gain: float
    crown_jewel_bonus: float
    verified_controls_count: int
    unknown_controls_count: int
    entry_key: str
    target_key: str
    target_name: str
    path_keys: list[str]
    attack_techniques: list[str]
    hops: list[EstateAttackHop]
    summary: str
    opaque_app_notice: str = OPAQUE_APP_DISCLAIMER


def identify_entry_nodes(
    nodes: Sequence[EstateGraphNode],
    edges: Sequence[EstateGraphEdge],
) -> list[EstateGraphNode]:
    """Identify external/initial access foothold nodes in an IT Estate graph."""
    incoming = {e.dst_id for e in edges}
    entries: list[EstateGraphNode] = []
    for node in sorted(nodes, key=lambda n: n.stable_key):
        key_lower = node.stable_key.lower()
        exp = str(node.attrs.get("exposure", "")).lower()
        if (
            node.node_type == "firewall"
            or exp == "internet"
            or any(
                tok in key_lower for tok in ("internet", "dmz", "vpn", "external", "workstation:")
            )
            or node.id not in incoming
        ):
            entries.append(node)
    return entries


def identify_crown_jewel_nodes(
    nodes: Sequence[EstateGraphNode],
    *,
    crown_jewel_keys: set[str] | None = None,
) -> list[EstateGraphNode]:
    """Identify target crown-jewel nodes matching project scope or asset criticality attrs."""
    explicit = crown_jewel_keys or set()
    targets: list[EstateGraphNode] = []
    for node in sorted(nodes, key=lambda n: n.stable_key):
        if node.stable_key in explicit or node.attrs.get("crown_jewel") is True:
            targets.append(node)
    if targets:
        return targets
    return [
        node
        for node in sorted(nodes, key=lambda n: n.stable_key)
        if str(node.attrs.get("criticality", "")).lower() in {"critical", "high"}
    ]


def _extract_raw_fact_value(value: Any) -> Any:
    if isinstance(value, Mapping) and "unknown" in value and value.get("unknown") is True:
        return {"unknown": True}
    if isinstance(value, Mapping) and "value" in value:
        return value["value"]
    return value


def _map_hop_attack_techniques(
    src_node: EstateGraphNode,
    dst_node: EstateGraphNode,
    edge: EstateGraphEdge,
) -> list[str]:
    """Map an edge transition cleanly to MITRE ATT&CK Enterprise / Cloud techniques."""
    techniques: list[str] = []
    proto = str(edge.attrs.get("protocol", "")).lower()
    port = edge.attrs.get("port")
    src_key = src_node.stable_key.lower()
    dst_key = dst_node.stable_key.lower()

    if edge.edge_type == "reachability":
        if src_node.node_type == "firewall" or any(
            t in src_key for t in ("internet", "dmz", "vpn")
        ):
            techniques.append(
                "T1133 External Remote Services"
                if "vpn" in src_key
                else "T1190 Exploit Public-Facing Application"
            )
        if port in {22, 3389} or proto in {"ssh", "rdp", "smb"}:
            techniques.append("T1021 Remote Services")
        if not techniques:
            techniques.append("T1570 Lateral Tool Transfer")
    elif edge.edge_type == "permission_trust":
        if dst_node.node_type in {"privileged_account", "cloud_account", "identity_provider"}:
            techniques.append("T1078 Valid Accounts")
        else:
            techniques.append("T1199 Trusted Relationship")
    elif edge.edge_type == "admin_access":
        if dst_node.node_type == "cloud_account" or "cloud" in dst_key:
            techniques.append("T1078.004 Cloud Accounts")
        elif "domain" in dst_key or "dc" in dst_key or src_node.node_type == "privileged_account":
            techniques.append("T1078.002 Domain Accounts")
        else:
            techniques.append("T1484 Domain Policy Modification")
    elif edge.edge_type == "data_flow":
        techniques.append(
            "T1530 Data from Cloud Storage"
            if dst_node.node_type == "cloud_account"
            else "T1005 Data from Local System"
        )

    return techniques


def _evaluate_path_controls(
    path_nodes: Sequence[EstateGraphNode],
    facts_by_node: Mapping[uuid.UUID, Sequence[EstateGraphFact]],
) -> tuple[dict[uuid.UUID, list[str]], dict[uuid.UUID, list[str]], int, int]:
    mitigated_by_node: dict[uuid.UUID, list[str]] = {}
    unknown_by_node: dict[uuid.UUID, list[str]] = {}
    verified_count = 0
    unknown_count = 0

    for node in path_nodes:
        mitigated: list[str] = []
        unknowns: list[str] = []
        for fact in facts_by_node.get(node.id, ()):
            if fact.key not in _VERIFIED_BLOCKING_FACT_KEYS:
                continue
            raw_val = _extract_raw_fact_value(fact.value)
            if fact.status == FactStatus.UNKNOWN or raw_val == {"unknown": True}:
                unknowns.append(f"{fact.key} (unknown)")
                unknown_count += 1
            elif raw_val is True and fact.status in {FactStatus.CONFIRMED, FactStatus.PROPOSED}:
                mitigated.append(f"{fact.key}=true")
                verified_count += 1
        mitigated_by_node[node.id] = mitigated
        unknown_by_node[node.id] = unknowns

    return mitigated_by_node, unknown_by_node, verified_count, unknown_count


def _privilege_gain_score(
    path_nodes: Sequence[EstateGraphNode], path_edges: Sequence[EstateGraphEdge]
) -> float:
    gain = 0.0
    for edge in path_edges:
        if edge.edge_type == "admin_access":
            gain += 18.0
        elif edge.edge_type == "permission_trust":
            gain += 12.0
    for node in path_nodes:
        tier = str(node.attrs.get("tier", "")).lower()
        if node.node_type == "privileged_account" or tier == "tier0":
            gain += 12.0
        elif node.node_type in {"identity_provider", "cloud_account", "cluster"}:
            gain += 8.0
    return min(40.0, gain)


def _severity_for_score(score: float) -> str:
    if score >= 80.0:
        return "critical"
    if score >= 60.0:
        return "high"
    if score >= 40.0:
        return "medium"
    return "low"


def score_cte_estate_paths(
    *,
    raw_paths: Sequence[EstateRawPath],
    nodes: Sequence[EstateGraphNode],
    edges: Sequence[EstateGraphEdge],
    facts: Sequence[EstateGraphFact],
) -> list[RankedAttackPath]:
    """Annotate and rank cycle-free paths returned by recursive-CTE or BFS traversal."""
    node_by_id = {n.id: n for n in nodes}
    edge_by_id = {e.id: e for e in edges}
    facts_by_node: dict[uuid.UUID, list[EstateGraphFact]] = {}
    for fact in facts:
        facts_by_node.setdefault(fact.subject_id, []).append(fact)

    scored: list[RankedAttackPath] = []
    seen_chains: set[tuple[str, ...]] = set()

    for raw in raw_paths:
        if len(raw.node_ids) < 2 or len(raw.edge_ids) != len(raw.node_ids) - 1:
            continue
        path_nodes = [node_by_id.get(nid) for nid in raw.node_ids]
        path_edges = [edge_by_id.get(eid) for eid in raw.edge_ids]
        if any(n is None for n in path_nodes) or any(e is None for e in path_edges):
            continue
        concrete_nodes = [n for n in path_nodes if n is not None]
        concrete_edges = [e for e in path_edges if e is not None]
        path_keys = [n.stable_key for n in concrete_nodes]
        chain_sig = tuple(path_keys)
        if chain_sig in seen_chains:
            continue
        seen_chains.add(chain_sig)

        mit_map, unk_map, verified_controls, unknown_controls = _evaluate_path_controls(
            concrete_nodes, facts_by_node
        )

        hops: list[EstateAttackHop] = []
        techniques_seen: list[str] = []
        for idx, edge in enumerate(concrete_edges, start=1):
            src_node = concrete_nodes[idx - 1]
            dst_node = concrete_nodes[idx]
            hop_techs = _map_hop_attack_techniques(src_node, dst_node, edge)
            for tech in hop_techs:
                if tech not in techniques_seen:
                    techniques_seen.append(tech)
            ev_refs = sorted(
                {
                    ev.ref
                    for ev in (*edge.evidence, *src_node.evidence, *dst_node.evidence)
                    if ev.ref
                }
            )
            hops.append(
                EstateAttackHop(
                    hop_index=idx,
                    edge_type=edge.edge_type,
                    src_key=src_node.stable_key,
                    src_name=src_node.name,
                    dst_key=dst_node.stable_key,
                    dst_name=dst_node.name,
                    techniques=hop_techs,
                    evidence_refs=ev_refs or ["estate_graph"],
                    mitigated_by=mit_map.get(dst_node.id, []),
                    unknown_gaps=unk_map.get(dst_node.id, []),
                )
            )

        target_node = concrete_nodes[-1]
        entry_node = concrete_nodes[0]
        crit = str(target_node.attrs.get("criticality", "high")).lower()
        cj_bonus = _CRIT_SCORE_MAP.get(crit, 20.0)
        priv_gain = _privilege_gain_score(concrete_nodes, concrete_edges)
        hop_count = len(concrete_edges)
        length_penalty = max(0, hop_count - 1) * 5.0
        control_reduction = min(24.0, verified_controls * 8.0)

        raw_score = 30.0 + cj_bonus + priv_gain - length_penalty - control_reduction
        score = round(max(1.0, min(100.0, raw_score)), 2)
        summary = " -> ".join(n.name for n in concrete_nodes)

        scored.append(
            RankedAttackPath(
                rank=1,
                path_id=f"path-{'_'.join(k.replace(':', '-') for k in path_keys)[:64]}",
                score=score,
                severity=_severity_for_score(score),
                hop_count=hop_count,
                privilege_gain=priv_gain,
                crown_jewel_bonus=cj_bonus,
                verified_controls_count=verified_controls,
                unknown_controls_count=unknown_controls,
                entry_key=entry_node.stable_key,
                target_key=target_node.stable_key,
                target_name=target_node.name,
                path_keys=path_keys,
                attack_techniques=techniques_seen,
                hops=hops,
                summary=summary,
                opaque_app_notice=OPAQUE_APP_DISCLAIMER,
            )
        )

    scored.sort(key=lambda p: (-p.score, p.hop_count, tuple(p.path_keys)))
    return [p.model_copy(update={"rank": idx}) for idx, p in enumerate(scored, start=1)]


def rank_estate_paths_in_memory(
    *,
    nodes: Sequence[EstateGraphNode],
    edges: Sequence[EstateGraphEdge],
    facts: Sequence[EstateGraphFact],
    crown_jewel_keys: set[str] | None = None,
    max_depth: int = 8,
    limit: int = 100,
) -> list[RankedAttackPath]:
    """Pure Python cycle-safe BFS mirror matching PostgreSQL recursive-CTE semantics."""
    entry_ids = {n.id for n in identify_entry_nodes(nodes, edges)}
    target_ids = {
        n.id for n in identify_crown_jewel_nodes(nodes, crown_jewel_keys=crown_jewel_keys)
    }
    if not entry_ids or not target_ids:
        return []

    adj: dict[uuid.UUID, list[EstateGraphEdge]] = {}
    allowed_edges = set(ESTATE_ATTACK_EDGE_TYPES)
    for edge in edges:
        if edge.edge_type in allowed_edges:
            adj.setdefault(edge.src_id, []).append(edge)

    raw_paths: list[EstateRawPath] = []
    queue: deque[tuple[uuid.UUID, list[uuid.UUID], list[uuid.UUID]]] = deque()
    for eid in sorted(entry_ids, key=str):
        queue.append((eid, [eid], []))

    while queue and len(raw_paths) < max(1, limit) * 2:
        curr, node_chain, edge_chain = queue.popleft()
        if len(edge_chain) >= max_depth:
            continue
        for edge in adj.get(curr, ()):
            nxt = edge.dst_id
            if nxt in node_chain:
                continue
            next_nodes = [*node_chain, nxt]
            next_edges = [*edge_chain, edge.id]
            if nxt in target_ids:
                raw_paths.append(EstateRawPath(node_ids=next_nodes, edge_ids=next_edges))
            else:
                queue.append((nxt, next_nodes, next_edges))

    return score_cte_estate_paths(raw_paths=raw_paths, nodes=nodes, edges=edges, facts=facts)[
        :limit
    ]
