"""Version diffing by stable key/hash and incremental scope selection (FR-M-4, FR-M-7, FR-R-4).

Requirements: FR-M-4, FR-M-7, FR-R-4.
"""

from __future__ import annotations

import uuid
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from tmp.core.common.exceptions import NotFoundError, ValidationError
from tmp.core.model.enums import (
    FactStatus,
    Layer,
    Severity,
    SourceType,
    ThreatState,
    VerificationState,
)
from tmp.core.model.orm import EdgeORM, FactORM, ModelVersionORM, NodeORM, ThreatORM

_ACTIVE_THREAT_STATES = frozenset(
    {ThreatState.PROPOSED, ThreatState.ACCEPTED, ThreatState.NEEDS_INFO}
)
_CLOSED_THREAT_STATES = frozenset(
    {ThreatState.MITIGATED, ThreatState.REJECTED, ThreatState.VERIFIED, ThreatState.RISK_ACCEPTED}
)
_RESOLVED_END_STATES = frozenset({ThreatState.MITIGATED, ThreatState.VERIFIED})


class DiffNodeSnapshot(BaseModel):
    """Comparable snapshot of one canonical model node keyed by stable_key."""

    model_config = ConfigDict(frozen=True)

    stable_key: str
    node_type: str
    name: str
    layer: Layer | None = None
    attrs: dict[str, Any] = Field(default_factory=dict)
    content_hash: str


class DiffEdgeSnapshot(BaseModel):
    """Comparable snapshot of one canonical model edge keyed by stable_key."""

    model_config = ConfigDict(frozen=True)

    stable_key: str
    edge_type: str
    src_stable_key: str
    dst_stable_key: str
    attrs: dict[str, Any] = Field(default_factory=dict)
    content_hash: str


class DiffFactSnapshot(BaseModel):
    """Comparable snapshot of one fact normalized by subject stable key or `project`."""

    model_config = ConfigDict(frozen=True)

    subject_kind: str
    subject_ref: str
    key: str
    value: Any
    status: FactStatus
    confidence: float
    source_type: SourceType


class DiffThreatSnapshot(BaseModel):
    """Comparable snapshot of one threat keyed by canonical threat_key."""

    model_config = ConfigDict(frozen=True)

    threat_key: str
    title: str
    layer: Layer
    state: ThreatState
    verification: VerificationState
    confidence: float
    risk_level: Severity | None = None
    residual_risk: Severity | None = None
    risk_score: float | None = None


class ModelDiffInput(BaseModel):
    """In-memory version snapshot for pure diff comparison."""

    model_config = ConfigDict(frozen=True)

    version_id: uuid.UUID
    nodes: list[DiffNodeSnapshot] = Field(default_factory=list)
    edges: list[DiffEdgeSnapshot] = Field(default_factory=list)
    facts: list[DiffFactSnapshot] = Field(default_factory=list)
    threats: list[DiffThreatSnapshot] = Field(default_factory=list)


class ChangedNodeDiff(BaseModel):
    """Modified node entry capturing before/after hashes and attributes."""

    model_config = ConfigDict(frozen=True)

    stable_key: str
    before: DiffNodeSnapshot
    after: DiffNodeSnapshot


class ChangedEdgeDiff(BaseModel):
    """Modified edge entry capturing before/after hashes and attributes."""

    model_config = ConfigDict(frozen=True)

    stable_key: str
    before: DiffEdgeSnapshot
    after: DiffEdgeSnapshot


class ChangedFactDiff(BaseModel):
    """Modified fact entry capturing before/after value, status, and confidence."""

    model_config = ConfigDict(frozen=True)

    subject_kind: str
    subject_ref: str
    key: str
    before: DiffFactSnapshot
    after: DiffFactSnapshot


class ChangedThreatDiff(BaseModel):
    """Changed, resolved, or reopened threat entry between versions A and B."""

    model_config = ConfigDict(frozen=True)

    threat_key: str
    change_kind: str  # "changed" | "resolved" | "reopened"
    reason: str
    before: DiffThreatSnapshot | None = None
    after: DiffThreatSnapshot | None = None


class DiffSummary(BaseModel):
    """Aggregate change counts for summary badges and CI thresholds."""

    model_config = ConfigDict(frozen=True)

    nodes_added: int = 0
    nodes_changed: int = 0
    nodes_removed: int = 0
    nodes_unchanged: int = 0
    edges_added: int = 0
    edges_changed: int = 0
    edges_removed: int = 0
    facts_added: int = 0
    facts_changed: int = 0
    facts_removed: int = 0
    threats_new: int = 0
    threats_changed: int = 0
    threats_resolved: int = 0
    threats_reopened: int = 0
    threats_unchanged: int = 0


class ModelDiffReport(BaseModel):
    """Deterministic model + fact + threat diff between baseline A and target B (FR-M-4, FR-R-4)."""

    model_config = ConfigDict(frozen=True)

    version_a_id: uuid.UUID
    version_b_id: uuid.UUID
    added_nodes: tuple[DiffNodeSnapshot, ...] = ()
    removed_nodes: tuple[DiffNodeSnapshot, ...] = ()
    changed_nodes: tuple[ChangedNodeDiff, ...] = ()
    unchanged_node_keys: tuple[str, ...] = ()
    added_edges: tuple[DiffEdgeSnapshot, ...] = ()
    removed_edges: tuple[DiffEdgeSnapshot, ...] = ()
    changed_edges: tuple[ChangedEdgeDiff, ...] = ()
    added_facts: tuple[DiffFactSnapshot, ...] = ()
    removed_facts: tuple[DiffFactSnapshot, ...] = ()
    changed_facts: tuple[ChangedFactDiff, ...] = ()
    new_threats: tuple[DiffThreatSnapshot, ...] = ()
    changed_threats: tuple[ChangedThreatDiff, ...] = ()
    resolved_threats: tuple[ChangedThreatDiff, ...] = ()
    reopened_threats: tuple[ChangedThreatDiff, ...] = ()
    unchanged_threat_keys: tuple[str, ...] = ()
    summary: DiffSummary = Field(default_factory=DiffSummary)


class IncrementalNodeScope(BaseModel):
    """Partition of target version node keys into dirty vs unchanged scopes (FR-M-7)."""

    model_config = ConfigDict(frozen=True)

    dirty_node_keys: tuple[str, ...] = ()
    unchanged_node_keys: tuple[str, ...] = ()
    reasons_by_key: dict[str, tuple[str, ...]] = Field(default_factory=dict)


def _facts_differ(a: DiffFactSnapshot, b: DiffFactSnapshot) -> bool:
    return (
        a.value != b.value
        or a.status != b.status
        or round(float(a.confidence), 2) != round(float(b.confidence), 2)
        or a.source_type != b.source_type
    )


def _threats_differ(a: DiffThreatSnapshot, b: DiffThreatSnapshot) -> bool:
    return (
        a.state != b.state
        or a.verification != b.verification
        or a.risk_level != b.risk_level
        or a.risk_score != b.risk_score
        or round(float(a.confidence), 2) != round(float(b.confidence), 2)
        or a.title != b.title
    )


def compute_model_diff(baseline: ModelDiffInput, current: ModelDiffInput) -> ModelDiffReport:
    """Compute a deterministic canonical diff between baseline A and current B (FR-M-4, FR-R-4)."""
    nodes_a = {n.stable_key: n for n in baseline.nodes}
    nodes_b = {n.stable_key: n for n in current.nodes}
    added_nodes = tuple(nodes_b[k] for k in sorted(nodes_b.keys() - nodes_a.keys()))
    removed_nodes = tuple(nodes_a[k] for k in sorted(nodes_a.keys() - nodes_b.keys()))
    changed_nodes_list: list[ChangedNodeDiff] = []
    unchanged_nodes_list: list[str] = []
    for k in sorted(nodes_a.keys() & nodes_b.keys()):
        if nodes_a[k].content_hash != nodes_b[k].content_hash:
            changed_nodes_list.append(
                ChangedNodeDiff(stable_key=k, before=nodes_a[k], after=nodes_b[k])
            )
        else:
            unchanged_nodes_list.append(k)

    edges_a = {e.stable_key: e for e in baseline.edges}
    edges_b = {e.stable_key: e for e in current.edges}
    added_edges = tuple(edges_b[k] for k in sorted(edges_b.keys() - edges_a.keys()))
    removed_edges = tuple(edges_a[k] for k in sorted(edges_a.keys() - edges_b.keys()))
    changed_edges = tuple(
        ChangedEdgeDiff(stable_key=k, before=edges_a[k], after=edges_b[k])
        for k in sorted(edges_a.keys() & edges_b.keys())
        if edges_a[k].content_hash != edges_b[k].content_hash
    )

    facts_a = {(f.subject_kind, f.subject_ref, f.key): f for f in baseline.facts}
    facts_b = {(f.subject_kind, f.subject_ref, f.key): f for f in current.facts}
    added_facts = tuple(facts_b[k] for k in sorted(facts_b.keys() - facts_a.keys()))
    removed_facts = tuple(facts_a[k] for k in sorted(facts_a.keys() - facts_b.keys()))
    changed_facts = tuple(
        ChangedFactDiff(
            subject_kind=k[0],
            subject_ref=k[1],
            key=k[2],
            before=facts_a[k],
            after=facts_b[k],
        )
        for k in sorted(facts_a.keys() & facts_b.keys())
        if _facts_differ(facts_a[k], facts_b[k])
    )

    threats_a = {t.threat_key: t for t in baseline.threats}
    threats_b = {t.threat_key: t for t in current.threats}
    new_threats = tuple(threats_b[k] for k in sorted(threats_b.keys() - threats_a.keys()))
    resolved_threats: list[ChangedThreatDiff] = []
    reopened_threats: list[ChangedThreatDiff] = []
    changed_threats: list[ChangedThreatDiff] = []
    unchanged_threats: list[str] = []

    for tk in sorted(threats_a.keys() - threats_b.keys()):
        ta = threats_a[tk]
        if ta.state != ThreatState.REJECTED:
            resolved_threats.append(
                ChangedThreatDiff(
                    threat_key=tk,
                    change_kind="resolved",
                    reason="removed_from_model",
                    before=ta,
                    after=None,
                )
            )

    for tk in sorted(threats_a.keys() & threats_b.keys()):
        ta = threats_a[tk]
        tb = threats_b[tk]
        if ta.state in _ACTIVE_THREAT_STATES and tb.state in _RESOLVED_END_STATES:
            resolved_threats.append(
                ChangedThreatDiff(
                    threat_key=tk,
                    change_kind="resolved",
                    reason=f"state:{ta.state.value}->{tb.state.value}",
                    before=ta,
                    after=tb,
                )
            )
        elif ta.state in _CLOSED_THREAT_STATES and tb.state in _ACTIVE_THREAT_STATES:
            reopened_threats.append(
                ChangedThreatDiff(
                    threat_key=tk,
                    change_kind="reopened",
                    reason=f"reopened:{ta.state.value}->{tb.state.value}",
                    before=ta,
                    after=tb,
                )
            )
        elif _threats_differ(ta, tb):
            changed_threats.append(
                ChangedThreatDiff(
                    threat_key=tk,
                    change_kind="changed",
                    reason="attributes_changed",
                    before=ta,
                    after=tb,
                )
            )
        else:
            unchanged_threats.append(tk)

    summary = DiffSummary(
        nodes_added=len(added_nodes),
        nodes_changed=len(changed_nodes_list),
        nodes_removed=len(removed_nodes),
        nodes_unchanged=len(unchanged_nodes_list),
        edges_added=len(added_edges),
        edges_changed=len(changed_edges),
        edges_removed=len(removed_edges),
        facts_added=len(added_facts),
        facts_changed=len(changed_facts),
        facts_removed=len(removed_facts),
        threats_new=len(new_threats),
        threats_changed=len(changed_threats),
        threats_resolved=len(resolved_threats),
        threats_reopened=len(reopened_threats),
        threats_unchanged=len(unchanged_threats),
    )

    return ModelDiffReport(
        version_a_id=baseline.version_id,
        version_b_id=current.version_id,
        added_nodes=added_nodes,
        removed_nodes=removed_nodes,
        changed_nodes=tuple(changed_nodes_list),
        unchanged_node_keys=tuple(unchanged_nodes_list),
        added_edges=added_edges,
        removed_edges=removed_edges,
        changed_edges=tuple(changed_edges),
        added_facts=added_facts,
        removed_facts=removed_facts,
        changed_facts=changed_facts,
        new_threats=new_threats,
        changed_threats=tuple(changed_threats),
        resolved_threats=tuple(resolved_threats),
        reopened_threats=tuple(reopened_threats),
        unchanged_threat_keys=tuple(unchanged_threats),
        summary=summary,
    )


def compute_incremental_node_scope(diff: ModelDiffReport) -> IncrementalNodeScope:
    """Identify target version node keys requiring LLM re-analysis vs unchanged ones (FR-M-7)."""
    dirty_reasons: dict[str, set[str]] = {}
    target_node_keys = {n.stable_key for n in diff.added_nodes}
    target_node_keys.update(c.stable_key for c in diff.changed_nodes)
    target_node_keys.update(diff.unchanged_node_keys)

    def _mark(key: str, reason: str) -> None:
        if key in target_node_keys:
            dirty_reasons.setdefault(key, set()).add(reason)

    for n in diff.added_nodes:
        _mark(n.stable_key, "node_added")
    for ch in diff.changed_nodes:
        _mark(ch.stable_key, "node_hash_changed")

    edge_lookup_b = {e.stable_key: (e.src_stable_key, e.dst_stable_key) for e in diff.added_edges}
    for ce in diff.changed_edges:
        edge_lookup_b[ce.stable_key] = (ce.after.src_stable_key, ce.after.dst_stable_key)
    edge_lookup_a = {e.stable_key: (e.src_stable_key, e.dst_stable_key) for e in diff.removed_edges}

    for ae in diff.added_edges:
        _mark(ae.src_stable_key, "touching_edge_added")
        _mark(ae.dst_stable_key, "touching_edge_added")
    for ce in diff.changed_edges:
        _mark(ce.after.src_stable_key, "touching_edge_changed")
        _mark(ce.after.dst_stable_key, "touching_edge_changed")
    for re_edge in diff.removed_edges:
        _mark(re_edge.src_stable_key, "touching_edge_removed")
        _mark(re_edge.dst_stable_key, "touching_edge_removed")

    def _mark_fact_subject(kind: str, ref: str, reason: str) -> None:
        if kind == "node":
            _mark(ref, reason)
        elif kind == "edge":
            endpoints = edge_lookup_b.get(ref) or edge_lookup_a.get(ref)
            if endpoints is not None:
                _mark(endpoints[0], reason)
                _mark(endpoints[1], reason)

    for af in diff.added_facts:
        _mark_fact_subject(af.subject_kind, af.subject_ref, f"fact_added:{af.key}")
    for cf in diff.changed_facts:
        _mark_fact_subject(cf.subject_kind, cf.subject_ref, f"fact_changed:{cf.key}")
    for rf in diff.removed_facts:
        _mark_fact_subject(rf.subject_kind, rf.subject_ref, f"fact_removed:{rf.key}")

    dirty_sorted = tuple(sorted(dirty_reasons.keys()))
    dirty_set = set(dirty_sorted)
    unchanged_sorted = tuple(k for k in sorted(target_node_keys) if k not in dirty_set)
    reasons_out = {k: tuple(sorted(dirty_reasons[k])) for k in dirty_sorted}
    return IncrementalNodeScope(
        dirty_node_keys=dirty_sorted,
        unchanged_node_keys=unchanged_sorted,
        reasons_by_key=reasons_out,
    )


def load_model_diff_input(session: Session, version_id: uuid.UUID) -> ModelDiffInput:
    """Load nodes, edges, facts (normalized by subject stable_key), and threats for a version."""
    node_rows = list(session.scalars(select(NodeORM).where(NodeORM.version_id == version_id)).all())
    edge_rows = list(session.scalars(select(EdgeORM).where(EdgeORM.version_id == version_id)).all())
    fact_rows = list(session.scalars(select(FactORM).where(FactORM.version_id == version_id)).all())
    threat_rows = list(
        session.scalars(select(ThreatORM).where(ThreatORM.version_id == version_id)).all()
    )

    node_key_by_id = {n.id: n.stable_key for n in node_rows}
    edge_key_by_id = {e.id: e.stable_key for e in edge_rows}

    facts: list[DiffFactSnapshot] = []
    for f in fact_rows:
        if f.subject_kind == "node":
            subj_ref = node_key_by_id.get(f.subject_id, str(f.subject_id))
        elif f.subject_kind == "edge":
            subj_ref = edge_key_by_id.get(f.subject_id, str(f.subject_id))
        else:
            subj_ref = "project"
        facts.append(
            DiffFactSnapshot(
                subject_kind=f.subject_kind,
                subject_ref=subj_ref,
                key=f.key,
                value=f.value,
                status=f.status,
                confidence=float(f.confidence),
                source_type=f.source_type,
            )
        )

    return ModelDiffInput(
        version_id=version_id,
        nodes=[
            DiffNodeSnapshot(
                stable_key=n.stable_key,
                node_type=n.type,
                name=n.name,
                layer=n.layer,
                attrs=dict(n.attrs),
                content_hash=n.content_hash,
            )
            for n in node_rows
        ],
        edges=[
            DiffEdgeSnapshot(
                stable_key=e.stable_key,
                edge_type=e.type,
                src_stable_key=node_key_by_id.get(e.src_node_id, str(e.src_node_id)),
                dst_stable_key=node_key_by_id.get(e.dst_node_id, str(e.dst_node_id)),
                attrs=dict(e.attrs),
                content_hash=e.content_hash,
            )
            for e in edge_rows
        ],
        facts=facts,
        threats=[
            DiffThreatSnapshot(
                threat_key=t.threat_key,
                title=t.title,
                layer=t.layer,
                state=t.state,
                verification=t.verification,
                confidence=float(t.confidence),
                risk_level=t.risk_level,
                residual_risk=t.residual_risk,
                risk_score=float(t.risk_score) if t.risk_score is not None else None,
            )
            for t in threat_rows
        ],
    )


def diff_versions_in_session(
    session: Session,
    *,
    version_a_id: uuid.UUID,
    version_b_id: uuid.UUID,
) -> ModelDiffReport:
    """Validate versions belong to the same project and return deterministic diff."""
    va = session.scalar(select(ModelVersionORM).where(ModelVersionORM.id == version_a_id))
    if va is None:
        raise NotFoundError(f"Model version {version_a_id} was not found")
    vb = session.scalar(select(ModelVersionORM).where(ModelVersionORM.id == version_b_id))
    if vb is None:
        raise NotFoundError(f"Model version {version_b_id} was not found")
    if va.project_id != vb.project_id:
        raise ValidationError("Cannot diff model versions belonging to different projects")

    in_a = load_model_diff_input(session, version_a_id)
    in_b = load_model_diff_input(session, version_b_id)
    return compute_model_diff(in_a, in_b)
