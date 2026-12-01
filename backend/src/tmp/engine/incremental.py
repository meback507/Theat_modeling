"""Incremental threat carry-forward and dirty-scope reuse across runs (FR-M-7, FR-R-4)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from tmp.core.model.diff import (
    compute_incremental_node_scope,
    diff_versions_in_session,
)
from tmp.core.model.enums import ThreatState
from tmp.core.model.orm import (
    ControlAppliedORM,
    EdgeORM,
    EvidenceORM,
    FactORM,
    NodeORM,
    ThreatFactORM,
    ThreatORM,
    ThreatTagORM,
    ThreatTargetORM,
)
from tmp.core.model.provenance import EvidenceInput, EvidenceKind
from tmp.core.model.repos_threat import ThreatRepository


@dataclass(frozen=True)
class IncrementalCarryForwardResult:
    """Result of evaluating incremental scope and cloning unchanged baseline threats."""

    dirty_node_keys: tuple[str, ...]
    unchanged_node_keys: tuple[str, ...]
    carried_threat_keys: tuple[str, ...]
    mitigated_baseline_keys: tuple[str, ...]


def prepare_incremental_refresh(
    *,
    session: Session,
    project_id: uuid.UUID,
    baseline_version_id: uuid.UUID,
    target_version_id: uuid.UUID,
) -> IncrementalCarryForwardResult:
    """Compute dirty node keys vs baseline and clone threats for unchanged targets (FR-M-7)."""
    diff = diff_versions_in_session(
        session,
        version_a_id=baseline_version_id,
        version_b_id=target_version_id,
    )
    scope = compute_incremental_node_scope(diff)
    dirty_set = set(scope.dirty_node_keys)

    base_nodes = {
        n.id: n
        for n in session.scalars(
            select(NodeORM).where(NodeORM.version_id == baseline_version_id)
        ).all()
    }
    base_edges = {
        e.id: e
        for e in session.scalars(
            select(EdgeORM).where(EdgeORM.version_id == baseline_version_id)
        ).all()
    }
    base_facts = {
        f.id: f
        for f in session.scalars(
            select(FactORM).where(FactORM.version_id == baseline_version_id)
        ).all()
    }

    target_nodes_by_key = {
        n.stable_key: n
        for n in session.scalars(
            select(NodeORM).where(NodeORM.version_id == target_version_id)
        ).all()
    }
    target_edges_by_key = {
        e.stable_key: e
        for e in session.scalars(
            select(EdgeORM).where(EdgeORM.version_id == target_version_id)
        ).all()
    }
    target_facts_by_key: dict[tuple[str, str, str], FactORM] = {}
    target_node_key_by_id = {n.id: n.stable_key for n in target_nodes_by_key.values()}
    target_edge_key_by_id = {e.id: e.stable_key for e in target_edges_by_key.values()}
    for tf in session.scalars(select(FactORM).where(FactORM.version_id == target_version_id)).all():
        if tf.subject_kind == "node":
            sref = target_node_key_by_id.get(tf.subject_id, str(tf.subject_id))
        elif tf.subject_kind == "edge":
            sref = target_edge_key_by_id.get(tf.subject_id, str(tf.subject_id))
        else:
            sref = "project"
        target_facts_by_key[(tf.subject_kind, sref, tf.key)] = tf

    base_threats = list(
        session.scalars(select(ThreatORM).where(ThreatORM.version_id == baseline_version_id)).all()
    )
    mitigated_baseline_keys = tuple(
        sorted(t.threat_key for t in base_threats if t.state == ThreatState.MITIGATED)
    )
    if not base_threats:
        return IncrementalCarryForwardResult(
            dirty_node_keys=scope.dirty_node_keys,
            unchanged_node_keys=scope.unchanged_node_keys,
            carried_threat_keys=(),
            mitigated_baseline_keys=mitigated_baseline_keys,
        )

    existing_target_keys = set(
        session.scalars(
            select(ThreatORM.threat_key).where(ThreatORM.version_id == target_version_id)
        ).all()
    )

    base_threat_ids = [t.id for t in base_threats]
    targets_by_threat: dict[uuid.UUID, list[ThreatTargetORM]] = {}
    for row in session.scalars(
        select(ThreatTargetORM).where(ThreatTargetORM.threat_id.in_(base_threat_ids))
    ).all():
        targets_by_threat.setdefault(row.threat_id, []).append(row)

    facts_by_threat: dict[uuid.UUID, list[uuid.UUID]] = {}
    for fl in session.scalars(
        select(ThreatFactORM).where(ThreatFactORM.threat_id.in_(base_threat_ids))
    ).all():
        facts_by_threat.setdefault(fl.threat_id, []).append(fl.fact_id)

    tags_by_threat: dict[uuid.UUID, list[tuple[str, str]]] = {}
    for tag in session.scalars(
        select(ThreatTagORM).where(ThreatTagORM.threat_id.in_(base_threat_ids))
    ).all():
        tags_by_threat.setdefault(tag.threat_id, []).append((tag.scheme, tag.code))

    ctrls_by_threat: dict[uuid.UUID, list[ControlAppliedORM]] = {}
    for ctrl in session.scalars(
        select(ControlAppliedORM).where(ControlAppliedORM.threat_id.in_(base_threat_ids))
    ).all():
        ctrls_by_threat.setdefault(ctrl.threat_id, []).append(ctrl)

    evs_by_threat: dict[uuid.UUID, list[EvidenceInput]] = {}
    for ev in session.scalars(
        select(EvidenceORM).where(
            EvidenceORM.owner_kind == "threat",
            EvidenceORM.owner_id.in_(base_threat_ids),
        )
    ).all():
        kind_lit: EvidenceKind = ev.kind  # type: ignore[assignment]
        evs_by_threat.setdefault(ev.owner_id, []).append(
            EvidenceInput(
                kind=kind_lit,
                ref=ev.ref,
                range=ev.range,
                input_id=ev.input_id,
                content_hash=ev.content_hash,
                excerpt_redacted=ev.excerpt_redacted,
            )
        )

    repo = ThreatRepository(session)
    carried_keys: list[str] = []

    for bt in base_threats:
        t_links = targets_by_threat.get(bt.id, [])
        if not t_links:
            continue

        remapped_targets: list[tuple[str, uuid.UUID]] = []
        eligible = True
        for link in t_links:
            if link.target_kind == "node":
                bn = base_nodes.get(link.target_id)
                tn = target_nodes_by_key.get(bn.stable_key) if bn is not None else None
                if bn is None or tn is None or bn.stable_key in dirty_set:
                    eligible = False
                    break
                remapped_targets.append(("node", tn.id))
            elif link.target_kind == "edge":
                be = base_edges.get(link.target_id)
                te = target_edges_by_key.get(be.stable_key) if be is not None else None
                if be is None or te is None:
                    eligible = False
                    break
                src_bn = base_nodes.get(be.src_node_id)
                dst_bn = base_nodes.get(be.dst_node_id)
                if (
                    src_bn is None
                    or dst_bn is None
                    or src_bn.stable_key in dirty_set
                    or dst_bn.stable_key in dirty_set
                ):
                    eligible = False
                    break
                remapped_targets.append(("edge", te.id))
            else:
                remapped_targets.append((link.target_kind, link.target_id))

        if not eligible:
            continue

        if bt.threat_key in existing_target_keys:
            carried_keys.append(bt.threat_key)
            continue

        ev_list = evs_by_threat.get(bt.id, [])
        if not ev_list:
            continue

        def _remap_fact(fid: uuid.UUID) -> uuid.UUID | None:
            bf = base_facts.get(fid)
            if bf is None:
                return None
            if bf.subject_kind == "node":
                bn = base_nodes.get(bf.subject_id)
                if bn is None:
                    return None
                sref = bn.stable_key
            elif bf.subject_kind == "edge":
                be = base_edges.get(bf.subject_id)
                if be is None:
                    return None
                sref = be.stable_key
            else:
                sref = "project"
            tf = target_facts_by_key.get((bf.subject_kind, sref, bf.key))
            return tf.id if tf is not None else None

        remapped_facts = [
            rf for fid in facts_by_threat.get(bt.id, []) if (rf := _remap_fact(fid)) is not None
        ]
        remapped_ctrls = [
            (
                c.control_id,
                c.status,
                _remap_fact(c.evidence_fact_id) if c.evidence_fact_id is not None else None,
            )
            for c in ctrls_by_threat.get(bt.id, [])
        ]

        cloned = repo.create_threat(
            project_id=project_id,
            version_id=target_version_id,
            threat_key=bt.threat_key,
            title=bt.title,
            scenario=bt.scenario,
            layer=bt.layer,
            state=bt.state,
            verification=bt.verification,
            confidence=float(bt.confidence),
            evidence=ev_list,
            weakness_class=bt.weakness_class,
            attack_vector=bt.attack_vector,
            target_links=remapped_targets,
            fact_ids=remapped_facts,
            tags=tags_by_threat.get(bt.id, []),
            controls=remapped_ctrls,
            unconfirmed_model=bt.unconfirmed_model,
        )
        cloned.likelihood = bt.likelihood
        cloned.impact = bt.impact
        cloned.risk_score = bt.risk_score
        cloned.risk_level = bt.risk_level
        cloned.risk_factors = dict(bt.risk_factors) if isinstance(bt.risk_factors, dict) else None
        cloned.risk_rationale = bt.risk_rationale
        cloned.residual_risk = bt.residual_risk
        carried_keys.append(bt.threat_key)
        existing_target_keys.add(bt.threat_key)

    session.flush()
    return IncrementalCarryForwardResult(
        dirty_node_keys=scope.dirty_node_keys,
        unchanged_node_keys=scope.unchanged_node_keys,
        carried_threat_keys=tuple(sorted(set(carried_keys))),
        mitigated_baseline_keys=mitigated_baseline_keys,
    )
