"""Hybrid design-vs-code reconciliation & drift detection (FR-D-8, FR-R-7)."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Sequence
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from tmp.core.common.db import tenant_session
from tmp.core.common.exceptions import NotFoundError, ServiceUnavailableError
from tmp.core.model.enums import FactStatus, Layer, SourceType
from tmp.core.model.notifications import WebhookDispatcher, emit_notification_in_session
from tmp.core.model.orm import EdgeORM, EvidenceORM, FactORM, ModelVersionORM, NodeORM

DriftCategory = Literal[
    "undocumented_code_entry_point",
    "unimplemented_design_component",
    "fact_value_drift",
    "unmatched_flow_drift",
]
DriftSeverity = Literal["high", "medium", "low"]


class HybridNodeInput(BaseModel):
    """Normalized model node snapshot for code-vs-design reconciliation."""

    model_config = ConfigDict(frozen=True)

    id: uuid.UUID
    stable_key: str
    node_type: str
    name: str
    layer: Layer | None = None
    evidence_kinds: tuple[str, ...] = ()
    attrs: dict[str, Any] = Field(default_factory=dict)


class HybridEdgeInput(BaseModel):
    """Normalized model edge snapshot for code-vs-design reconciliation."""

    model_config = ConfigDict(frozen=True)

    id: uuid.UUID
    stable_key: str
    edge_type: str
    src_key: str
    dst_key: str
    evidence_kinds: tuple[str, ...] = ()


class HybridFactInput(BaseModel):
    """Normalized model fact snapshot for code-vs-design reconciliation."""

    model_config = ConfigDict(frozen=True)

    id: uuid.UUID
    subject_key: str
    subject_name: str = ""
    key: str
    value: Any
    status: FactStatus
    source_type: SourceType
    evidence_kinds: tuple[str, ...] = ()


class DesignVsCodeFinding(BaseModel):
    """Single actionable design-vs-code discrepancy identified during hybrid runs."""

    model_config = ConfigDict(frozen=True)

    finding_id: str
    category: DriftCategory
    severity: DriftSeverity
    subject_signature: str
    code_ref: str | None = None
    design_ref: str | None = None
    fact_key: str | None = None
    design_value: str | None = None
    code_value: str | None = None
    summary: str


class HybridDriftReport(BaseModel):
    """Full hybrid mode reconciliation summary across code and design evidence (FR-D-8)."""

    model_config = ConfigDict(frozen=True)

    version_id: uuid.UUID | None = None
    drift_count: int
    undocumented_code_count: int
    unimplemented_design_count: int
    fact_drift_count: int
    flow_drift_count: int
    findings: list[DesignVsCodeFinding] = Field(default_factory=list)


_CODE_EVIDENCE = frozenset({"file", "scanner"})
_DESIGN_EVIDENCE = frozenset({"diagram", "document", "answer"})


def _normalize_signature(stable_key: str, name: str) -> str:
    raw = name.strip() or (stable_key.split(":", 1)[1] if ":" in stable_key else stable_key)
    return re.sub(r"[^a-z0-9]+", "_", raw.lower()).strip("_")


def _classify_origins(
    evidence_kinds: Sequence[str], attrs: dict[str, Any] | None = None
) -> set[str]:
    origins: set[str] = set()
    for kind in evidence_kinds:
        k = kind.strip().lower()
        if k in _CODE_EVIDENCE:
            origins.add("code")
        elif k in _DESIGN_EVIDENCE:
            origins.add("design")
    if not origins and attrs:
        raw_orig = str(attrs.get("origin", "")).lower()
        if raw_orig in {"code", "design"}:
            origins.add(raw_orig)
    return origins


def _norm_fact_value(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, str):
        return val.strip().lower()
    if val is None:
        return "unknown"
    return json.dumps(val, sort_keys=True)


def reconcile_hybrid_design_vs_code(
    *,
    nodes: Sequence[HybridNodeInput],
    edges: Sequence[HybridEdgeInput],
    facts: Sequence[HybridFactInput],
    version_id: uuid.UUID | None = None,
) -> HybridDriftReport:
    """Reconcile code-derived vs design/artifact-derived nodes, flows, and facts (FR-D-8)."""
    code_nodes_by_sig: dict[str, list[HybridNodeInput]] = {}
    design_nodes_by_sig: dict[str, list[HybridNodeInput]] = {}
    sig_by_node_key: dict[str, str] = {}

    for node in nodes:
        sig = _normalize_signature(node.stable_key, node.name)
        sig_by_node_key[node.stable_key] = sig
        origins = _classify_origins(node.evidence_kinds, node.attrs)
        if "code" in origins:
            code_nodes_by_sig.setdefault(sig, []).append(node)
        if "design" in origins:
            design_nodes_by_sig.setdefault(sig, []).append(node)

    findings: list[DesignVsCodeFinding] = []
    undoc_cnt = 0
    unimpl_cnt = 0
    fact_cnt = 0
    flow_cnt = 0

    # 1. Undocumented code endpoints / components absent from design artifacts
    for sig, c_list in sorted(code_nodes_by_sig.items()):
        if sig in design_nodes_by_sig:
            continue
        first = c_list[0]
        if first.node_type in {"entry_point", "component", "datastore"}:
            undoc_cnt += 1
            sev: DriftSeverity = "high" if first.node_type == "entry_point" else "medium"
            findings.append(
                DesignVsCodeFinding(
                    finding_id=f"drift:undocumented:{sig}",
                    category="undocumented_code_entry_point",
                    severity=sev,
                    subject_signature=sig,
                    code_ref=first.stable_key,
                    summary=(
                        f"Code element '{first.name}' ({first.stable_key}) has no matching "
                        "component or endpoint in design artifacts."
                    ),
                )
            )

    # 2. Unimplemented design components/datastores absent from code extractors
    for sig, d_list in sorted(design_nodes_by_sig.items()):
        if sig in code_nodes_by_sig:
            continue
        first = d_list[0]
        if first.node_type in {"component", "datastore", "entry_point"}:
            unimpl_cnt += 1
            findings.append(
                DesignVsCodeFinding(
                    finding_id=f"drift:unimplemented:{sig}",
                    category="unimplemented_design_component",
                    severity="medium",
                    subject_signature=sig,
                    design_ref=first.stable_key,
                    summary=(
                        f"Design element '{first.name}' ({first.stable_key}) was not observed "
                        "in code extraction."
                    ),
                )
            )

    # 3. Fact value drift on matched subjects
    code_facts_by_key: dict[tuple[str, str], tuple[str, str]] = {}
    design_facts_by_key: dict[tuple[str, str], tuple[str, str]] = {}
    for fact in facts:
        if fact.status in {FactStatus.REJECTED, FactStatus.UNKNOWN}:
            continue
        val_str = _norm_fact_value(fact.value)
        if val_str == "unknown":
            continue
        sig = sig_by_node_key.get(
            fact.subject_key, _normalize_signature(fact.subject_key, fact.subject_name)
        )
        origins = _classify_origins(fact.evidence_kinds)
        if "code" in origins:
            code_facts_by_key[(sig, fact.key)] = (val_str, fact.subject_key)
        if "design" in origins:
            design_facts_by_key[(sig, fact.key)] = (val_str, fact.subject_key)

    for (sig, fkey), (c_val, c_ref) in sorted(code_facts_by_key.items()):
        d_entry = design_facts_by_key.get((sig, fkey))
        if d_entry is None:
            continue
        d_val, d_ref = d_entry
        if d_val != c_val:
            fact_cnt += 1
            sev_f: DriftSeverity = (
                "high" if fkey.startswith(("authn.", "authz.", "tls.", "crypto.")) else "medium"
            )
            findings.append(
                DesignVsCodeFinding(
                    finding_id=f"drift:fact:{sig}:{fkey}",
                    category="fact_value_drift",
                    severity=sev_f,
                    subject_signature=sig,
                    code_ref=c_ref,
                    design_ref=d_ref,
                    fact_key=fkey,
                    design_value=d_val,
                    code_value=c_val,
                    summary=(
                        f"Design specifies {fkey}={d_val} on '{sig}', but code implements "
                        f"{fkey}={c_val}."
                    ),
                )
            )

    # 4. Dataflow drift (edges strictly present in one side only)
    code_flows: dict[tuple[str, str], HybridEdgeInput] = {}
    design_flows: dict[tuple[str, str], HybridEdgeInput] = {}
    for edge in edges:
        s_sig = sig_by_node_key.get(edge.src_key, _normalize_signature(edge.src_key, ""))
        d_sig = sig_by_node_key.get(edge.dst_key, _normalize_signature(edge.dst_key, ""))
        pair = (s_sig, d_sig)
        origins = _classify_origins(edge.evidence_kinds)
        if "code" in origins:
            code_flows[pair] = edge
        if "design" in origins:
            design_flows[pair] = edge

    for pair, edge in sorted(code_flows.items()):
        if pair not in design_flows:
            flow_cnt += 1
            findings.append(
                DesignVsCodeFinding(
                    finding_id=f"drift:flow:code:{pair[0]}->{pair[1]}",
                    category="unmatched_flow_drift",
                    severity="medium",
                    subject_signature=f"{pair[0]}->{pair[1]}",
                    code_ref=edge.stable_key,
                    summary=f"Code flow '{pair[0]} -> {pair[1]}' has no counterpart in design.",
                )
            )
    for pair, edge in sorted(design_flows.items()):
        if pair not in code_flows:
            flow_cnt += 1
            findings.append(
                DesignVsCodeFinding(
                    finding_id=f"drift:flow:design:{pair[0]}->{pair[1]}",
                    category="unmatched_flow_drift",
                    severity="low",
                    subject_signature=f"{pair[0]}->{pair[1]}",
                    design_ref=edge.stable_key,
                    summary=f"Design flow '{pair[0]} -> {pair[1]}' was not observed in code.",
                )
            )

    return HybridDriftReport(
        version_id=version_id,
        drift_count=len(findings),
        undocumented_code_count=undoc_cnt,
        unimplemented_design_count=unimpl_cnt,
        fact_drift_count=fact_cnt,
        flow_drift_count=flow_cnt,
        findings=findings,
    )


def reconcile_version_hybrid_drift_in_session(
    session: Session,
    *,
    version_id: uuid.UUID,
    project_id: uuid.UUID,
    emit_alerts: bool = False,
    dispatcher: WebhookDispatcher | None = None,
) -> HybridDriftReport:
    """Compute design-vs-code drift for a persisted ModelVersion and optionally emit alerts."""
    nodes = list(
        session.scalars(
            select(NodeORM).where(NodeORM.version_id == version_id).order_by(NodeORM.stable_key)
        ).all()
    )
    edges = list(
        session.scalars(
            select(EdgeORM).where(EdgeORM.version_id == version_id).order_by(EdgeORM.stable_key)
        ).all()
    )
    facts = list(session.scalars(select(FactORM).where(FactORM.version_id == version_id)).all())

    node_by_id = {n.id: n for n in nodes}
    ev_kinds_by_owner: dict[tuple[str, uuid.UUID], list[str]] = {}
    owner_ids = {n.id for n in nodes} | {e.id for e in edges} | {f.id for f in facts}
    if owner_ids:
        for ev in session.scalars(
            select(EvidenceORM).where(EvidenceORM.owner_kind.in_(["node", "edge", "fact"]))
        ).all():
            if ev.owner_id in owner_ids:
                ev_kinds_by_owner.setdefault((ev.owner_kind, ev.owner_id), []).append(ev.kind)

    h_nodes = [
        HybridNodeInput(
            id=n.id,
            stable_key=n.stable_key,
            node_type=n.type,
            name=n.name,
            layer=n.layer,
            evidence_kinds=tuple(ev_kinds_by_owner.get(("node", n.id), ())),
            attrs=dict(n.attrs or {}),
        )
        for n in nodes
    ]
    h_edges = [
        HybridEdgeInput(
            id=e.id,
            stable_key=e.stable_key,
            edge_type=e.type,
            src_key=node_by_id[e.src_node_id].stable_key
            if e.src_node_id in node_by_id
            else str(e.src_node_id),
            dst_key=node_by_id[e.dst_node_id].stable_key
            if e.dst_node_id in node_by_id
            else str(e.dst_node_id),
            evidence_kinds=tuple(ev_kinds_by_owner.get(("edge", e.id), ())),
        )
        for e in edges
    ]
    h_facts = [
        HybridFactInput(
            id=f.id,
            subject_key=node_by_id[f.subject_id].stable_key
            if f.subject_kind == "node" and f.subject_id in node_by_id
            else str(f.subject_id),
            subject_name=node_by_id[f.subject_id].name
            if f.subject_kind == "node" and f.subject_id in node_by_id
            else "",
            key=f.key,
            value=f.value,
            status=f.status,
            source_type=f.source_type,
            evidence_kinds=tuple(ev_kinds_by_owner.get(("fact", f.id), ())),
        )
        for f in facts
    ]

    report = reconcile_hybrid_design_vs_code(
        nodes=h_nodes,
        edges=h_edges,
        facts=h_facts,
        version_id=version_id,
    )

    version_row = session.scalar(select(ModelVersionORM).where(ModelVersionORM.id == version_id))
    if version_row is not None and emit_alerts:
        cov = dict(version_row.coverage_report or {})
        cov["hybrid_drift"] = report.model_dump(mode="json")
        version_row.coverage_report = cov

    if emit_alerts and report.drift_count > 0:
        emit_notification_in_session(
            session,
            event_type="design_vs_code.drift",
            title="Design-vs-Code Drift Detected",
            body=(
                f"Hybrid verification detected {report.drift_count} design-vs-code "
                f"discrepancies ({report.fact_drift_count} fact drifts, "
                f"{report.undocumented_code_count} undocumented code elements)."
            ),
            project_id=project_id,
            target_kind="model_version",
            target_id=version_id,
            payload={
                "version_id": str(version_id),
                "counts": {
                    "drift_count": report.drift_count,
                    "fact_drift_count": report.fact_drift_count,
                    "undocumented_code_count": report.undocumented_code_count,
                    "unimplemented_design_count": report.unimplemented_design_count,
                },
            },
            dispatcher=dispatcher,
        )

    return report


def get_version_hybrid_drift(
    session_factory: sessionmaker[Session] | None,
    *,
    tenant_id: uuid.UUID,
    version_id: uuid.UUID,
) -> HybridDriftReport:
    """Load persisted version snapshot under tenant RLS and compute hybrid drift report."""
    if session_factory is None:
        raise ServiceUnavailableError("Database is not configured")
    with tenant_session(session_factory, tenant_id) as session:
        version = session.scalar(select(ModelVersionORM).where(ModelVersionORM.id == version_id))
        if version is None:
            raise NotFoundError(f"Model version {version_id} was not found")
        return reconcile_version_hybrid_drift_in_session(
            session,
            version_id=version.id,
            project_id=version.project_id,
            emit_alerts=False,
        )
