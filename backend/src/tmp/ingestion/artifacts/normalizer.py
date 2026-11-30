"""Model normalizer (FR-D-6) and Minimum Viable Model (MVM) completeness check (FR-D-7).

Proposes missing trust boundaries and flow attributes strictly as provenance-backed
assumptions inside the Assumption Register, and emits Gap Questions when components,
actors, flows, or real data classes are absent.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.orm import Session

from tmp.core.common.db import require_tenant_id
from tmp.core.common.ids import uuid7
from tmp.core.model.entities import Edge, Fact, Node
from tmp.core.model.enums import FactStatus, Layer, SourceType
from tmp.core.model.gate_service import ensure_gate_queue_in_session
from tmp.core.model.keys import is_entry_point_type, normalize_edge_type, normalize_node_type
from tmp.core.model.orm import GapQuestionORM, ModelVersionORM, RunORM
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.repos_model import ModelVersionRepository
from tmp.core.model.service import ModelService
from tmp.ingestion.code.gap_fill import GapQuestionCandidate

_EXTRACTOR_BOUNDARY = "normalizer:boundary_proposal"
_EXTRACTOR_PROTOCOL = "normalizer:protocol_proposal"
_EXTRACTOR_AUTHN = "normalizer:authn_proposal"
_EXTRACTOR_PROPAGATED_DATA = "normalizer:propagated_data_class"
_EXTRACTOR_DEFAULT_DATA = "normalizer:default_data_class"

_BOUNDARY_TITLES: dict[str, str] = {
    "internet": "Internet / External Boundary",
    "app-zone": "Application Zone",
    "data-zone": "Data Store Zone",
}


class ProposedBoundarySpec(BaseModel):
    """Trust boundary proposed by the normalizer when elements sit uncontained."""

    model_config = ConfigDict(frozen=True)

    stable_identity: str
    name: str
    evidence: EvidenceInput


class ProposedContainmentSpec(BaseModel):
    """Proposed containment edge from a trust boundary to an uncontained element."""

    model_config = ConfigDict(frozen=True)

    boundary_identity: str
    child_node_id: uuid.UUID
    child_stable_key: str
    evidence: EvidenceInput


class ProposedAssumptionSpec(BaseModel):
    """Inferred fact + explanatory assumption reason tagged into AssumptionORM."""

    model_config = ConfigDict(frozen=True)

    subject_kind: Literal["node", "edge", "project"]
    subject_id: uuid.UUID
    fact_key: str
    value: Any
    layer: Layer
    confidence: float
    reason: str
    evidence: tuple[EvidenceInput, ...]
    extractor: str


class NormalizerPlan(BaseModel):
    """Deterministic normalizer proposals (FR-D-6) before DB persistence."""

    model_config = ConfigDict(frozen=True)

    proposed_boundaries: tuple[ProposedBoundarySpec, ...] = ()
    proposed_containments: tuple[ProposedContainmentSpec, ...] = ()
    assumptions: tuple[ProposedAssumptionSpec, ...] = ()


class MvmCheckResult(BaseModel):
    """Result of the FR-D-7 Minimum Viable Model check."""

    model_config = ConfigDict(frozen=True)

    passed: bool
    present_categories: tuple[str, ...] = ()
    missing_categories: tuple[str, ...] = ()
    gap_questions: tuple[GapQuestionCandidate, ...] = ()


def _default_boundary_for_node(norm_type: str) -> str:
    if norm_type in {"actor", "external_system"}:
        return "internet"
    if norm_type in {"datastore", "queue", "data_asset"}:
        return "data-zone"
    return "app-zone"


def _pick_evidence_for_node(
    node: Node,
    node_evidence: Mapping[uuid.UUID, Sequence[EvidenceInput]],
    fallback_ev: Sequence[EvidenceInput],
) -> EvidenceInput:
    evs = node_evidence.get(node.id)
    if evs:
        return evs[0]
    if fallback_ev:
        return fallback_ev[0]
    return EvidenceInput(
        kind="document",
        ref=f"normalizer:{node.stable_key}",
        excerpt_redacted=f"Element {node.name} ({node.type}) proposed by normalizer",
    )


def _pick_evidence_for_edge(
    edge: Edge,
    node_map: Mapping[uuid.UUID, Node],
    edge_evidence: Mapping[uuid.UUID, Sequence[EvidenceInput]],
    node_evidence: Mapping[uuid.UUID, Sequence[EvidenceInput]],
    fallback_ev: Sequence[EvidenceInput],
) -> EvidenceInput:
    evs = edge_evidence.get(edge.id)
    if evs:
        return evs[0]
    src_evs = node_evidence.get(edge.src_node_id)
    if src_evs:
        return src_evs[0]
    dst_evs = node_evidence.get(edge.dst_node_id)
    if dst_evs:
        return dst_evs[0]
    if fallback_ev:
        return fallback_ev[0]
    src_lbl = (
        node_map[edge.src_node_id].stable_key
        if edge.src_node_id in node_map
        else str(edge.src_node_id)
    )
    dst_lbl = (
        node_map[edge.dst_node_id].stable_key
        if edge.dst_node_id in node_map
        else str(edge.dst_node_id)
    )
    return EvidenceInput(
        kind="document",
        ref=f"normalizer:{edge.stable_key}",
        excerpt_redacted=f"Flow {src_lbl} -> {dst_lbl} annotated by normalizer",
    )


def _propose_flow_protocol(src_type: str | None, dst_type: str | None) -> str:
    if dst_type == "datastore":
        return "PGWire/SQL"
    if dst_type == "queue":
        return "AMQP/Kafka"
    if src_type in {"actor", "external_system"} or (
        dst_type is not None and is_entry_point_type(dst_type)
    ):
        return "HTTPS"
    return "HTTPS/gRPC"


def plan_normalizer_proposals(
    *,
    nodes: Sequence[Node],
    edges: Sequence[Edge],
    facts: Sequence[Fact],
    node_evidence: Mapping[uuid.UUID, Sequence[EvidenceInput]] = {},
    edge_evidence: Mapping[uuid.UUID, Sequence[EvidenceInput]] = {},
) -> NormalizerPlan:
    """Compute boundary placements & flow attribute assumptions cleanly (FR-D-6)."""
    node_map: dict[uuid.UUID, Node] = {n.id: n for n in nodes}
    all_node_evs: list[EvidenceInput] = [ev for evs in node_evidence.values() for ev in evs]

    boundary_ids = {n.id for n in nodes if normalize_node_type(n.type) == "trust_boundary"}
    contained_ids: set[uuid.UUID] = {n.id for n in nodes if n.parent_node_id in boundary_ids}
    for edge in edges:
        if normalize_edge_type(edge.type) == "contains" and edge.src_node_id in boundary_ids:
            contained_ids.add(edge.dst_node_id)

    facts_by_subject: dict[tuple[str, uuid.UUID, str], Fact] = {}
    node_data_classes: dict[uuid.UUID, list[str]] = {}
    for f in facts:
        facts_by_subject[(f.subject_kind, f.subject_id, f.key)] = f
        if f.subject_kind == "node" and f.key == "data.classes" and isinstance(f.value, list):
            node_data_classes[f.subject_id] = [str(v) for v in f.value if v]

    proposed_boundaries: dict[str, ProposedBoundarySpec] = {}
    proposed_containments: list[ProposedContainmentSpec] = []
    assumptions: list[ProposedAssumptionSpec] = []

    # 1. Propose missing trust boundaries for uncontained domain nodes
    for node in sorted(nodes, key=lambda n: n.stable_key):
        norm_type = normalize_node_type(node.type)
        if norm_type in {"trust_boundary", "data_asset", "dependency", "env_item"}:
            continue
        if node.id in contained_ids:
            continue
        existing_bp = facts_by_subject.get(("node", node.id, "boundary.placement"))
        if existing_bp is not None and existing_bp.locked:
            continue

        b_ident = _default_boundary_for_node(norm_type)
        ev = _pick_evidence_for_node(node, node_evidence, all_node_evs)
        if b_ident not in proposed_boundaries:
            proposed_boundaries[b_ident] = ProposedBoundarySpec(
                stable_identity=b_ident,
                name=_BOUNDARY_TITLES[b_ident],
                evidence=ev,
            )
        proposed_containments.append(
            ProposedContainmentSpec(
                boundary_identity=b_ident,
                child_node_id=node.id,
                child_stable_key=node.stable_key,
                evidence=ev,
            )
        )
        assumptions.append(
            ProposedAssumptionSpec(
                subject_kind="node",
                subject_id=node.id,
                fact_key="boundary.placement",
                value=b_ident,
                layer=Layer.DEPLOYMENT_ENV,
                confidence=0.45,
                reason=(
                    f"Proposed '{_BOUNDARY_TITLES[b_ident]}' trust boundary placement because "
                    f"'{node.name}' had no explicit boundary containment."
                ),
                evidence=(ev,),
                extractor=_EXTRACTOR_BOUNDARY,
            )
        )

    # 2. Propose missing protocol, authn, and data_classes on data_flow/call edges
    for edge in sorted(edges, key=lambda e: e.stable_key):
        if normalize_edge_type(edge.type) not in {"data_flow", "call"}:
            continue
        ev = _pick_evidence_for_edge(edge, node_map, edge_evidence, node_evidence, all_node_evs)
        src_node = node_map.get(edge.src_node_id)
        dst_node = node_map.get(edge.dst_node_id)
        src_type = normalize_node_type(src_node.type) if src_node else None
        dst_type = normalize_node_type(dst_node.type) if dst_node else None

        # Protocol
        existing_proto = facts_by_subject.get(("edge", edge.id, "flow.protocol"))
        has_proto_attr = bool(str(edge.attrs.get("protocol", "")).strip())
        if not has_proto_attr and (existing_proto is None or not existing_proto.locked):
            if existing_proto is None:
                proto = _propose_flow_protocol(src_type, dst_type)
                assumptions.append(
                    ProposedAssumptionSpec(
                        subject_kind="edge",
                        subject_id=edge.id,
                        fact_key="flow.protocol",
                        value=proto,
                        layer=Layer.APIS_INTEGRATIONS,
                        confidence=0.45,
                        reason=(
                            f"Proposed protocol '{proto}' for unannotated flow "
                            f"({src_node.name if src_node else edge.src_node_id} -> "
                            f"{dst_node.name if dst_node else edge.dst_node_id}); verify TLS usage."
                        ),
                        evidence=(ev,),
                        extractor=_EXTRACTOR_PROTOCOL,
                    )
                )

        # Authn hint
        existing_authn = facts_by_subject.get(("edge", edge.id, "flow.authn"))
        has_authn_attr = bool(
            str(edge.attrs.get("authn", edge.attrs.get("authn_hint", ""))).strip()
        )
        if not has_authn_attr and (existing_authn is None or not existing_authn.locked):
            if existing_authn is None:
                is_external = (
                    src_type in {"actor", "external_system"} or dst_type == "external_system"
                )
                proposed_authn = (
                    "bearer_token_or_oidc" if is_external else "service_identity_or_mtls"
                )
                assumptions.append(
                    ProposedAssumptionSpec(
                        subject_kind="edge",
                        subject_id=edge.id,
                        fact_key="flow.authn",
                        value=proposed_authn,
                        layer=Layer.IDENTITY_ACCESS,
                        confidence=0.35,
                        reason=(
                            f"Unannotated flow assumed to authenticate via '{proposed_authn}'; "
                            "confirm whether caller authentication is actually enforced."
                        ),
                        evidence=(ev,),
                        extractor=_EXTRACTOR_AUTHN,
                    )
                )

        # Data classes
        existing_dc = facts_by_subject.get(("edge", edge.id, "data.classes"))
        raw_edge_dc = edge.attrs.get("data_classes") or edge.attrs.get("assets")
        has_edge_dc = isinstance(raw_edge_dc, list) and len(raw_edge_dc) > 0
        if not has_edge_dc and (existing_dc is None or not existing_dc.locked):
            if existing_dc is None:
                inherited = (
                    node_data_classes.get(edge.dst_node_id)
                    or node_data_classes.get(edge.src_node_id)
                    or []
                )
                if inherited:
                    assumptions.append(
                        ProposedAssumptionSpec(
                            subject_kind="edge",
                            subject_id=edge.id,
                            fact_key="data.classes",
                            value=inherited,
                            layer=Layer.DATA,
                            confidence=0.50,
                            reason=(
                                "Propagated data class from adjacent datastore or data asset; "
                                "confirm scope of data flowing across this link."
                            ),
                            evidence=(ev,),
                            extractor=_EXTRACTOR_PROPAGATED_DATA,
                        )
                    )
                else:
                    assumptions.append(
                        ProposedAssumptionSpec(
                            subject_kind="edge",
                            subject_id=edge.id,
                            fact_key="data.classes",
                            value=["internal_operational"],
                            layer=Layer.DATA,
                            confidence=0.30,
                            reason=(
                                "Proposed default 'internal_operational' data class because "
                                "no explicit data classes or sensitive fields were annotated."
                            ),
                            evidence=(ev,),
                            extractor=_EXTRACTOR_DEFAULT_DATA,
                        )
                    )

    return NormalizerPlan(
        proposed_boundaries=tuple(
            sorted(proposed_boundaries.values(), key=lambda b: b.stable_identity)
        ),
        proposed_containments=tuple(proposed_containments),
        assumptions=tuple(assumptions),
    )


def evaluate_mvm(
    *,
    nodes: Sequence[Node],
    edges: Sequence[Edge],
    facts: Sequence[Fact],
    project_id: uuid.UUID | None = None,
) -> MvmCheckResult:
    """Evaluate FR-D-7 Minimum Viable Model (components, actors, flows, data_classes)."""
    has_components = any(
        normalize_node_type(n.type) in {"component", "system"} or is_entry_point_type(n.type)
        for n in nodes
    )
    has_actors = any(normalize_node_type(n.type) in {"actor", "external_system"} for n in nodes)
    has_flows = any(normalize_edge_type(e.type) in {"data_flow", "call"} for e in edges)
    has_real_data_classes = any(
        f.key == "data.classes"
        and (f.provenance.source.extractor or "") != _EXTRACTOR_DEFAULT_DATA
        and isinstance(f.value, list)
        and len(f.value) > 0
        for f in facts
    ) or any(
        normalize_node_type(n.type) == "data_asset"
        and bool(n.attrs.get("fields") or n.attrs.get("data_classes"))
        for n in nodes
    )

    checks = (
        ("components", has_components),
        ("actors", has_actors),
        ("flows", has_flows),
        ("data_classes", has_real_data_classes),
    )
    present = tuple(name for name, ok in checks if ok)
    missing = tuple(name for name, ok in checks if not ok)

    questions: list[GapQuestionCandidate] = []
    if not has_components:
        questions.append(
            GapQuestionCandidate(
                id="mvm-components",
                text="Which services or application components handle requests in this system?",
                answer_type="text",
                choices=[],
                maps_to_fact_key="mvm.components",
                subject_stable_key="project",
                subject_kind="project",
                subject_id=project_id,
            )
        )
    if not has_actors:
        questions.append(
            GapQuestionCandidate(
                id="mvm-actors",
                text=(
                    "Who are the primary human users, external partners, or upstream systems "
                    "interacting with this application?"
                ),
                answer_type="text",
                choices=[],
                maps_to_fact_key="mvm.actors",
                subject_stable_key="project",
                subject_kind="project",
                subject_id=project_id,
            )
        )
    if not has_flows:
        questions.append(
            GapQuestionCandidate(
                id="mvm-flows",
                text=(
                    "What are the primary data flows connecting actors, components, and datastores?"
                ),
                answer_type="text",
                choices=[],
                maps_to_fact_key="mvm.flows",
                subject_stable_key="project",
                subject_kind="project",
                subject_id=project_id,
            )
        )
    if not has_real_data_classes:
        questions.append(
            GapQuestionCandidate(
                id="mvm-data-classes",
                text=(
                    "What data sensitivity classes does the system process or store "
                    "(e.g., PII, PCI card data, credentials, PHI, or confidential business data)?"
                ),
                answer_type="choice",
                choices=["pii", "pci", "credentials", "phi", "confidential", "internal"],
                maps_to_fact_key="mvm.data_classes",
                subject_stable_key="project",
                subject_kind="project",
                subject_id=project_id,
            )
        )

    return MvmCheckResult(
        passed=len(missing) == 0,
        present_categories=present,
        missing_categories=missing,
        gap_questions=tuple(questions),
    )


def persist_normalizer_and_mvm(
    *,
    session: Session,
    run: RunORM,
    version: ModelVersionORM,
    plan: NormalizerPlan,
    mvm: MvmCheckResult,
) -> dict[str, int]:
    """Persist normalizer boundaries/assumptions and MVM gap questions idempotently."""
    svc = ModelService(session)
    model_repo = ModelVersionRepository(session)
    tid = require_tenant_id(session)

    existing_nodes = {n.stable_key: n for n in model_repo.list_nodes(version.id)}
    boundary_ids_by_ident: dict[str, uuid.UUID] = {}
    boundaries_created = 0

    for b in plan.proposed_boundaries:
        skey = f"trust_boundary:{b.stable_identity}"
        if skey in existing_nodes:
            boundary_ids_by_ident[b.stable_identity] = existing_nodes[skey].id
            continue
        row = svc.upsert_node(
            version_id=version.id,
            node_type="trust_boundary",
            identity=b.stable_identity,
            name=b.name,
            layer=Layer.DEPLOYMENT_ENV,
            attrs={"proposed_by": "normalizer", "assumption": True},
            evidence=(b.evidence,),
        )
        boundary_ids_by_ident[b.stable_identity] = row.id
        existing_nodes[row.stable_key] = row
        boundaries_created += 1

    containments_created = 0
    for c in plan.proposed_containments:
        b_id = boundary_ids_by_ident.get(c.boundary_identity)
        if b_id is None:
            continue
        edge = svc.upsert_edge(
            version_id=version.id,
            edge_type="contains",
            src_node_id=b_id,
            dst_node_id=c.child_node_id,
            attrs={"proposed_by": "normalizer", "assumption": True},
            evidence=(c.evidence,),
        )
        _ = edge
        containments_created += 1

    existing_assumption_fact_ids = {a.fact_id for a in model_repo.list_assumptions(version.id)}
    assumptions_created = 0
    for item in plan.assumptions:
        res = svc.upsert_fact(
            version_id=version.id,
            subject_kind=item.subject_kind,
            subject_id=item.subject_id,
            key=item.fact_key,
            value=item.value,
            source_type=SourceType.DETERMINISTIC,
            confidence=item.confidence,
            status=FactStatus.PROPOSED,
            evidence=item.evidence,
            layer=item.layer,
            extractor=item.extractor,
            extractor_version="1.0",
        )
        if res.skipped_locked:
            continue
        if res.fact.id not in existing_assumption_fact_ids:
            model_repo.create_assumption(
                version_id=version.id,
                fact_id=res.fact.id,
                reason=item.reason,
            )
            existing_assumption_fact_ids.add(res.fact.id)
            assumptions_created += 1

    existing_q_rows = session.scalars(
        select(GapQuestionORM).where(GapQuestionORM.project_id == run.project_id)
    ).all()
    existing_q_pairs = {
        (q.maps_to_fact_key, q.subject_id)
        for q in existing_q_rows
        if q.status in {"open", "answered"}
    }
    questions_created = 0
    for q in mvm.gap_questions:
        pair = (q.maps_to_fact_key, q.subject_id)
        if pair in existing_q_pairs:
            continue
        existing_q_pairs.add(pair)
        session.add(
            GapQuestionORM(
                id=uuid7(),
                tenant_id=tid,
                project_id=run.project_id,
                version_id=version.id,
                question_text=q.text,
                answer_type=q.answer_type,
                choices=list(q.choices),
                maps_to_fact_key=q.maps_to_fact_key,
                subject_kind=q.subject_kind,
                subject_id=q.subject_id,
                status="open",
            )
        )
        questions_created += 1

    svc.refresh_completeness(version_id=version.id)
    gate_items = ensure_gate_queue_in_session(
        session=session,
        version_id=version.id,
        run_id=run.id,
    )
    session.flush()
    return {
        "boundaries_proposed": boundaries_created,
        "containments_proposed": containments_created,
        "assumptions_proposed": assumptions_created,
        "mvm_passed": 1 if mvm.passed else 0,
        "mvm_missing_count": len(mvm.missing_categories),
        "questions_generated": questions_created,
        "gate_items": gate_items,
    }
