"""Confirmation Gate queue generation, resolution, bulk confirm with undo, and approval.

Also provides read/edit query helpers for Model Versions, Graph, Nodes, and Facts
(`08-API-SPEC.md` section 5).
Requirements: FR-G-1, FR-G-2, FR-G-3, FR-G-4, FR-G-5, FR-M-3.
"""

from __future__ import annotations

import datetime as dt
import secrets
import uuid
from collections.abc import Callable, Sequence
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session, sessionmaker

from tmp.core.common.config import AppSettings
from tmp.core.common.db import require_tenant_id, tenant_session
from tmp.core.common.exceptions import (
    ConflictError,
    NotFoundError,
    ServiceUnavailableError,
    ValidationError,
)
from tmp.core.common.ids import uuid7
from tmp.core.model.diff import ModelDiffReport, diff_versions_in_session
from tmp.core.model.entities import Edge, Fact, Node, ProvenanceEnvelope, ProvenanceSource
from tmp.core.model.enums import (
    ConfidenceBand,
    FactStatus,
    Layer,
    SourceType,
    confidence_band_for,
)
from tmp.core.model.keys import is_entry_point_type, normalize_node_type
from tmp.core.model.orm import (
    AuditLogORM,
    EdgeORM,
    EvidenceORM,
    FactORM,
    GateItemORM,
    ModelVersionORM,
    NodeORM,
    ProjectORM,
    RunORM,
    ThreatORM,
    ThreatTargetORM,
)
from tmp.core.model.provenance import EvidenceInput, EvidenceKind
from tmp.core.model.service import ModelService

_SENSITIVE_CLASSES = frozenset({"pii", "financial", "health", "credentials", "secrets"})
_HIGH_SECURITY_PREFIXES = ("authn.", "authz.", "session.", "secrets.", "rate_limit.")


class PlannedGateItem(BaseModel):
    """Pure priority-scored review queue candidate (FR-G-1)."""

    model_config = ConfigDict(frozen=True)

    fact_id: uuid.UUID | None = None
    node_id: uuid.UUID | None = None
    impact: float
    confidence: float
    priority: float
    reason: str
    sort_key: str


class EvidenceSnapshotDTO(BaseModel):
    kind: str
    ref: str
    range: dict[str, Any] | None = None
    input_id: uuid.UUID | None = None
    content_hash: str | None = None
    excerpt_redacted: str | None = None


class GateFactSnapshotDTO(BaseModel):
    id: uuid.UUID
    subject_kind: str
    subject_id: uuid.UUID
    key: str
    value: Any
    source_type: SourceType
    extractor: str | None
    confidence: float
    band: ConfidenceBand
    status: FactStatus
    searched: list[str] | None
    layer: Layer | None
    locked: bool


class GateNodeSnapshotDTO(BaseModel):
    id: uuid.UUID
    stable_key: str
    type: str
    name: str
    parent_node_id: uuid.UUID | None
    layer: Layer | None
    attrs: dict[str, Any] = Field(default_factory=dict)


class GateItemDTO(BaseModel):
    """Ranked Confirmation Gate queue item with side-by-side evidence (FR-G-1, FR-G-5)."""

    id: uuid.UUID
    run_id: uuid.UUID
    version_id: uuid.UUID
    fact_id: uuid.UUID | None
    node_id: uuid.UUID | None
    reason: str
    priority: float
    state: str
    resolved_by: uuid.UUID | None
    resolved_at: dt.datetime | None
    fact: GateFactSnapshotDTO | None = None
    node: GateNodeSnapshotDTO | None = None
    evidence: list[EvidenceSnapshotDTO] = Field(default_factory=list)


class GateQueueDTO(BaseModel):
    version_id: uuid.UUID
    is_confirmed: bool
    open_count: int
    total_count: int
    items: list[GateItemDTO] = Field(default_factory=list)


class BulkConfirmDTO(BaseModel):
    version_id: uuid.UUID
    confirmed_count: int = 0
    undone_count: int = 0
    undo_token: str | None = None
    expires_at: dt.datetime | None = None


class GateApproveDTO(BaseModel):
    version_id: uuid.UUID
    run_id: uuid.UUID | None = None
    is_confirmed: bool
    unconfirmed_model: bool
    skipped: bool
    dispatched_post_gate: bool = False


class ModelVersionSummaryDTO(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID
    parent_id: uuid.UUID | None
    run_id: uuid.UUID | None
    label: str | None
    is_confirmed: bool
    completeness: dict[str, Any] = Field(default_factory=dict)
    coverage_report: dict[str, Any] = Field(default_factory=dict)
    open_gate_items: int = 0
    created_at: dt.datetime


class EdgeSummaryDTO(BaseModel):
    id: uuid.UUID
    stable_key: str
    type: str
    src_node_id: uuid.UUID
    dst_node_id: uuid.UUID
    attrs: dict[str, Any] = Field(default_factory=dict)


class ModelGraphDTO(BaseModel):
    version_id: uuid.UUID
    nodes: list[GateNodeSnapshotDTO] = Field(default_factory=list)
    edges: list[EdgeSummaryDTO] = Field(default_factory=list)


class NodeDetailDTO(BaseModel):
    version_id: uuid.UUID
    node: GateNodeSnapshotDTO
    facts: list[GateFactSnapshotDTO] = Field(default_factory=list)
    evidence: list[EvidenceSnapshotDTO] = Field(default_factory=list)
    linked_threat_ids: list[uuid.UUID] = Field(default_factory=list)


def compute_gate_priority(*, impact: float, confidence: float) -> float:
    """Compute FR-G-1 priority score = impact * (1 - confidence), rounded to Numeric(6,3)."""
    clamped_impact = min(1.0, max(0.05, float(impact)))
    clamped_conf = min(1.0, max(0.0, float(confidence)))
    raw = max(0.001, clamped_impact * (1.0 - clamped_conf))
    return round(raw, 3)


def _node_is_sensitive_datastore(node: Node, node_facts: Sequence[Fact]) -> bool:
    if normalize_node_type(node.type) != "datastore":
        return False
    if node.attrs.get("sensitive") is True:
        return True
    for fact in node_facts:
        if fact.key == "data.classes" and isinstance(fact.value, list):
            lowered = {str(v).lower() for v in fact.value}
            if lowered & _SENSITIVE_CLASSES:
                return True
    return False


def _score_fact_for_gate(
    *,
    fact: Fact,
    subj_node: Node | None,
    internet_exposed_ids: set[uuid.UUID],
    sensitive_datastore_ids: set[uuid.UUID],
) -> tuple[float, str] | None:
    if fact.locked or fact.provenance.status in {FactStatus.CONFIRMED, FactStatus.REJECTED}:
        return None

    key = fact.key
    is_internet = subj_node is not None and subj_node.id in internet_exposed_ids
    is_sens_ds = subj_node is not None and subj_node.id in sensitive_datastore_ids
    is_unk = fact.provenance.status == FactStatus.UNKNOWN or (
        isinstance(fact.value, dict) and fact.value.get("unknown") is True
    )

    if key == "api.spec_mismatch":
        return 1.0, "Cross-source code vs specification disagreement"
    if key.startswith(_HIGH_SECURITY_PREFIXES):
        impact = 0.95 if is_internet else 0.85
        prefix_reason = (
            f"Unconfirmed security fact '{key}' on internet-facing subject"
            if is_internet
            else f"Review security fact '{key}'"
        )
        return impact, prefix_reason
    if is_sens_ds and key in {"data.classes", "data.encrypted_at_rest", "ops.backup.tested"}:
        return 0.95, f"Sensitive datastore fact '{key}' requires review"
    if key in {
        "input.reaches_sink",
        "transport.encrypted",
        "deploy.exposure",
        "deploy.runs_as_root",
    }:
        return 0.85 if is_internet else 0.80, f"Verify {key}"
    if is_unk or float(fact.provenance.confidence) < 0.7:
        return 0.75, f"Low-confidence or unknown fact '{key}'"
    return 0.50, f"Confirm extracted fact '{key}'"


def plan_gate_candidates(
    *,
    nodes: Sequence[Node],
    edges: Sequence[Edge],
    facts: Sequence[Fact],
) -> list[PlannedGateItem]:
    """Build ranked review queue candidates covering FR-G-1 categories."""
    node_map: dict[uuid.UUID, Node] = {n.id: n for n in nodes}
    facts_by_node: dict[uuid.UUID, list[Fact]] = {}
    for fact in facts:
        if fact.subject_kind == "node":
            facts_by_node.setdefault(fact.subject_id, []).append(fact)

    internet_tb_ids = {n.id for n in nodes if n.stable_key == "trust_boundary:internet"}
    internet_exposed_ids: set[uuid.UUID] = set()
    for edge in edges:
        if edge.src_node_id in internet_tb_ids:
            internet_exposed_ids.add(edge.dst_node_id)
    for node in nodes:
        if any(
            f.key == "deploy.exposure" and f.value == "internet"
            for f in facts_by_node.get(node.id, ())
        ):
            internet_exposed_ids.add(node.id)

    sensitive_ds_ids = {
        n.id for n in nodes if _node_is_sensitive_datastore(n, facts_by_node.get(n.id, ()))
    }

    planned: list[PlannedGateItem] = []
    # Nodes that already have any fact assertions (including confirmed/locked) must not
    # fall back to generic node-level gate items once their facts are resolved.
    covered_nodes: set[uuid.UUID] = set(facts_by_node.keys())

    for fact in facts:
        subj_node = node_map.get(fact.subject_id) if fact.subject_kind == "node" else None
        scored = _score_fact_for_gate(
            fact=fact,
            subj_node=subj_node,
            internet_exposed_ids=internet_exposed_ids,
            sensitive_datastore_ids=sensitive_ds_ids,
        )
        if scored is None:
            continue
        impact, reason = scored
        conf = float(fact.provenance.confidence)
        prio = compute_gate_priority(impact=impact, confidence=conf)
        subj_label = subj_node.stable_key if subj_node is not None else str(fact.subject_id)
        planned.append(
            PlannedGateItem(
                fact_id=fact.id,
                node_id=subj_node.id if subj_node is not None else None,
                impact=impact,
                confidence=conf,
                priority=prio,
                reason=reason,
                sort_key=f"0:{fact.key}:{subj_label}",
            )
        )

    # Ensure trust boundaries and internet-facing entry points appear even if without open facts
    for node in nodes:
        norm_type = normalize_node_type(node.type)
        if norm_type == "trust_boundary" and node.id not in covered_nodes:
            impact = 0.80
            conf = 0.70
            planned.append(
                PlannedGateItem(
                    fact_id=None,
                    node_id=node.id,
                    impact=impact,
                    confidence=conf,
                    priority=compute_gate_priority(impact=impact, confidence=conf),
                    reason=f"Confirm trust boundary '{node.name}'",
                    sort_key=f"1:trust_boundary:{node.stable_key}",
                )
            )
        elif (
            is_entry_point_type(norm_type)
            and node.id in internet_exposed_ids
            and node.id not in covered_nodes
        ):
            impact = 0.90
            conf = 0.70
            planned.append(
                PlannedGateItem(
                    fact_id=None,
                    node_id=node.id,
                    impact=impact,
                    confidence=conf,
                    priority=compute_gate_priority(impact=impact, confidence=conf),
                    reason=f"Confirm internet-facing entry point '{node.name}'",
                    sort_key=f"1:entry_point:{node.stable_key}",
                )
            )

    planned.sort(key=lambda item: (-item.priority, -item.impact, item.sort_key))
    return planned


def _to_ev_dto(row: EvidenceORM) -> EvidenceSnapshotDTO:
    return EvidenceSnapshotDTO(
        kind=row.kind,
        ref=row.ref,
        range=row.range,
        input_id=row.input_id,
        content_hash=row.content_hash,
        excerpt_redacted=row.excerpt_redacted,
    )


def _to_fact_dto(row: FactORM) -> GateFactSnapshotDTO:
    return GateFactSnapshotDTO(
        id=row.id,
        subject_kind=row.subject_kind,
        subject_id=row.subject_id,
        key=row.key,
        value=row.value,
        source_type=row.source_type,
        extractor=row.extractor,
        confidence=float(row.confidence),
        band=row.band,
        status=row.status,
        searched=list(row.searched) if row.searched is not None else None,
        layer=row.layer,
        locked=row.locked,
    )


def _to_node_dto(row: NodeORM) -> GateNodeSnapshotDTO:
    return GateNodeSnapshotDTO(
        id=row.id,
        stable_key=row.stable_key,
        type=row.type,
        name=row.name,
        parent_node_id=row.parent_node_id,
        layer=row.layer,
        attrs=dict(row.attrs),
    )


def ensure_gate_queue_in_session(
    *,
    session: Session,
    version_id: uuid.UUID,
    run_id: uuid.UUID | None = None,
) -> int:
    """Idempotently populate ranked GateItemORM rows for unconfirmed items in version_id."""
    tid = require_tenant_id(session)
    version = session.scalar(select(ModelVersionORM).where(ModelVersionORM.id == version_id))
    if version is None:
        raise NotFoundError(f"Model version {version_id} was not found")

    effective_run_id = run_id or version.run_id or version.id
    node_orms = list(session.scalars(select(NodeORM).where(NodeORM.version_id == version_id)).all())
    edge_orms = list(session.scalars(select(EdgeORM).where(EdgeORM.version_id == version_id)).all())
    fact_orms = list(session.scalars(select(FactORM).where(FactORM.version_id == version_id)).all())
    existing_items = list(
        session.scalars(select(GateItemORM).where(GateItemORM.version_id == version_id)).all()
    )

    fact_by_id = {f.id: f for f in fact_orms}
    existing_keys: set[tuple[str, uuid.UUID | None]] = set()
    existing_node_subjects: set[uuid.UUID] = set()
    for item in existing_items:
        if item.node_id is not None:
            existing_node_subjects.add(item.node_id)
        if item.fact_id is not None:
            existing_keys.add(("fact", item.fact_id))
            linked_fact = fact_by_id.get(item.fact_id)
            if linked_fact is not None and linked_fact.subject_kind == "node":
                existing_node_subjects.add(linked_fact.subject_id)
        elif item.node_id is not None:
            existing_keys.add(("node", item.node_id))

    fact_ids = [f.id for f in fact_orms]
    ev_by_fact: dict[uuid.UUID, list[EvidenceInput]] = {}
    if fact_ids:
        for ev_row in session.scalars(
            select(EvidenceORM).where(
                EvidenceORM.owner_kind == "fact",
                EvidenceORM.owner_id.in_(fact_ids),
            )
        ).all():
            kind_lit: EvidenceKind = ev_row.kind  # type: ignore[assignment]
            ev_by_fact.setdefault(ev_row.owner_id, []).append(
                EvidenceInput(
                    kind=kind_lit,
                    ref=ev_row.ref,
                    range=ev_row.range,
                    input_id=ev_row.input_id,
                    content_hash=ev_row.content_hash,
                    excerpt_redacted=ev_row.excerpt_redacted,
                )
            )

    domain_nodes = [
        Node(
            id=n.id,
            version_id=n.version_id,
            stable_key=n.stable_key,
            type=n.type,
            name=n.name,
            parent_node_id=n.parent_node_id,
            attrs=dict(n.attrs),
            content_hash=n.content_hash,
            layer=n.layer,
        )
        for n in node_orms
    ]
    domain_edges = [
        Edge(
            id=e.id,
            version_id=e.version_id,
            stable_key=e.stable_key,
            type=e.type,
            src_node_id=e.src_node_id,
            dst_node_id=e.dst_node_id,
            attrs=dict(e.attrs),
            content_hash=e.content_hash,
        )
        for e in edge_orms
    ]
    domain_facts = [
        Fact(
            id=f.id,
            version_id=f.version_id,
            subject_kind=f.subject_kind,  # type: ignore[arg-type]
            subject_id=f.subject_id,
            key=f.key,
            value=f.value,
            layer=f.layer,
            locked=f.locked,
            provenance=ProvenanceEnvelope(
                source=ProvenanceSource(
                    type=f.source_type,
                    extractor=f.extractor,
                    extractor_version=f.extractor_version,
                ),
                evidence=ev_by_fact.get(f.id, []),
                confidence=float(f.confidence),
                status=f.status,
                searched=f.searched,
                first_seen_version=f.first_seen_version,
                last_seen_version=f.last_seen_version,
            ),
        )
        for f in fact_orms
    ]

    candidates = plan_gate_candidates(
        nodes=domain_nodes,
        edges=domain_edges,
        facts=domain_facts,
    )

    created = 0
    for cand in candidates:
        cand_key = ("fact", cand.fact_id) if cand.fact_id is not None else ("node", cand.node_id)
        if cand_key in existing_keys:
            continue
        if (
            cand.fact_id is None
            and cand.node_id is not None
            and cand.node_id in existing_node_subjects
        ):
            continue
        existing_keys.add(cand_key)
        session.add(
            GateItemORM(
                id=uuid7(),
                tenant_id=tid,
                run_id=effective_run_id,
                version_id=version_id,
                fact_id=cand.fact_id,
                node_id=cand.node_id,
                reason=cand.reason,
                priority=cand.priority,
                state="open",
            )
        )
        created += 1

    if created:
        session.flush()
    return created


class GateService:
    """Transactional Confirmation Gate and model inspection service (`08-API-SPEC.md` §5)."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session] | None,
        settings: AppSettings,
        dispatcher: Any | None = None,
        dispatcher_provider: Callable[[], Any | None] | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._settings = settings
        self._dispatcher = dispatcher
        self._dispatcher_provider = dispatcher_provider

    def set_dispatcher(self, dispatcher: Any | None) -> None:
        self._dispatcher = dispatcher

    def _resolve_dispatcher(self) -> Any | None:
        if self._dispatcher is not None:
            return self._dispatcher
        if self._dispatcher_provider is not None:
            return self._dispatcher_provider()
        return None

    def _require_factory(self) -> sessionmaker[Session]:
        if self._session_factory is None:
            raise ServiceUnavailableError("Database is not configured")
        return self._session_factory

    @property
    def session_factory(self) -> sessionmaker[Session] | None:
        """Expose configured session factory for read-only verification extensions."""
        return self._session_factory

    def _build_gate_item_dto(
        self,
        *,
        session: Session,
        item: GateItemORM,
        fact_map: dict[uuid.UUID, FactORM],
        node_map: dict[uuid.UUID, NodeORM],
        ev_by_owner: dict[tuple[str, uuid.UUID], list[EvidenceSnapshotDTO]],
    ) -> GateItemDTO:
        _ = session
        fact_orm = fact_map.get(item.fact_id) if item.fact_id is not None else None
        node_id = item.node_id
        if node_id is None and fact_orm is not None and fact_orm.subject_kind == "node":
            node_id = fact_orm.subject_id
        node_orm = node_map.get(node_id) if node_id is not None else None

        ev_list: list[EvidenceSnapshotDTO] = []
        if fact_orm is not None:
            ev_list.extend(ev_by_owner.get(("fact", fact_orm.id), ()))
        if node_orm is not None and not ev_list:
            ev_list.extend(ev_by_owner.get(("node", node_orm.id), ()))

        return GateItemDTO(
            id=item.id,
            run_id=item.run_id,
            version_id=item.version_id,
            fact_id=item.fact_id,
            node_id=node_id,
            reason=item.reason,
            priority=float(item.priority),
            state=item.state,
            resolved_by=item.resolved_by,
            resolved_at=item.resolved_at,
            fact=_to_fact_dto(fact_orm) if fact_orm is not None else None,
            node=_to_node_dto(node_orm) if node_orm is not None else None,
            evidence=ev_list,
        )

    def _load_gate_item_dto(self, session: Session, item: GateItemORM) -> GateItemDTO:
        fact_map: dict[uuid.UUID, FactORM] = {}
        node_map: dict[uuid.UUID, NodeORM] = {}
        ev_by_owner: dict[tuple[str, uuid.UUID], list[EvidenceSnapshotDTO]] = {}

        if item.fact_id is not None:
            f_orm = session.scalar(select(FactORM).where(FactORM.id == item.fact_id))
            if f_orm is not None:
                fact_map[f_orm.id] = f_orm
                for ev in session.scalars(
                    select(EvidenceORM).where(
                        EvidenceORM.owner_kind == "fact",
                        EvidenceORM.owner_id == f_orm.id,
                    )
                ).all():
                    ev_by_owner.setdefault(("fact", f_orm.id), []).append(_to_ev_dto(ev))
                if item.node_id is None and f_orm.subject_kind == "node":
                    n_from_f = session.scalar(select(NodeORM).where(NodeORM.id == f_orm.subject_id))
                    if n_from_f is not None:
                        node_map[n_from_f.id] = n_from_f

        if item.node_id is not None:
            n_orm = session.scalar(select(NodeORM).where(NodeORM.id == item.node_id))
            if n_orm is not None:
                node_map[n_orm.id] = n_orm
                for ev in session.scalars(
                    select(EvidenceORM).where(
                        EvidenceORM.owner_kind == "node",
                        EvidenceORM.owner_id == n_orm.id,
                    )
                ).all():
                    ev_by_owner.setdefault(("node", n_orm.id), []).append(_to_ev_dto(ev))

        return self._build_gate_item_dto(
            session=session,
            item=item,
            fact_map=fact_map,
            node_map=node_map,
            ev_by_owner=ev_by_owner,
        )

    def get_gate_queue(self, *, tenant_id: uuid.UUID, version_id: uuid.UUID) -> GateQueueDTO:
        """Return ranked review queue with side-by-side evidence (FR-G-1, FR-G-5)."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            version = session.scalar(
                select(ModelVersionORM).where(ModelVersionORM.id == version_id)
            )
            if version is None:
                raise NotFoundError(f"Model version {version_id} was not found")

            if not version.is_confirmed:
                ensure_gate_queue_in_session(session=session, version_id=version_id)
                session.commit()

            gate_rows = list(
                session.scalars(
                    select(GateItemORM)
                    .where(GateItemORM.version_id == version_id)
                    .order_by(GateItemORM.priority.desc(), GateItemORM.id.asc())
                ).all()
            )
            fact_rows = list(
                session.scalars(select(FactORM).where(FactORM.version_id == version_id)).all()
            )
            node_rows = list(
                session.scalars(select(NodeORM).where(NodeORM.version_id == version_id)).all()
            )
            fact_map = {f.id: f for f in fact_rows}
            node_map = {n.id: n for n in node_rows}

            ev_by_owner: dict[tuple[str, uuid.UUID], list[EvidenceSnapshotDTO]] = {}
            all_owner_ids = [*fact_map.keys(), *node_map.keys()]
            if all_owner_ids:
                for ev in session.scalars(
                    select(EvidenceORM).where(
                        EvidenceORM.owner_kind.in_(["fact", "node"]),
                        EvidenceORM.owner_id.in_(all_owner_ids),
                    )
                ).all():
                    ev_by_owner.setdefault((ev.owner_kind, ev.owner_id), []).append(_to_ev_dto(ev))

            items = [
                self._build_gate_item_dto(
                    session=session,
                    item=row,
                    fact_map=fact_map,
                    node_map=node_map,
                    ev_by_owner=ev_by_owner,
                )
                for row in gate_rows
            ]
            open_count = sum(1 for row in gate_rows if row.state == "open")
            return GateQueueDTO(
                version_id=version.id,
                is_confirmed=version.is_confirmed,
                open_count=open_count,
                total_count=len(items),
                items=items,
            )

    def resolve_gate_item(
        self,
        *,
        tenant_id: uuid.UUID,
        gate_item_id: uuid.UUID,
        action: str,
        actor_user_id: uuid.UUID,
        value: Any = None,
        note: str | None = None,
    ) -> GateItemDTO:
        """Resolve one gate item and lock human-sourced fact outputs (FR-G-2)."""
        state_map = {
            "confirm": "confirmed",
            "edit": "edited",
            "reject": "rejected",
            "unknown": "unknown",
        }
        if action not in state_map:
            raise ValidationError(f"Unsupported gate resolve action '{action}'")
        if action == "edit" and value is None:
            raise ValidationError("Edited fact value is required for 'edit' action")

        with tenant_session(self._require_factory(), tenant_id) as session:
            item = session.scalar(
                select(GateItemORM).where(GateItemORM.id == gate_item_id).with_for_update()
            )
            if item is None:
                raise NotFoundError(f"Gate item {gate_item_id} was not found")

            version = session.scalar(
                select(ModelVersionORM).where(ModelVersionORM.id == item.version_id)
            )
            if version is None:
                raise NotFoundError(f"Model version {item.version_id} was not found")
            if version.is_confirmed:
                raise ConflictError(
                    f"Model version {version.id} is already confirmed and immutable"
                )

            if item.fact_id is not None:
                fact = session.scalar(
                    select(FactORM).where(FactORM.id == item.fact_id).with_for_update()
                )
                if fact is None:
                    raise NotFoundError(f"Fact {item.fact_id} was not found")

                session.add(
                    EvidenceORM(
                        id=uuid7(),
                        tenant_id=tenant_id,
                        owner_kind="fact",
                        owner_id=fact.id,
                        kind="answer",
                        ref=f"gate_item:{item.id}",
                        excerpt_redacted=note[:600] if note else None,
                    )
                )

                if action == "confirm":
                    if fact.value == {"unknown": True}:
                        fact.status = FactStatus.UNKNOWN
                        if not fact.searched:
                            fact.searched = [f"gate_review:{item.id}"]
                    else:
                        fact.status = FactStatus.CONFIRMED
                        if fact.value is False and not fact.searched:
                            fact.searched = [f"gate_review:{item.id}"]
                elif action == "edit":
                    fact.value = value
                    if value == {"unknown": True}:
                        fact.status = FactStatus.UNKNOWN
                        if not fact.searched:
                            fact.searched = [f"gate_review:{item.id}"]
                    else:
                        fact.status = FactStatus.CONFIRMED
                        if value is False and not fact.searched:
                            fact.searched = [f"gate_review:{item.id}"]
                elif action == "reject":
                    fact.status = FactStatus.REJECTED
                elif action == "unknown":
                    fact.value = {"unknown": True}
                    fact.status = FactStatus.UNKNOWN
                    if not fact.searched:
                        fact.searched = [f"gate_review:{item.id}"]

                fact.source_type = SourceType.HUMAN
                fact.confidence = 1.0
                fact.band = confidence_band_for(1.0)
                fact.locked = True

            item.state = state_map[action]
            item.resolved_by = actor_user_id
            item.resolved_at = dt.datetime.now(dt.UTC)
            session.flush()
            ModelService(session).refresh_completeness(version_id=version.id)
            dto = self._load_gate_item_dto(session, item)
            session.commit()
            return dto

    def bulk_confirm(
        self,
        *,
        tenant_id: uuid.UUID,
        version_id: uuid.UUID,
        min_confidence: float,
        actor_user_id: uuid.UUID,
    ) -> BulkConfirmDTO:
        """Bulk confirm open proposed gate items >= min_confidence with undo token (FR-G-4)."""
        if not 0.0 <= min_confidence <= 1.0:
            raise ValidationError("min_confidence must be between 0.0 and 1.0")

        now = dt.datetime.now(dt.UTC)
        expires_at = now + dt.timedelta(
            seconds=max(60, self._settings.model.gate_undo_window_seconds)
        )
        undo_token = secrets.token_urlsafe(24)

        with tenant_session(self._require_factory(), tenant_id) as session:
            version = session.scalar(
                select(ModelVersionORM).where(ModelVersionORM.id == version_id).with_for_update()
            )
            if version is None:
                raise NotFoundError(f"Model version {version_id} was not found")
            if version.is_confirmed:
                raise ConflictError(
                    f"Model version {version.id} is already confirmed and immutable"
                )

            rows = list(
                session.execute(
                    select(GateItemORM, FactORM)
                    .join(FactORM, GateItemORM.fact_id == FactORM.id)
                    .where(
                        GateItemORM.version_id == version_id,
                        GateItemORM.state == "open",
                        FactORM.locked.is_(False),
                        FactORM.status == FactStatus.PROPOSED,
                    )
                    .with_for_update()
                ).all()
            )

            snapshot_items: list[dict[str, Any]] = []
            for item, fact in rows:
                if float(fact.confidence) < min_confidence:
                    continue
                if fact.value == {"unknown": True}:
                    continue

                ev_id = uuid7()
                snapshot_items.append(
                    {
                        "gate_item_id": str(item.id),
                        "prev_state": item.state,
                        "fact_id": str(fact.id),
                        "prev_source_type": fact.source_type.value,
                        "prev_status": fact.status.value,
                        "prev_confidence": float(fact.confidence),
                        "prev_locked": bool(fact.locked),
                        "prev_searched": fact.searched,
                        "added_evidence_id": str(ev_id),
                    }
                )
                session.add(
                    EvidenceORM(
                        id=ev_id,
                        tenant_id=tenant_id,
                        owner_kind="fact",
                        owner_id=fact.id,
                        kind="answer",
                        ref=f"gate_bulk:{undo_token}",
                    )
                )
                fact.source_type = SourceType.HUMAN
                fact.status = FactStatus.CONFIRMED
                fact.confidence = 1.0
                fact.band = confidence_band_for(1.0)
                fact.locked = True
                if fact.value is False and not fact.searched:
                    fact.searched = [f"gate_bulk:{undo_token}"]
                item.state = "confirmed"
                item.resolved_by = actor_user_id
                item.resolved_at = now

            if snapshot_items:
                session.add(
                    AuditLogORM(
                        tenant_id=tenant_id,
                        actor=actor_user_id,
                        action="gate.bulk_confirm_snapshot",
                        target_kind="model_version",
                        target_id=version_id,
                        summary={
                            "undo_token": undo_token,
                            "expires_at": expires_at.isoformat(),
                            "items": snapshot_items,
                        },
                    )
                )
                session.flush()
                ModelService(session).refresh_completeness(version_id=version_id)

            session.commit()
            return BulkConfirmDTO(
                version_id=version_id,
                confirmed_count=len(snapshot_items),
                undo_token=undo_token if snapshot_items else None,
                expires_at=expires_at if snapshot_items else None,
            )

    def undo_bulk_confirm(
        self,
        *,
        tenant_id: uuid.UUID,
        version_id: uuid.UUID,
        undo_token: str,
        actor_user_id: uuid.UUID,
    ) -> BulkConfirmDTO:
        """Revert a previous bulk-confirm batch within the configured undo window (FR-G-4)."""
        token = undo_token.strip()
        if not token:
            raise ValidationError("undo_token must not be empty")

        with tenant_session(self._require_factory(), tenant_id) as session:
            version = session.scalar(
                select(ModelVersionORM).where(ModelVersionORM.id == version_id).with_for_update()
            )
            if version is None:
                raise NotFoundError(f"Model version {version_id} was not found")
            if version.is_confirmed:
                raise ConflictError(
                    f"Model version {version.id} is already confirmed and immutable"
                )

            snapshots = list(
                session.scalars(
                    select(AuditLogORM)
                    .where(
                        AuditLogORM.tenant_id == tenant_id,
                        AuditLogORM.action == "gate.bulk_confirm_snapshot",
                        AuditLogORM.target_id == version_id,
                    )
                    .order_by(AuditLogORM.id.desc())
                ).all()
            )
            match_row = next(
                (
                    row
                    for row in snapshots
                    if isinstance(row.summary, dict) and row.summary.get("undo_token") == token
                ),
                None,
            )
            if match_row is None or not isinstance(match_row.summary, dict):
                raise NotFoundError("Bulk confirm undo token was not found")

            undone_rows = list(
                session.scalars(
                    select(AuditLogORM).where(
                        AuditLogORM.tenant_id == tenant_id,
                        AuditLogORM.action == "gate.bulk_confirm_undone",
                        AuditLogORM.target_id == version_id,
                    )
                ).all()
            )
            if any(
                isinstance(r.summary, dict) and r.summary.get("undo_token") == token
                for r in undone_rows
            ):
                raise ConflictError("Bulk confirm undo token has already been used")

            expires_raw = str(match_row.summary.get("expires_at", ""))
            if expires_raw:
                expires_dt = dt.datetime.fromisoformat(expires_raw)
                if dt.datetime.now(dt.UTC) > expires_dt:
                    raise ConflictError("Bulk confirm undo window has expired")

            items_snap = list(match_row.summary.get("items") or ())
            restored = 0
            for entry in items_snap:
                if not isinstance(entry, dict):
                    continue
                g_id = uuid.UUID(str(entry["gate_item_id"]))
                f_id = uuid.UUID(str(entry["fact_id"]))
                ev_id = uuid.UUID(str(entry["added_evidence_id"]))

                gate_row = session.scalar(
                    select(GateItemORM).where(GateItemORM.id == g_id).with_for_update()
                )
                fact_row = session.scalar(
                    select(FactORM).where(FactORM.id == f_id).with_for_update()
                )
                if gate_row is not None:
                    gate_row.state = str(entry["prev_state"])
                    gate_row.resolved_by = None
                    gate_row.resolved_at = None
                if fact_row is not None:
                    fact_row.source_type = SourceType(str(entry["prev_source_type"]))
                    fact_row.status = FactStatus(str(entry["prev_status"]))
                    prev_conf = float(entry["prev_confidence"])
                    fact_row.confidence = prev_conf
                    fact_row.band = confidence_band_for(prev_conf)
                    fact_row.locked = bool(entry["prev_locked"])
                    fact_row.searched = entry.get("prev_searched")
                session.execute(delete(EvidenceORM).where(EvidenceORM.id == ev_id))
                restored += 1

            session.add(
                AuditLogORM(
                    tenant_id=tenant_id,
                    actor=actor_user_id,
                    action="gate.bulk_confirm_undone",
                    target_kind="model_version",
                    target_id=version_id,
                    summary={"undo_token": token, "undone_count": restored},
                )
            )
            session.flush()
            ModelService(session).refresh_completeness(version_id=version_id)
            session.commit()
            return BulkConfirmDTO(
                version_id=version_id,
                undone_count=restored,
                undo_token=token,
            )

    def approve_gate(
        self,
        *,
        tenant_id: uuid.UUID,
        version_id: uuid.UUID,
        skip: bool,
        actor_user_id: uuid.UUID,
    ) -> GateApproveDTO:
        """Approve confirmed model or skip gate (propagating unconfirmed_model label) (FR-G-3)."""
        run_to_dispatch: uuid.UUID | None = None
        now_iso = dt.datetime.now(dt.UTC).isoformat()

        with tenant_session(self._require_factory(), tenant_id) as session:
            version = session.scalar(
                select(ModelVersionORM).where(ModelVersionORM.id == version_id).with_for_update()
            )
            if version is None:
                raise NotFoundError(f"Model version {version_id} was not found")

            if not skip:
                if not version.is_confirmed:
                    ensure_gate_queue_in_session(session=session, version_id=version_id)
                open_items = list(
                    session.scalars(
                        select(GateItemORM).where(
                            GateItemORM.version_id == version_id,
                            GateItemORM.state == "open",
                        )
                    ).all()
                )
                if open_items:
                    raise ConflictError(
                        f"Cannot approve model while {len(open_items)} gate item(s) remain open; "
                        "resolve all items or pass skip=true"
                    )
                if not version.is_confirmed:
                    ModelService(session).refresh_completeness(version_id=version_id)
                    version.is_confirmed = True
            else:
                # Skipping marks all threats and downstream run config as unconfirmed_model
                session.execute(
                    update(ThreatORM)
                    .where(ThreatORM.version_id == version_id)
                    .values(unconfirmed_model=True)
                )

            if version.run_id is not None:
                run = session.scalar(
                    select(RunORM).where(RunORM.id == version.run_id).with_for_update()
                )
                if run is not None:
                    cfg = dict(run.config)
                    cfg["unconfirmed_model"] = bool(skip)
                    cfg["gate"] = {
                        "decision": "skipped" if skip else "approved",
                        "skipped": bool(skip),
                        "unconfirmed_model": bool(skip),
                        "actor": str(actor_user_id),
                        "decided_at": now_iso,
                    }
                    run.config = cfg
                    if run.status.value == "awaiting_gate":
                        run_to_dispatch = run.id

            active_dispatcher = self._resolve_dispatcher()
            session.flush()
            result = GateApproveDTO(
                version_id=version.id,
                run_id=version.run_id,
                is_confirmed=version.is_confirmed,
                unconfirmed_model=bool(skip),
                skipped=bool(skip),
                dispatched_post_gate=run_to_dispatch is not None and active_dispatcher is not None,
            )
            session.commit()

        if run_to_dispatch is not None and active_dispatcher is not None:
            active_dispatcher.enqueue_run(
                tenant_id=tenant_id,
                run_id=run_to_dispatch,
                post_gate=True,
            )

        return result

    def list_project_versions(
        self, *, tenant_id: uuid.UUID, project_id: uuid.UUID
    ) -> list[ModelVersionSummaryDTO]:
        """List model versions belonging to a project, newest first."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            proj = session.scalar(select(ProjectORM).where(ProjectORM.id == project_id))
            if proj is None:
                raise NotFoundError(f"Project {project_id} was not found")
            versions = list(
                session.scalars(
                    select(ModelVersionORM)
                    .where(ModelVersionORM.project_id == project_id)
                    .order_by(ModelVersionORM.created_at.desc())
                ).all()
            )
            return [self._to_version_summary(session, v) for v in versions]

    def get_version_summary(
        self, *, tenant_id: uuid.UUID, version_id: uuid.UUID
    ) -> ModelVersionSummaryDTO:
        """Return version metadata, completeness, coverage, and open gate item count."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            version = session.scalar(
                select(ModelVersionORM).where(ModelVersionORM.id == version_id)
            )
            if version is None:
                raise NotFoundError(f"Model version {version_id} was not found")
            return self._to_version_summary(session, version)

    def _to_version_summary(
        self, session: Session, version: ModelVersionORM
    ) -> ModelVersionSummaryDTO:
        open_items = list(
            session.scalars(
                select(GateItemORM.id).where(
                    GateItemORM.version_id == version.id,
                    GateItemORM.state == "open",
                )
            ).all()
        )
        return ModelVersionSummaryDTO(
            id=version.id,
            project_id=version.project_id,
            parent_id=version.parent_id,
            run_id=version.run_id,
            label=version.label,
            is_confirmed=version.is_confirmed,
            completeness=dict(version.completeness),
            coverage_report=dict(version.coverage_report),
            open_gate_items=len(open_items),
            created_at=version.created_at,
        )

    def get_version_graph(
        self,
        *,
        tenant_id: uuid.UUID,
        version_id: uuid.UUID,
        layer: Layer | None = None,
        min_confidence: float | None = None,
        include_unconfirmed: bool = True,
    ) -> ModelGraphDTO:
        """Return filtered canonical graph nodes and connecting edges for a model version."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            version = session.scalar(
                select(ModelVersionORM).where(ModelVersionORM.id == version_id)
            )
            if version is None:
                raise NotFoundError(f"Model version {version_id} was not found")

            node_rows = list(
                session.scalars(select(NodeORM).where(NodeORM.version_id == version_id)).all()
            )
            edge_rows = list(
                session.scalars(select(EdgeORM).where(EdgeORM.version_id == version_id)).all()
            )
            fact_rows = list(
                session.scalars(select(FactORM).where(FactORM.version_id == version_id)).all()
            )

            facts_by_node: dict[uuid.UUID, list[FactORM]] = {}
            for f in fact_rows:
                if f.subject_kind == "node":
                    facts_by_node.setdefault(f.subject_id, []).append(f)

            filtered_nodes: list[NodeORM] = []
            for node in node_rows:
                if layer is not None and node.layer != layer:
                    continue
                node_facts = facts_by_node.get(node.id, [])
                if not include_unconfirmed and node_facts:
                    if not any(f.status == FactStatus.CONFIRMED for f in node_facts):
                        continue
                if min_confidence is not None and node_facts:
                    if max(float(f.confidence) for f in node_facts) < min_confidence:
                        continue
                filtered_nodes.append(node)

            keep_ids = {n.id for n in filtered_nodes}
            filtered_edges = [
                EdgeSummaryDTO(
                    id=e.id,
                    stable_key=e.stable_key,
                    type=e.type,
                    src_node_id=e.src_node_id,
                    dst_node_id=e.dst_node_id,
                    attrs=dict(e.attrs),
                )
                for e in edge_rows
                if e.src_node_id in keep_ids and e.dst_node_id in keep_ids
            ]
            return ModelGraphDTO(
                version_id=version.id,
                nodes=[_to_node_dto(n) for n in filtered_nodes],
                edges=filtered_edges,
            )

    def get_node_detail(
        self,
        *,
        tenant_id: uuid.UUID,
        version_id: uuid.UUID,
        node_id: uuid.UUID,
    ) -> NodeDetailDTO:
        """Return single node details, facts, evidence, and linked threat IDs."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            node = session.scalar(
                select(NodeORM).where(
                    NodeORM.version_id == version_id,
                    NodeORM.id == node_id,
                )
            )
            if node is None:
                raise NotFoundError(f"Node {node_id} not found in version {version_id}")

            fact_rows = list(
                session.scalars(
                    select(FactORM).where(
                        FactORM.version_id == version_id,
                        FactORM.subject_kind == "node",
                        FactORM.subject_id == node_id,
                    )
                ).all()
            )
            owner_ids = [node.id, *(f.id for f in fact_rows)]
            ev_rows = list(
                session.scalars(
                    select(EvidenceORM).where(
                        EvidenceORM.owner_kind.in_(["node", "fact"]),
                        EvidenceORM.owner_id.in_(owner_ids),
                    )
                ).all()
            )
            threat_ids = list(
                session.scalars(
                    select(ThreatTargetORM.threat_id).where(
                        ThreatTargetORM.target_kind == "node",
                        ThreatTargetORM.target_id == node_id,
                    )
                ).all()
            )
            return NodeDetailDTO(
                version_id=version_id,
                node=_to_node_dto(node),
                facts=[_to_fact_dto(f) for f in fact_rows],
                evidence=[_to_ev_dto(e) for e in ev_rows],
                linked_threat_ids=threat_ids,
            )

    def list_version_facts(
        self,
        *,
        tenant_id: uuid.UUID,
        version_id: uuid.UUID,
        key: str | None = None,
        status: FactStatus | None = None,
        source_type: SourceType | None = None,
        subject_id: uuid.UUID | None = None,
    ) -> list[GateFactSnapshotDTO]:
        """List filtered facts on a model version."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            version = session.scalar(
                select(ModelVersionORM).where(ModelVersionORM.id == version_id)
            )
            if version is None:
                raise NotFoundError(f"Model version {version_id} was not found")

            stmt = select(FactORM).where(FactORM.version_id == version_id)
            if key is not None:
                stmt = stmt.where(FactORM.key == key)
            if status is not None:
                stmt = stmt.where(FactORM.status == status)
            if source_type is not None:
                stmt = stmt.where(FactORM.source_type == source_type)
            if subject_id is not None:
                stmt = stmt.where(FactORM.subject_id == subject_id)

            rows = list(session.scalars(stmt.order_by(FactORM.created_at.asc())).all())
            return [_to_fact_dto(f) for f in rows]

    def patch_fact(
        self,
        *,
        tenant_id: uuid.UUID,
        fact_id: uuid.UUID,
        value: Any,
        note: str | None = None,
    ) -> GateFactSnapshotDTO:
        """Edit a fact value directly, promoting it to human-sourced, confirmed, and locked."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            fact = session.scalar(select(FactORM).where(FactORM.id == fact_id).with_for_update())
            if fact is None:
                raise NotFoundError(f"Fact {fact_id} was not found")

            version = session.scalar(
                select(ModelVersionORM).where(ModelVersionORM.id == fact.version_id)
            )
            if version is None:
                raise NotFoundError(f"Model version {fact.version_id} was not found")
            if version.is_confirmed:
                raise ConflictError(
                    f"Model version {version.id} is already confirmed and immutable"
                )

            session.add(
                EvidenceORM(
                    id=uuid7(),
                    tenant_id=tenant_id,
                    owner_kind="fact",
                    owner_id=fact.id,
                    kind="answer",
                    ref=f"fact_edit:{fact.id}",
                    excerpt_redacted=note[:600] if note else None,
                )
            )
            fact.value = value
            fact.source_type = SourceType.HUMAN
            fact.confidence = 1.0
            fact.band = confidence_band_for(1.0)
            fact.locked = True
            if value == {"unknown": True}:
                fact.status = FactStatus.UNKNOWN
                if not fact.searched:
                    fact.searched = [f"fact_edit:{fact.id}"]
            else:
                fact.status = FactStatus.CONFIRMED
                if value is False and not fact.searched:
                    fact.searched = [f"fact_edit:{fact.id}"]

            session.flush()
            ModelService(session).refresh_completeness(version_id=version.id)
            dto = _to_fact_dto(fact)
            session.commit()
            return dto

    def resolve_baseline_version_id(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
        explicit_baseline_id: uuid.UUID | None = None,
    ) -> uuid.UUID | None:
        """Validate explicit baseline version or pick latest confirmed/run version on project."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            if explicit_baseline_id is not None:
                ver = session.scalar(
                    select(ModelVersionORM).where(ModelVersionORM.id == explicit_baseline_id)
                )
                if ver is None:
                    raise NotFoundError(f"Baseline version {explicit_baseline_id} was not found")
                if ver.project_id != project_id:
                    raise ValidationError("Baseline version does not belong to the target project")
                return ver.id

            latest = session.scalar(
                select(ModelVersionORM.id)
                .where(
                    ModelVersionORM.project_id == project_id,
                    (ModelVersionORM.is_confirmed.is_(True))
                    | (ModelVersionORM.run_id.is_not(None)),
                )
                .order_by(ModelVersionORM.created_at.desc(), ModelVersionORM.id.desc())
                .limit(1)
            )
            return latest

    def get_version_diff(
        self,
        *,
        tenant_id: uuid.UUID,
        version_a_id: uuid.UUID,
        version_b_id: uuid.UUID,
    ) -> ModelDiffReport:
        """Compute canonical node, edge, fact, and threat diff between versions A and B."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            return diff_versions_in_session(
                session,
                version_a_id=version_a_id,
                version_b_id=version_b_id,
            )
