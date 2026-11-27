"""Transactional model service for immutable versions, locked facts, and completeness.

Requirements: FR-M-1, FR-M-2, FR-M-3, FR-P-5, FR-G-2.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from tmp.core.common.db import require_tenant_id
from tmp.core.common.exceptions import ConflictError, NotFoundError, ValidationError
from tmp.core.common.ids import uuid7
from tmp.core.model.completeness import CompletenessReport, calculate_completeness
from tmp.core.model.entities import Fact, ProvenanceEnvelope, ProvenanceSource
from tmp.core.model.enums import (
    FactStatus,
    Layer,
    SourceType,
    confidence_band_for,
)
from tmp.core.model.hashing import compute_edge_content_hash, compute_node_content_hash
from tmp.core.model.keys import (
    make_edge_stable_key,
    make_node_stable_key,
    normalize_edge_type,
    normalize_node_type,
)
from tmp.core.model.orm import EdgeORM, EvidenceORM, FactORM, ModelVersionORM, NodeORM
from tmp.core.model.provenance import EvidenceInput, EvidenceKind, validate_fact_provenance
from tmp.core.model.repos_model import ModelVersionRepository


@dataclass(frozen=True)
class UpsertFactResult:
    """Result of inserting or updating a canonical fact with lock enforcement."""

    fact: FactORM
    skipped_locked: bool
    disagreement: bool = False


class ModelService:
    """Application service managing model versions, nodes, edges, and locked facts."""

    def __init__(self, session: Session) -> None:
        self._session = session
        self._repo = ModelVersionRepository(session)

    def _require_version(self, version_id: uuid.UUID) -> ModelVersionORM:
        version = self._repo.get_version(version_id)
        if version is None:
            raise NotFoundError(f"Model version {version_id} was not found")
        return version

    def _require_mutable_version(self, version_id: uuid.UUID) -> ModelVersionORM:
        version = self._require_version(version_id)
        if version.is_confirmed:
            raise ConflictError(f"Model version {version_id} is confirmed and immutable")
        return version

    def _add_evidence_rows(
        self,
        *,
        owner_kind: str,
        owner_id: uuid.UUID,
        evidence: Sequence[EvidenceInput],
    ) -> None:
        tid = require_tenant_id(self._session)
        for item in evidence:
            self._session.add(
                EvidenceORM(
                    id=uuid7(),
                    tenant_id=tid,
                    owner_kind=owner_kind,
                    owner_id=owner_id,
                    kind=item.kind,
                    ref=item.ref,
                    range=item.range,
                    input_id=item.input_id,
                    content_hash=item.content_hash,
                    excerpt_redacted=item.excerpt_redacted,
                )
            )
        if evidence:
            self._session.flush()

    def create_version(
        self,
        *,
        project_id: uuid.UUID,
        run_id: uuid.UUID | None = None,
        parent_id: uuid.UUID | None = None,
        label: str | None = None,
    ) -> ModelVersionORM:
        """Create a new model version, verifying any parent version exists (FR-M-3)."""
        if parent_id is not None:
            self._require_version(parent_id)
        return self._repo.create_version(
            project_id=project_id,
            run_id=run_id,
            parent_id=parent_id,
            label=label,
        )

    def confirm_version(self, *, version_id: uuid.UUID) -> ModelVersionORM:
        """Seal a model version as confirmed and immutable (FR-M-3)."""
        version = self._require_version(version_id)
        version.is_confirmed = True
        self._session.flush()
        return version

    def upsert_node(
        self,
        *,
        version_id: uuid.UUID,
        node_type: str,
        identity: str,
        name: str,
        parent_node_id: uuid.UUID | None = None,
        attrs: dict[str, Any] | None = None,
        layer: Layer | None = None,
        evidence: Sequence[EvidenceInput] = (),
    ) -> NodeORM:
        """Insert or update a node in an unconfirmed model version (FR-M-1, FR-M-3)."""
        self._require_mutable_version(version_id)
        norm_type = normalize_node_type(node_type)
        stable_key = make_node_stable_key(norm_type, identity)
        node_attrs = dict(attrs or {})

        parent_stable_key: str | None = None
        if parent_node_id is not None:
            parent_node = self._session.scalar(
                select(NodeORM).where(
                    NodeORM.version_id == version_id,
                    NodeORM.id == parent_node_id,
                )
            )
            if parent_node is None:
                raise NotFoundError(
                    f"Parent node {parent_node_id} not found in model version {version_id}"
                )
            parent_stable_key = parent_node.stable_key

        content_hash = compute_node_content_hash(
            stable_key=stable_key,
            node_type=norm_type,
            name=name,
            parent_stable_key=parent_stable_key,
            layer=layer,
            attrs=node_attrs,
        )

        existing = self._session.scalar(
            select(NodeORM).where(
                NodeORM.version_id == version_id,
                NodeORM.stable_key == stable_key,
            )
        )
        if existing is None:
            node = self._repo.create_node(
                version_id=version_id,
                stable_key=stable_key,
                type=norm_type,
                name=name,
                parent_node_id=parent_node_id,
                attrs=node_attrs,
                content_hash=content_hash,
                layer=layer,
            )
            self._add_evidence_rows(owner_kind="node", owner_id=node.id, evidence=evidence)
            return node

        existing.type = norm_type
        existing.name = name
        existing.parent_node_id = parent_node_id
        existing.attrs = node_attrs
        existing.content_hash = content_hash
        existing.layer = layer
        self._session.flush()
        self._add_evidence_rows(owner_kind="node", owner_id=existing.id, evidence=evidence)
        return existing

    def upsert_edge(
        self,
        *,
        version_id: uuid.UUID,
        edge_type: str,
        src_node_id: uuid.UUID,
        dst_node_id: uuid.UUID,
        attrs: dict[str, Any] | None = None,
        evidence: Sequence[EvidenceInput] = (),
    ) -> EdgeORM:
        """Insert or update a directed edge between existing nodes in a version (FR-M-1, FR-M-5)."""
        self._require_mutable_version(version_id)
        src_node = self._session.scalar(
            select(NodeORM).where(NodeORM.version_id == version_id, NodeORM.id == src_node_id)
        )
        dst_node = self._session.scalar(
            select(NodeORM).where(NodeORM.version_id == version_id, NodeORM.id == dst_node_id)
        )
        if src_node is None or dst_node is None:
            raise ValidationError("Edge src_node_id and dst_node_id must exist in the same version")

        norm_type = normalize_edge_type(edge_type)
        stable_key = make_edge_stable_key(norm_type, src_node.stable_key, dst_node.stable_key)
        edge_attrs = dict(attrs or {})
        content_hash = compute_edge_content_hash(
            stable_key=stable_key,
            edge_type=norm_type,
            src_stable_key=src_node.stable_key,
            dst_stable_key=dst_node.stable_key,
            attrs=edge_attrs,
        )

        existing = self._session.scalar(
            select(EdgeORM).where(
                EdgeORM.version_id == version_id,
                EdgeORM.stable_key == stable_key,
            )
        )
        if existing is None:
            edge = self._repo.create_edge(
                version_id=version_id,
                stable_key=stable_key,
                type=norm_type,
                src_node_id=src_node_id,
                dst_node_id=dst_node_id,
                content_hash=content_hash,
                attrs=edge_attrs,
            )
            self._add_evidence_rows(owner_kind="edge", owner_id=edge.id, evidence=evidence)
            return edge

        existing.type = norm_type
        existing.src_node_id = src_node_id
        existing.dst_node_id = dst_node_id
        existing.attrs = edge_attrs
        existing.content_hash = content_hash
        self._session.flush()
        self._add_evidence_rows(owner_kind="edge", owner_id=existing.id, evidence=evidence)
        return existing

    def upsert_fact(
        self,
        *,
        version_id: uuid.UUID,
        subject_kind: str,
        subject_id: uuid.UUID,
        key: str,
        value: Any,
        source_type: SourceType,
        confidence: float,
        status: FactStatus,
        evidence: Sequence[EvidenceInput],
        searched: Sequence[str] | None = None,
        layer: Layer | None = None,
        extractor: str | None = None,
        extractor_version: str | None = None,
        lock: bool = False,
    ) -> UpsertFactResult:
        """Upsert a provenance-validated fact while protecting locked facts (FR-M-2, FR-G-2)."""
        self._require_mutable_version(version_id)
        validate_fact_provenance(
            status=status,
            value=value,
            evidence=evidence,
            searched=searched,
        )

        existing = self._session.scalar(
            select(FactORM).where(
                FactORM.version_id == version_id,
                FactORM.subject_kind == subject_kind,
                FactORM.subject_id == subject_id,
                FactORM.key == key,
            )
        )
        if existing is None:
            created = self._repo.create_fact(
                version_id=version_id,
                subject_kind=subject_kind,
                subject_id=subject_id,
                key=key,
                value=value,
                source_type=source_type,
                confidence=confidence,
                status=status,
                evidence=evidence,
                searched=searched,
                layer=layer,
                extractor=extractor,
                extractor_version=extractor_version,
                locked=lock,
            )
            return UpsertFactResult(fact=created, skipped_locked=False, disagreement=False)

        prev_source_type = existing.source_type
        disagreement = existing.value != value
        if existing.locked and source_type != SourceType.HUMAN:
            return UpsertFactResult(
                fact=existing,
                skipped_locked=True,
                disagreement=disagreement,
            )

        old_evidence_ids = list(
            self._session.scalars(
                select(EvidenceORM.id).where(
                    EvidenceORM.owner_kind == "fact",
                    EvidenceORM.owner_id == existing.id,
                )
            ).all()
        )
        # Insert replacement evidence before removing old rows to satisfy deferred triggers.
        self._add_evidence_rows(owner_kind="fact", owner_id=existing.id, evidence=evidence)
        if old_evidence_ids:
            self._session.execute(delete(EvidenceORM).where(EvidenceORM.id.in_(old_evidence_ids)))

        existing.value = value
        existing.source_type = source_type
        existing.extractor = extractor
        existing.extractor_version = extractor_version
        existing.confidence = confidence
        existing.band = confidence_band_for(confidence)
        existing.status = status
        existing.searched = list(searched) if searched is not None else None
        existing.layer = layer
        existing.locked = lock if source_type == SourceType.HUMAN else (existing.locked or lock)
        existing.last_seen_version = version_id
        self._session.flush()
        return UpsertFactResult(
            fact=existing,
            skipped_locked=False,
            disagreement=prev_source_type != source_type and disagreement,
        )

    def carry_forward_locked_facts(
        self,
        *,
        parent_version_id: uuid.UUID,
        new_version_id: uuid.UUID,
    ) -> int:
        """Copy locked facts from parent_version_id to new_version_id (FR-M-3, FR-G-2)."""
        self._require_version(parent_version_id)
        self._require_mutable_version(new_version_id)
        tid = require_tenant_id(self._session)

        parent_nodes = self._repo.list_nodes(parent_version_id)
        new_nodes = self._repo.list_nodes(new_version_id)
        new_nodes_by_key = {n.stable_key: n.id for n in new_nodes}
        node_remap: dict[uuid.UUID, uuid.UUID] = {
            pn.id: new_nodes_by_key[pn.stable_key]
            for pn in parent_nodes
            if pn.stable_key in new_nodes_by_key
        }

        parent_edges = self._repo.list_edges(parent_version_id)
        new_edges = self._repo.list_edges(new_version_id)
        new_edges_by_key = {e.stable_key: e.id for e in new_edges}
        edge_remap: dict[uuid.UUID, uuid.UUID] = {
            pe.id: new_edges_by_key[pe.stable_key]
            for pe in parent_edges
            if pe.stable_key in new_edges_by_key
        }

        locked_parent_facts = list(
            self._session.scalars(
                select(FactORM).where(
                    FactORM.version_id == parent_version_id,
                    FactORM.locked.is_(True),
                )
            ).all()
        )
        if not locked_parent_facts:
            return 0

        existing_target_rows = self._session.execute(
            select(FactORM.subject_kind, FactORM.subject_id, FactORM.key).where(
                FactORM.version_id == new_version_id,
                FactORM.locked.is_(True),
            )
        ).all()
        existing_target_keys: set[tuple[str, uuid.UUID, str]] = {
            (str(row[0]), row[1], str(row[2])) for row in existing_target_rows
        }

        carried = 0
        for parent_fact in locked_parent_facts:
            target_subject_id: uuid.UUID | None
            if parent_fact.subject_kind == "node":
                target_subject_id = node_remap.get(parent_fact.subject_id)
            elif parent_fact.subject_kind == "edge":
                target_subject_id = edge_remap.get(parent_fact.subject_id)
            else:
                target_subject_id = parent_fact.subject_id

            if target_subject_id is None:
                continue

            fact_identity = (parent_fact.subject_kind, target_subject_id, parent_fact.key)
            if fact_identity in existing_target_keys:
                continue

            parent_ev = self._repo.list_evidence("fact", parent_fact.id)
            new_fact_id = uuid7()
            carried_fact = FactORM(
                id=new_fact_id,
                tenant_id=tid,
                version_id=new_version_id,
                subject_kind=parent_fact.subject_kind,
                subject_id=target_subject_id,
                key=parent_fact.key,
                value=parent_fact.value,
                source_type=parent_fact.source_type,
                extractor=parent_fact.extractor,
                extractor_version=parent_fact.extractor_version,
                confidence=parent_fact.confidence,
                band=parent_fact.band,
                status=parent_fact.status,
                searched=list(parent_fact.searched) if parent_fact.searched is not None else None,
                layer=parent_fact.layer,
                locked=True,
                first_seen_version=parent_fact.first_seen_version or parent_version_id,
                last_seen_version=new_version_id,
            )
            self._session.add(carried_fact)
            self._session.flush()
            for ev in parent_ev:
                self._session.add(
                    EvidenceORM(
                        id=uuid7(),
                        tenant_id=tid,
                        owner_kind="fact",
                        owner_id=new_fact_id,
                        kind=ev.kind,
                        ref=ev.ref,
                        range=ev.range,
                        input_id=ev.input_id,
                        content_hash=ev.content_hash,
                        excerpt_redacted=ev.excerpt_redacted,
                    )
                )
            existing_target_keys.add(fact_identity)
            carried += 1

        self._session.flush()
        return carried

    def refresh_completeness(self, *, version_id: uuid.UUID) -> CompletenessReport:
        """Recompute evidence-backed completeness on a version and persist it (FR-P-5)."""
        version = self._require_mutable_version(version_id)
        fact_orms = self._repo.list_facts(version_id)
        fact_ids = [f.id for f in fact_orms]
        ev_rows: list[EvidenceORM] = []
        if fact_ids:
            ev_rows = list(
                self._session.scalars(
                    select(EvidenceORM).where(
                        EvidenceORM.owner_kind == "fact",
                        EvidenceORM.owner_id.in_(fact_ids),
                    )
                ).all()
            )

        ev_by_fact: dict[uuid.UUID, list[EvidenceInput]] = {}
        ev_pairs: list[tuple[uuid.UUID, EvidenceInput]] = []
        for row in ev_rows:
            kind_literal: EvidenceKind = row.kind  # type: ignore[assignment]
            item = EvidenceInput(
                kind=kind_literal,
                ref=row.ref,
                range=row.range,
                input_id=row.input_id,
                content_hash=row.content_hash,
                excerpt_redacted=row.excerpt_redacted,
            )
            ev_by_fact.setdefault(row.owner_id, []).append(item)
            ev_pairs.append((row.owner_id, item))

        domain_facts = [
            Fact(
                id=row.id,
                version_id=row.version_id,
                subject_kind=row.subject_kind,  # type: ignore[arg-type]
                subject_id=row.subject_id,
                key=row.key,
                value=row.value,
                layer=row.layer,
                locked=row.locked,
                provenance=ProvenanceEnvelope(
                    source=ProvenanceSource(
                        type=row.source_type,
                        extractor=row.extractor,
                        extractor_version=row.extractor_version,
                    ),
                    evidence=ev_by_fact.get(row.id, []),
                    confidence=float(row.confidence),
                    status=row.status,
                    searched=row.searched,
                    first_seen_version=row.first_seen_version,
                    last_seen_version=row.last_seen_version,
                ),
            )
            for row in fact_orms
        ]

        report = calculate_completeness(facts=domain_facts, evidence=ev_pairs)
        version.completeness = report.to_json_dict()
        self._session.flush()
        return report
