"""Repository for canonical model versions, nodes, edges, facts, evidence, assumptions, and gate.

Requirements: FR-A-6, FR-M-1, FR-M-2.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from tmp.core.common.db import require_tenant_id
from tmp.core.common.ids import uuid7
from tmp.core.model.enums import (
    FactStatus,
    Layer,
    SourceType,
    confidence_band_for,
)
from tmp.core.model.orm import (
    AssumptionORM,
    EdgeORM,
    EvidenceORM,
    FactORM,
    GateItemORM,
    ModelVersionORM,
    NodeORM,
)
from tmp.core.model.provenance import EvidenceInput, validate_fact_provenance


class ModelVersionRepository:
    """Repository for immutable model versions and provenance-enforced graph facts."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_version(
        self,
        *,
        project_id: uuid.UUID,
        run_id: uuid.UUID | None = None,
        parent_id: uuid.UUID | None = None,
        label: str | None = None,
    ) -> ModelVersionORM:
        tid = require_tenant_id(self._session)
        version = ModelVersionORM(
            id=uuid7(),
            tenant_id=tid,
            project_id=project_id,
            parent_id=parent_id,
            run_id=run_id,
            label=label,
        )
        self._session.add(version)
        self._session.flush()
        return version

    def get_version(self, version_id: uuid.UUID) -> ModelVersionORM | None:
        return self._session.scalar(select(ModelVersionORM).where(ModelVersionORM.id == version_id))

    def create_node(
        self,
        *,
        version_id: uuid.UUID,
        stable_key: str,
        type: str,
        name: str,
        content_hash: str,
        parent_node_id: uuid.UUID | None = None,
        attrs: dict[str, Any] | None = None,
        layer: Layer | None = None,
    ) -> NodeORM:
        tid = require_tenant_id(self._session)
        node = NodeORM(
            id=uuid7(),
            tenant_id=tid,
            version_id=version_id,
            stable_key=stable_key,
            type=type,
            name=name,
            parent_node_id=parent_node_id,
            attrs=attrs or {},
            content_hash=content_hash,
            layer=layer,
        )
        self._session.add(node)
        self._session.flush()
        return node

    def list_nodes(self, version_id: uuid.UUID) -> list[NodeORM]:
        return list(
            self._session.scalars(select(NodeORM).where(NodeORM.version_id == version_id)).all()
        )

    def create_edge(
        self,
        *,
        version_id: uuid.UUID,
        stable_key: str,
        type: str,
        src_node_id: uuid.UUID,
        dst_node_id: uuid.UUID,
        content_hash: str,
        attrs: dict[str, Any] | None = None,
    ) -> EdgeORM:
        tid = require_tenant_id(self._session)
        edge = EdgeORM(
            id=uuid7(),
            tenant_id=tid,
            version_id=version_id,
            stable_key=stable_key,
            type=type,
            src_node_id=src_node_id,
            dst_node_id=dst_node_id,
            attrs=attrs or {},
            content_hash=content_hash,
        )
        self._session.add(edge)
        self._session.flush()
        return edge

    def list_edges(self, version_id: uuid.UUID) -> list[EdgeORM]:
        return list(
            self._session.scalars(select(EdgeORM).where(EdgeORM.version_id == version_id)).all()
        )

    def create_fact(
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
        locked: bool = False,
    ) -> FactORM:
        validate_fact_provenance(
            status=status,
            value=value,
            evidence=evidence,
            searched=searched,
        )
        tid = require_tenant_id(self._session)
        fact_id = uuid7()
        fact = FactORM(
            id=fact_id,
            tenant_id=tid,
            version_id=version_id,
            subject_kind=subject_kind,
            subject_id=subject_id,
            key=key,
            value=value,
            source_type=source_type,
            extractor=extractor,
            extractor_version=extractor_version,
            confidence=confidence,
            band=confidence_band_for(confidence),
            status=status,
            searched=list(searched) if searched is not None else None,
            layer=layer,
            locked=locked,
            first_seen_version=version_id,
            last_seen_version=version_id,
        )
        self._session.add(fact)
        self._session.flush()
        for item in evidence:
            self._session.add(
                EvidenceORM(
                    id=uuid7(),
                    tenant_id=tid,
                    owner_kind="fact",
                    owner_id=fact_id,
                    kind=item.kind,
                    ref=item.ref,
                    range=item.range,
                    input_id=item.input_id,
                    content_hash=item.content_hash,
                    excerpt_redacted=item.excerpt_redacted,
                )
            )
        self._session.flush()
        return fact

    def list_facts(self, version_id: uuid.UUID) -> list[FactORM]:
        return list(
            self._session.scalars(select(FactORM).where(FactORM.version_id == version_id)).all()
        )

    def list_evidence(self, owner_kind: str, owner_id: uuid.UUID) -> list[EvidenceORM]:
        stmt = select(EvidenceORM).where(
            EvidenceORM.owner_kind == owner_kind,
            EvidenceORM.owner_id == owner_id,
        )
        return list(self._session.scalars(stmt).all())

    def create_assumption(
        self,
        *,
        version_id: uuid.UUID,
        fact_id: uuid.UUID,
        reason: str,
    ) -> AssumptionORM:
        tid = require_tenant_id(self._session)
        row = AssumptionORM(
            id=uuid7(), tenant_id=tid, version_id=version_id, fact_id=fact_id, reason=reason
        )
        self._session.add(row)
        self._session.flush()
        return row

    def list_assumptions(self, version_id: uuid.UUID) -> list[AssumptionORM]:
        return list(
            self._session.scalars(
                select(AssumptionORM).where(AssumptionORM.version_id == version_id)
            ).all()
        )

    def create_gate_item(
        self,
        *,
        run_id: uuid.UUID,
        version_id: uuid.UUID,
        reason: str,
        priority: float,
        fact_id: uuid.UUID | None = None,
        node_id: uuid.UUID | None = None,
    ) -> GateItemORM:
        tid = require_tenant_id(self._session)
        row = GateItemORM(
            id=uuid7(),
            tenant_id=tid,
            run_id=run_id,
            version_id=version_id,
            fact_id=fact_id,
            node_id=node_id,
            reason=reason,
            priority=priority,
        )
        self._session.add(row)
        self._session.flush()
        return row

    def list_gate_items(self, version_id: uuid.UUID) -> list[GateItemORM]:
        return list(
            self._session.scalars(
                select(GateItemORM).where(GateItemORM.version_id == version_id)
            ).all()
        )
