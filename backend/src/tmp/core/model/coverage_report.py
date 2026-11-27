"""Extraction tier coverage calculator and verified-absence validator.

Requirements: FR-C-11, FR-C-12, FR-M-2.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from tmp.core.common.exceptions import NotFoundError, ValidationError
from tmp.core.model.entities import Fact, Node, ProvenanceEnvelope, ProvenanceSource
from tmp.core.model.enums import FactStatus, SourceType
from tmp.core.model.keys import is_entry_point_type
from tmp.core.model.orm import EvidenceORM, FactORM, ModelVersionORM, NodeORM
from tmp.core.model.provenance import EvidenceInput, EvidenceKind
from tmp.core.model.service import ModelService


class ExtractionCoverageReport(BaseModel):
    """Per-tier entry point recognition percentages and verified-absence summary."""

    total_entry_points: int = 0
    adapter_count: int = 0
    generic_count: int = 0
    llm_count: int = 0
    unresolved_count: int = 0
    adapter_pct: float = 0.0
    generic_pct: float = 0.0
    llm_pct: float = 0.0
    unresolved_pct: float = 0.0
    facts_total: int = 0
    facts_resolved: int = 0
    facts_unknown: int = 0
    facts_verified_absent: int = 0
    unresolved_targets: list[str] = Field(default_factory=list)

    def to_json_dict(self) -> dict[str, Any]:
        """Serialize coverage report cleanly into JSONB-compatible dictionary."""
        return self.model_dump()


def _percentages_summing_to_100(
    counts: tuple[int, int, int, int],
) -> tuple[float, float, float, float]:
    """Convert 4 integer counts into two-decimal percentages guaranteed to sum to 100.0."""
    total = sum(counts)
    if total <= 0:
        return (0.0, 0.0, 0.0, 0.0)

    bps = [(count * 10000) // total for count in counts]
    rems = [((count * 10000) % total, idx) for idx, count in enumerate(counts)]
    shortfall = 10000 - sum(bps)
    rems.sort(key=lambda pair: (-pair[0], pair[1]))
    for i in range(shortfall):
        bps[rems[i][1]] += 1
    return (bps[0] / 100.0, bps[1] / 100.0, bps[2] / 100.0, bps[3] / 100.0)


def _classify_entry_point_tier(node: Node, node_facts: Sequence[Fact]) -> str:
    raw_tier = str(node.attrs.get("extraction_tier", "")).strip().lower()
    if raw_tier in {"adapter", "generic", "llm"}:
        return raw_tier

    has_llm_resolved = any(
        f.provenance.source.type == SourceType.LLM and f.provenance.status != FactStatus.UNKNOWN
        for f in node_facts
    )
    if has_llm_resolved:
        return "llm"

    if raw_tier == "unresolved":
        return "unresolved"

    for fact in node_facts:
        if fact.provenance.status != FactStatus.UNKNOWN:
            ext = (fact.provenance.source.extractor or "").lower()
            if ext.startswith("generic:"):
                return "generic"
            if fact.provenance.source.type == SourceType.DETERMINISTIC:
                return "adapter"
    return "unresolved"


def validate_verified_absence_facts(facts: Sequence[Fact]) -> list[str]:
    """Verify every false control-absence claim records a non-empty `searched` list (FR-C-12)."""
    violations: list[str] = []
    for fact in facts:
        if fact.value is False:
            searched = fact.provenance.searched
            if searched is None or len(searched) == 0:
                violations.append(
                    f"Verified-absence violation on fact '{fact.key}' "
                    f"(subject={fact.subject_id}): value=false requires non-empty searched[]"
                )
    return violations


def compute_extraction_coverage_report(
    *,
    nodes: Sequence[Node],
    facts: Sequence[Fact],
) -> ExtractionCoverageReport:
    """Compute entry point recognition coverage by tier and fact resolution stats (FR-C-11)."""
    facts_by_node: dict[uuid.UUID, list[Fact]] = {}
    resolved_facts = 0
    unknown_facts = 0
    verified_absent = 0

    for fact in facts:
        if fact.subject_kind == "node":
            facts_by_node.setdefault(fact.subject_id, []).append(fact)
        is_unk = fact.provenance.status == FactStatus.UNKNOWN or (
            isinstance(fact.value, dict) and fact.value.get("unknown") is True
        )
        if is_unk:
            unknown_facts += 1
        else:
            resolved_facts += 1
            if fact.value is False and fact.provenance.searched:
                verified_absent += 1

    adapter_count = 0
    generic_count = 0
    llm_count = 0
    unresolved_count = 0
    unresolved_targets: list[str] = []

    for node in nodes:
        if not is_entry_point_type(node.type):
            continue
        tier = _classify_entry_point_tier(node, facts_by_node.get(node.id, ()))
        if tier == "adapter":
            adapter_count += 1
        elif tier == "generic":
            generic_count += 1
        elif tier == "llm":
            llm_count += 1
        else:
            unresolved_count += 1
            unresolved_targets.append(node.stable_key)

    total_eps = adapter_count + generic_count + llm_count + unresolved_count
    adp_pct, gen_pct, llm_pct, unk_pct = _percentages_summing_to_100(
        (adapter_count, generic_count, llm_count, unresolved_count)
    )

    return ExtractionCoverageReport(
        total_entry_points=total_eps,
        adapter_count=adapter_count,
        generic_count=generic_count,
        llm_count=llm_count,
        unresolved_count=unresolved_count,
        adapter_pct=adp_pct,
        generic_pct=gen_pct,
        llm_pct=llm_pct,
        unresolved_pct=unk_pct,
        facts_total=len(facts),
        facts_resolved=resolved_facts,
        facts_unknown=unknown_facts,
        facts_verified_absent=verified_absent,
        unresolved_targets=sorted(unresolved_targets),
    )


def assemble_and_persist_coverage_report(
    *,
    session: Session,
    version_id: uuid.UUID,
) -> ExtractionCoverageReport:
    """Validate verified absences, persist tier coverage report, and refresh completeness."""
    version = session.scalar(select(ModelVersionORM).where(ModelVersionORM.id == version_id))
    if version is None:
        raise NotFoundError(f"Model version {version_id} was not found")

    node_orms = list(session.scalars(select(NodeORM).where(NodeORM.version_id == version_id)).all())
    fact_orms = list(session.scalars(select(FactORM).where(FactORM.version_id == version_id)).all())
    fact_ids = [f.id for f in fact_orms]
    ev_by_fact: dict[uuid.UUID, list[EvidenceInput]] = {}
    if fact_ids:
        ev_rows = session.scalars(
            select(EvidenceORM).where(
                EvidenceORM.owner_kind == "fact",
                EvidenceORM.owner_id.in_(fact_ids),
            )
        ).all()
        for row in ev_rows:
            kind_lit: EvidenceKind = row.kind  # type: ignore[assignment]
            ev_by_fact.setdefault(row.owner_id, []).append(
                EvidenceInput(
                    kind=kind_lit,
                    ref=row.ref,
                    range=row.range,
                    input_id=row.input_id,
                    content_hash=row.content_hash,
                    excerpt_redacted=row.excerpt_redacted,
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

    violations = validate_verified_absence_facts(domain_facts)
    if violations:
        raise ValidationError(
            "Verified-absence invariant check failed during assembly",
            details=[{"issue": msg} for msg in violations],
        )

    report = compute_extraction_coverage_report(nodes=domain_nodes, facts=domain_facts)
    version.coverage_report = report.to_json_dict()
    session.flush()
    if not version.is_confirmed:
        ModelService(session).refresh_completeness(version_id=version_id)
    session.flush()
    return report
