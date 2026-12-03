"""Canonical threat deduplication, framework tag unioning, and DB persistence (FR-T-4, FR-T-5)."""

from __future__ import annotations

import uuid
from collections.abc import Sequence

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from tmp.core.model.enums import Layer, Severity, ThreatState, VerificationState
from tmp.core.model.orm import EvidenceORM, ThreatORM
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.repos_threat import ThreatRepository
from tmp.engine.candidates import ThreatCandidate

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}


class MergedThreatRecord(BaseModel):
    """Deduplicated threat ready for persistence into `threats` register."""

    canonical_threat_key: str
    title: str
    scenario: str
    weakness_class: str
    attack_vector: str
    layer: Layer
    severity_hint: Severity
    verification: VerificationState
    confidence: float = Field(ge=0.0, le=1.0)
    tags: list[tuple[str, str]] = Field(default_factory=list)
    mitigation_refs: list[str] = Field(default_factory=list)
    test_hints: list[str] = Field(default_factory=list)
    target_links: list[tuple[str, uuid.UUID]] = Field(default_factory=list)
    supporting_fact_ids: list[uuid.UUID] = Field(default_factory=list)
    evidence: list[EvidenceInput] = Field(default_factory=list)
    contributing_rule_ids: list[str] = Field(default_factory=list)
    needs_info: bool = False
    unconfirmed_model: bool = False


def _scenario_rank(cand: ThreatCandidate) -> tuple[int, int]:
    # Prefer deterministic rules or curated abuse scenarios, breaking ties by detail length
    if cand.pack in {"llm_reasoning", "abuse_cases"}:
        return (2, len(cand.scenario))
    return (1, len(cand.scenario))


def merge_threat_candidates(
    candidates: Sequence[ThreatCandidate],
    *,
    methodology: str = "stride",
    selected_taxonomies: Sequence[str] | None = None,
    unconfirmed_model: bool = False,
) -> list[MergedThreatRecord]:
    """Group duplicate candidates by canonical_threat_key, unioning tags/evidence/rules (FR-T-4)."""
    from tmp.engine.methodology import classify_threat_pasta_stage

    active_methodology = (methodology or "stride").strip().lower()
    grouped: dict[str, list[ThreatCandidate]] = {}
    for cand in candidates:
        grouped.setdefault(cand.canonical_threat_key, []).append(cand)

    preferred_schemes = [s.upper() for s in (selected_taxonomies or ())]
    merged: list[MergedThreatRecord] = []

    for tk in sorted(grouped):
        group = grouped[tk]
        # Skip candidates that cannot resolve any evidence item (Rule #1)
        all_evidence: list[EvidenceInput] = []
        seen_ev: set[tuple[str, str, str]] = set()
        for c in group:
            for ev in c.evidence:
                sig = (ev.kind, ev.ref, str(ev.range))
                if sig not in seen_ev:
                    seen_ev.add(sig)
                    all_evidence.append(ev)
        if not all_evidence:
            continue

        best_scenario_cand = max(group, key=_scenario_rank)
        best_title_cand = min(
            group,
            key=lambda c: (1 if c.pack == "llm_reasoning" else 0, c.rule_id),
        )
        top_severity = max((c.severity_hint for c in group), key=lambda s: _SEVERITY_RANK[s])

        # Union tags across all candidates; place selected taxonomy schemes first deterministically
        raw_tags = {(t.scheme, t.code) for c in group for t in c.tags}
        if active_methodology == "pasta":
            pasta_stage = classify_threat_pasta_stage(
                layer=best_title_cand.layer.value,
                tags=sorted(raw_tags),
                attack_vector=best_title_cand.attack_vector,
                weakness_class=best_title_cand.weakness_class,
                has_controls=False,
            )
            raw_tags.add(("PASTA", pasta_stage.code))
        ordered_tags = sorted(
            raw_tags,
            key=lambda pair: (
                preferred_schemes.index(pair[0].upper())
                if pair[0].upper() in preferred_schemes
                else len(preferred_schemes),
                pair[0],
                pair[1],
            ),
        )

        target_links: list[tuple[str, uuid.UUID]] = []
        seen_targets: set[tuple[str, uuid.UUID]] = set()
        for c in group:
            for tlink in c.target_links:
                if tlink not in seen_targets:
                    seen_targets.add(tlink)
                    target_links.append(tlink)

        fact_ids: list[uuid.UUID] = []
        seen_facts: set[uuid.UUID] = set()
        for c in group:
            for fid in c.supporting_fact_ids:
                if fid not in seen_facts:
                    seen_facts.add(fid)
                    fact_ids.append(fid)

        mitigations = sorted({m for c in group for m in c.mitigation_refs})
        test_hints = sorted({h for c in group for h in c.test_hints})
        rule_ids = sorted({c.rule_id for c in group})
        min_conf = round(min(c.confidence for c in group), 2)
        needs_info = any(c.needs_info for c in group)
        ver_state = VerificationState.NEEDS_INFO if needs_info else VerificationState.PLAUSIBLE

        merged.append(
            MergedThreatRecord(
                canonical_threat_key=tk,
                title=best_title_cand.title,
                scenario=best_scenario_cand.scenario,
                weakness_class=best_title_cand.weakness_class,
                attack_vector=best_title_cand.attack_vector,
                layer=best_title_cand.layer,
                severity_hint=top_severity,
                verification=ver_state,
                confidence=min_conf,
                tags=ordered_tags,
                mitigation_refs=mitigations,
                test_hints=test_hints,
                target_links=target_links,
                supporting_fact_ids=fact_ids,
                evidence=all_evidence,
                contributing_rule_ids=rule_ids,
                needs_info=needs_info,
                unconfirmed_model=unconfirmed_model,
            )
        )

    merged.sort(key=lambda r: (-_SEVERITY_RANK[r.severity_hint], r.canonical_threat_key))
    return merged


def persist_merged_threats(
    *,
    session: Session,
    project_id: uuid.UUID,
    version_id: uuid.UUID,
    merged_threats: Sequence[MergedThreatRecord],
) -> tuple[int, int]:
    """Persist merged threat records idempotently into `threats` register."""
    repo = ThreatRepository(session)
    existing_rows = {
        row.threat_key: row
        for row in session.scalars(
            select(ThreatORM).where(ThreatORM.version_id == version_id)
        ).all()
    }
    created = 0
    existing_count = 0

    for rec in merged_threats:
        if rec.canonical_threat_key in existing_rows:
            existing_count += 1
            continue
        state = ThreatState.NEEDS_INFO if rec.needs_info else ThreatState.PROPOSED
        controls = [(cid, "proposed", None) for cid in rec.mitigation_refs]
        created_row = repo.create_threat(
            project_id=project_id,
            version_id=version_id,
            threat_key=rec.canonical_threat_key,
            title=rec.title,
            scenario=rec.scenario,
            layer=rec.layer,
            state=state,
            verification=rec.verification,
            confidence=rec.confidence,
            evidence=rec.evidence,
            weakness_class=rec.weakness_class,
            attack_vector=rec.attack_vector,
            target_links=rec.target_links,
            fact_ids=rec.supporting_fact_ids,
            tags=rec.tags,
            controls=controls,
            unconfirmed_model=rec.unconfirmed_model,
        )
        # Apply initial severity hint onto risk_level for triage sorting prior to Step 18
        created_row.risk_level = rec.severity_hint
        created += 1

    session.flush()
    _ = EvidenceORM
    return created, existing_count
