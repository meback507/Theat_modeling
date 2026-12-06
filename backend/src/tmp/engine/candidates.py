"""Threat candidate models and run-level candidate generation service (FR-T-1, FR-K-2)."""

from __future__ import annotations

import hashlib
import uuid
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from tmp.core.common.config import load_settings
from tmp.core.common.db import system_session
from tmp.core.common.exceptions import NotFoundError
from tmp.core.kb.repositories import KBRepository
from tmp.core.kb.rules_loader import (
    RulePackManifestSet,
    assert_rule_pack_pin_matches,
    compute_rule_pack_manifests,
    default_rules_dir,
    load_all_starter_rules,
    sync_rule_packs_to_db,
    validate_rule_payload,
)
from tmp.core.model.enums import Layer, Severity
from tmp.core.model.hashing import canonical_json
from tmp.core.model.orm import (
    EdgeORM,
    EvidenceORM,
    FactORM,
    ModelVersionORM,
    NodeORM,
    ProjectORM,
    RunORM,
)
from tmp.core.model.provenance import EvidenceInput


class RuleTagRef(BaseModel):
    """Framework tag reference emitted on a threat candidate (STRIDE, CWE, OWASP, etc.)."""

    model_config = ConfigDict(frozen=True)

    scheme: str
    code: str


class ThreatCandidate(BaseModel):
    """Deterministic or merged threat candidate prior to final reasoning/verification (FR-T-1)."""

    model_config = ConfigDict(frozen=True)

    canonical_threat_key: str
    rule_id: str
    rule_version: int
    pack: str
    title: str
    scenario: str
    layer: Layer
    weakness_class: str
    attack_vector: str
    severity_hint: Severity
    target_kind: Literal["node", "edge", "path", "project"]
    target_id: uuid.UUID
    target_stable_key: str
    target_name: str
    target_links: list[tuple[str, uuid.UUID]] = Field(default_factory=list)
    supporting_fact_ids: list[uuid.UUID] = Field(default_factory=list)
    evidence: list[EvidenceInput] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)
    needs_info: bool = False
    tags: list[RuleTagRef] = Field(default_factory=list)
    mitigation_refs: list[str] = Field(default_factory=list)
    test_hints: list[str] = Field(default_factory=list)


class CandidateGenerationResult(BaseModel):
    """Output bundle from running deterministic starter rules over a model version."""

    run_id: uuid.UUID
    version_id: uuid.UUID
    manifest: RulePackManifestSet
    candidates: list[ThreatCandidate] = Field(default_factory=list)


def canonical_threat_key_for(
    *,
    target_stable_key: str,
    weakness_class: str,
    attack_vector: str,
) -> str:
    """Compute canonical threat key `hash(target_stable_key, weakness_class, attack_vector)`."""
    payload = {
        "target_stable_key": target_stable_key.strip(),
        "weakness_class": weakness_class.strip().lower(),
        "attack_vector": attack_vector.strip().lower(),
    }
    digest = hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()
    return f"tk:{digest[:32]}"


def generate_candidates_for_run(
    *,
    session: Session,
    run_id: uuid.UUID,
    version_id: uuid.UUID,
    rules_dir: Path | None = None,
    include_learned_rules: bool | None = None,
) -> CandidateGenerationResult:
    """Execute starter YAML + approved learned + graph-query rules and record rule pack hash."""
    from tmp.engine.evaluator import evaluate_rules_on_graph

    run = session.scalar(select(RunORM).where(RunORM.id == run_id).with_for_update())
    if run is None:
        raise NotFoundError(f"Run {run_id} was not found")

    version = session.scalar(select(ModelVersionORM).where(ModelVersionORM.id == version_id))
    if version is None:
        raise NotFoundError(f"Model version {version_id} was not found")

    effective_rules_dir = rules_dir or default_rules_dir()
    rules = load_all_starter_rules(effective_rules_dir)
    use_learned = (
        load_settings().features.rule_learning
        if include_learned_rules is None
        else include_learned_rules
    )
    if use_learned:
        existing_ids = {r.id for r in rules}
        for draft in KBRepository(session).list_approved_draft_rules():
            if not (draft.status == "approved" and draft.tests_passed and draft.approved_by):
                continue
            parsed = yaml.safe_load(draft.rule_yaml)
            spec = validate_rule_payload(parsed, rules_dir=effective_rules_dir)
            if spec.id not in existing_ids:
                rules.append(spec)
                existing_ids.add(spec.id)
    manifest = compute_rule_pack_manifests(rules)
    proj = session.scalar(select(ProjectORM).where(ProjectORM.id == run.project_id))
    if proj is not None and isinstance(proj.settings, dict):
        pin_cfg = proj.settings.get("rule_pack_pin")
        if isinstance(pin_cfg, dict):
            raw_hash = pin_cfg.get("pinned_combined_hash")
            raw_packs = pin_cfg.get("pinned_packs")
            assert_rule_pack_pin_matches(
                manifests=manifest,
                pinned_combined_hash=str(raw_hash) if raw_hash else None,
                pinned_packs=(
                    {str(k): str(v) for k, v in raw_packs.items()}
                    if isinstance(raw_packs, dict)
                    else None
                ),
            )
    bind = session.get_bind()
    sys_factory = sessionmaker(bind=bind, autoflush=False, expire_on_commit=False)
    with system_session(sys_factory) as cat_session:
        sync_rule_packs_to_db(session=cat_session, manifests=manifest)
        cat_session.commit()

    cfg = dict(run.config)
    cfg["rule_pack_hash"] = manifest.combined_hash
    cfg["rule_packs"] = {
        pack.id: {
            "version": pack.version,
            "manifest_hash": pack.manifest_hash,
            "rule_count": pack.rule_count,
        }
        for pack in manifest.packs
    }
    run.config = cfg

    node_rows = list(session.scalars(select(NodeORM).where(NodeORM.version_id == version_id)).all())
    edge_rows = list(session.scalars(select(EdgeORM).where(EdgeORM.version_id == version_id)).all())
    fact_rows = list(session.scalars(select(FactORM).where(FactORM.version_id == version_id)).all())

    owner_ids = [*(n.id for n in node_rows), *(e.id for e in edge_rows), *(f.id for f in fact_rows)]
    ev_by_owner: dict[tuple[str, uuid.UUID], list[EvidenceInput]] = {}
    if owner_ids:
        for ev in session.scalars(
            select(EvidenceORM).where(EvidenceORM.owner_id.in_(owner_ids))
        ).all():
            ev_by_owner.setdefault((ev.owner_kind, ev.owner_id), []).append(
                EvidenceInput(
                    kind=ev.kind,  # type: ignore[arg-type]
                    ref=ev.ref,
                    range=ev.range,
                    input_id=ev.input_id,
                    content_hash=ev.content_hash,
                    excerpt_redacted=ev.excerpt_redacted,
                )
            )

    candidates = evaluate_rules_on_graph(
        rules=rules,
        nodes=node_rows,
        edges=edge_rows,
        facts=fact_rows,
        evidence_by_owner=ev_by_owner,
        project_id=run.project_id,
        session=session,
        version_id=version_id,
    )
    session.flush()
    return CandidateGenerationResult(
        run_id=run.id,
        version_id=version_id,
        manifest=manifest,
        candidates=candidates,
    )
