"""Pipeline stage execution handler for `threat_generation` (Steps 15 & 16).

Requirements: FR-K-2, FR-T-1, FR-T-2, FR-T-3, FR-T-4, FR-T-5, FR-V-7.
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from tmp.core.common.capabilities import compute_rules_only_capabilities
from tmp.core.common.config import AppSettings
from tmp.core.common.db import tenant_session
from tmp.core.common.exceptions import NotFoundError, ServiceUnavailableError
from tmp.core.llm.gateway import LLMGateway
from tmp.core.llm.providers import LLMProvider
from tmp.core.model.enums import SourceType
from tmp.core.model.orm import (
    EdgeORM,
    EvidenceORM,
    FactORM,
    ModelVersionORM,
    NodeORM,
    ProjectORM,
    RunORM,
    SuppressionCandidateORM,
    ThreatORM,
    ThreatTagORM,
)
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.repos_identity import PlatformRepository
from tmp.core.model.run_service import StageExecutionOutcome, StageExecutionResult
from tmp.engine.candidates import generate_candidates_for_run
from tmp.engine.incremental import prepare_incremental_refresh
from tmp.engine.merge import merge_threat_candidates, persist_merged_threats
from tmp.engine.reasoning import run_abuse_case_reasoning, run_contextual_reasoning
from tmp.engine.slicer import build_reasoning_slices


def execute_threat_generation_stage(
    *,
    session_factory: sessionmaker[Session],
    settings: AppSettings,
    tenant_id: uuid.UUID,
    run_id: uuid.UUID,
    input_hash: str,
    provider: LLMProvider | None = None,
) -> StageExecutionResult:
    """Execute deterministic starter rules, contextual + abuse reasoning, and canonical merge."""
    _ = input_hash
    warnings: list[str] = []
    tokens_in = 0
    tokens_out = 0
    cost_usd = 0.0

    with tenant_session(session_factory, tenant_id) as session:
        run = session.scalar(select(RunORM).where(RunORM.id == run_id).with_for_update())
        if run is None:
            raise NotFoundError(f"Run {run_id} was not found")

        if run.result_version_id is None:
            # No model version materialized yet (e.g., unit-level empty run); skip gracefully
            session.commit()
            return StageExecutionResult(
                outcome=StageExecutionOutcome.COMPLETED,
                counts={"threats_total": 0},
            )

        version = session.scalar(
            select(ModelVersionORM).where(ModelVersionORM.id == run.result_version_id)
        )
        if version is None:
            raise NotFoundError(f"Model version {run.result_version_id} was not found")

        project = session.scalar(select(ProjectORM).where(ProjectORM.id == run.project_id))
        if project is None:
            raise NotFoundError(f"Project {run.project_id} was not found")

        methodology = project.methodology or "stride"
        taxonomies = list(project.taxonomies or [])
        business_rules = list(project.business_rules or [])
        unconfirmed_model = bool(run.config.get("unconfirmed_model", not version.is_confirmed))

        # 0. Incremental baseline refresh: carry forward unchanged threats (FR-M-7)
        focus_node_keys: set[str] | None = None
        carried_threat_keys: set[str] = set()
        inc_meta: dict[str, object] | None = None
        if (
            run.baseline_version_id is not None
            and run.baseline_version_id != version.id
            and not bool(run.config.get("full_reanalysis", False))
        ):
            inc_res = prepare_incremental_refresh(
                session=session,
                project_id=project.id,
                baseline_version_id=run.baseline_version_id,
                target_version_id=version.id,
            )
            focus_node_keys = set(inc_res.dirty_node_keys)
            carried_threat_keys = set(inc_res.carried_threat_keys)
            inc_meta = {
                "baseline_version_id": str(run.baseline_version_id),
                "dirty_node_keys": list(inc_res.dirty_node_keys),
                "unchanged_node_keys": list(inc_res.unchanged_node_keys),
                "carried_threat_keys": list(inc_res.carried_threat_keys),
            }

        # 1. Deterministic rule engine + rule_pack_hash recorded onto runs.config
        cand_res = generate_candidates_for_run(
            session=session,
            run_id=run.id,
            version_id=version.id,
            include_learned_rules=settings.features.rule_learning,
        )
        all_candidates = [
            c for c in cand_res.candidates if c.canonical_threat_key not in carried_threat_keys
        ]

        node_rows = list(
            session.scalars(select(NodeORM).where(NodeORM.version_id == version.id)).all()
        )
        edge_rows = list(
            session.scalars(select(EdgeORM).where(EdgeORM.version_id == version.id)).all()
        )
        fact_rows = list(
            session.scalars(select(FactORM).where(FactORM.version_id == version.id)).all()
        )
        owner_ids = [
            *(n.id for n in node_rows),
            *(e.id for e in edge_rows),
            *(f.id for f in fact_rows),
        ]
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

        # Ensure candidates whose supporting facts are UNKNOWN get fallback node/edge evidence
        fallback_resolved_candidates = []
        node_by_id = {n.id: n for n in node_rows}
        edge_by_id = {e.id: e for e in edge_rows}
        for c in all_candidates:
            if not c.evidence:
                fb = (
                    ev_by_owner.get(("node", c.target_id), [])
                    if c.target_kind == "node" and c.target_id in node_by_id
                    else ev_by_owner.get(("edge", c.target_id), [])
                    if c.target_kind == "edge" and c.target_id in edge_by_id
                    else []
                )
                if not fb and c.target_links:
                    for lk_kind, lk_id in c.target_links:
                        fb = ev_by_owner.get((lk_kind, lk_id), [])
                        if fb:
                            break
                if fb:
                    c = c.model_copy(update={"evidence": list(fb)})
            fallback_resolved_candidates.append(c)
        all_candidates = fallback_resolved_candidates

        # 2. Contextual LLM reasoning & Abuse cases (deterministic fallback in rules-only)
        llm_setting_row = PlatformRepository(session).get_setting("llm")
        db_llm_cfg = (
            dict(llm_setting_row.value)
            if llm_setting_row is not None and isinstance(llm_setting_row.value, dict)
            else None
        )
        rules_cap = compute_rules_only_capabilities(
            settings,
            db_llm_config=db_llm_cfg,
            provider_override=provider,
        )
        llm_enabled = not rules_cap.rules_only_mode
        llm_rejected = 0
        llm_candidates_count = 0
        abuse_candidates_count = 0

        if llm_enabled:
            slices = build_reasoning_slices(
                nodes=node_rows,
                edges=edge_rows,
                facts=fact_rows,
                candidates=all_candidates,
                evidence_by_owner=ev_by_owner,
                max_excerpts=3,
                focus_node_keys=focus_node_keys,
            )
            gateway = LLMGateway(settings=settings, provider=provider)
            try:
                if slices:
                    ctx_out = run_contextual_reasoning(
                        gateway=gateway,
                        slices=slices,
                        nodes=node_rows,
                        edges=edge_rows,
                        facts=fact_rows,
                        evidence_by_owner=ev_by_owner,
                        methodology=methodology,
                        taxonomies=taxonomies,
                        run_id=run.id,
                        session=session,
                    )
                    tokens_in += ctx_out.tokens_in
                    tokens_out += ctx_out.tokens_out
                    cost_usd += ctx_out.cost_usd
                    llm_rejected += ctx_out.rejected_count
                    llm_candidates_count = len(ctx_out.candidates)
                    all_candidates.extend(ctx_out.candidates)

                    abuse_out = run_abuse_case_reasoning(
                        gateway=gateway,
                        business_rules=business_rules,
                        slices=slices,
                        nodes=node_rows,
                        edges=edge_rows,
                        facts=fact_rows,
                        evidence_by_owner=ev_by_owner,
                        run_id=run.id,
                        session=session,
                    )
                    tokens_in += abuse_out.tokens_in
                    tokens_out += abuse_out.tokens_out
                    cost_usd += abuse_out.cost_usd
                    llm_rejected += abuse_out.rejected_count
                    abuse_candidates_count = len(abuse_out.candidates)
                    all_candidates.extend(abuse_out.candidates)
            except ServiceUnavailableError:
                warnings.append("llm_unavailable_deterministic_only")
        else:
            warnings.append("llm_unavailable_deterministic_only")
            warnings.append("rules_only_mode")

        # Record framework + prompt + rules-only metadata on runs.config (NFR-7, FR-L-8)
        cfg = dict(run.config)
        cfg["methodology"] = methodology
        cfg["taxonomies"] = taxonomies
        cfg["rules_only"] = rules_cap.model_dump()
        if inc_meta is not None:
            cfg["incremental"] = inc_meta
        prompt_vers = dict(cfg.get("prompt_versions") or {})
        if llm_enabled:
            prompt_vers["P-THREAT-CONTEXT"] = "v1"
            if business_rules:
                prompt_vers["P-ABUSE-CASE"] = "v1"
        cfg["prompt_versions"] = prompt_vers
        run.config = cfg

        # 3. Canonical key merge & register persistence
        filtered_candidates = [
            c for c in all_candidates if c.canonical_threat_key not in carried_threat_keys
        ]
        merged = merge_threat_candidates(
            filtered_candidates,
            methodology=methodology,
            selected_taxonomies=taxonomies,
            unconfirmed_model=unconfirmed_model,
        )
        created_count, existing_count = persist_merged_threats(
            session=session,
            project_id=project.id,
            version_id=version.id,
            merged_threats=merged,
        )

        # Annotate regenerated threats matching a prior suppression candidate (FR-R-3)
        sup_matched = 0
        sup_rows = list(
            session.scalars(
                select(SuppressionCandidateORM).where(
                    SuppressionCandidateORM.project_id == project.id,
                    SuppressionCandidateORM.status == "candidate",
                )
            ).all()
        )
        if sup_rows:
            sup_by_key = {s.threat_key: s for s in sup_rows}
            ver_threats = list(
                session.scalars(select(ThreatORM).where(ThreatORM.version_id == version.id)).all()
            )
            for t_row in ver_threats:
                cand = sup_by_key.get(t_row.threat_key)
                if cand is None:
                    continue
                sup_matched += 1
                meta = dict(t_row.risk_override or {})
                meta["suppression_candidate"] = {
                    "candidate_id": str(cand.id),
                    "reason": cand.reason,
                    "source_threat_id": str(cand.source_threat_id)
                    if cand.source_threat_id
                    else None,
                    "source_version_id": str(cand.source_version_id)
                    if cand.source_version_id
                    else None,
                    "created_at": cand.created_at.isoformat(),
                }
                t_row.risk_override = meta
                has_tag = session.scalar(
                    select(ThreatTagORM).where(
                        ThreatTagORM.threat_id == t_row.id,
                        ThreatTagORM.scheme == "tmp",
                        ThreatTagORM.code == "suppression_candidate",
                    )
                )
                if has_tag is None:
                    session.add(
                        ThreatTagORM(
                            tenant_id=t_row.tenant_id,
                            threat_id=t_row.id,
                            scheme="tmp",
                            code="suppression_candidate",
                        )
                    )
        session.commit()

    _ = SourceType
    return StageExecutionResult(
        outcome=StageExecutionOutcome.COMPLETED,
        counts={
            "deterministic_candidates": len(cand_res.candidates),
            "llm_candidates": llm_candidates_count,
            "abuse_candidates": abuse_candidates_count,
            "llm_rejected": llm_rejected,
            "carried_forward": len(carried_threat_keys),
            "threats_created": created_count,
            "threats_existing": existing_count,
            "threats_total": len(merged) + len(carried_threat_keys),
            "suppression_candidates_matched": sup_matched,
        },
        tokens_in=tokens_in,
        tokens_out=tokens_out,
        cost_usd=cost_usd,
        warnings=warnings,
        result_version_id=version.id,
    )
