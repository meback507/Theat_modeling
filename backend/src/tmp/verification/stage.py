"""Pipeline stage execution handler for `verifying` (Step 17).

Requirements: FR-V-1, FR-V-2, FR-V-3, FR-V-6, FR-V-7.
"""

from __future__ import annotations

import tempfile
import uuid
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from tmp.core.common.capabilities import compute_rules_only_capabilities
from tmp.core.common.config import AppSettings
from tmp.core.common.db import tenant_session
from tmp.core.common.exceptions import NotFoundError
from tmp.core.common.ids import uuid7
from tmp.core.common.storage import ArtifactStore, FilesystemArtifactStore
from tmp.core.llm.gateway import LLMGateway
from tmp.core.llm.providers import LLMProvider
from tmp.core.model.enums import FactStatus, ThreatState, VerificationState
from tmp.core.model.orm import (
    EvidenceORM,
    FactORM,
    GateItemORM,
    InputORM,
    ModelVersionORM,
    NodeORM,
    RunInputORM,
    RunORM,
    ThreatFactORM,
    ThreatORM,
    ThreatTargetORM,
)
from tmp.core.model.repos_identity import PlatformRepository
from tmp.core.model.run_service import StageExecutionOutcome, StageExecutionResult
from tmp.verification.checks import (
    FactSnapshotForCheck,
    detect_cross_source_conflicts,
    detect_fact_contradictions,
    evaluate_stability_verdicts,
)
from tmp.verification.evidence_checker import (
    EvidenceSourceIndex,
    extract_diagram_identifiers,
)
from tmp.verification.hybrid import reconcile_version_hybrid_drift_in_session
from tmp.verification.verifier import sample_threat_stability, verify_threat_record

_TERMINAL_STATES = {
    ThreatState.ACCEPTED,
    ThreatState.REJECTED,
    ThreatState.MITIGATED,
    ThreatState.RISK_ACCEPTED,
}


def _resolve_workspace_candidate(settings: AppSettings, run_id: uuid.UUID) -> Path | None:
    base = (
        Path(settings.ingest_limits.workspace_root).resolve()
        if settings.ingest_limits.workspace_root.strip()
        else Path(tempfile.gettempdir()) / "tmp_workspaces"
    )
    candidate = base / str(run_id)
    return candidate if candidate.is_dir() else None


def _build_stage_source_index(
    *,
    session: Session,
    settings: AppSettings,
    run: RunORM,
    version_id: uuid.UUID,
    artifact_store: ArtifactStore,
) -> EvidenceSourceIndex:
    ws_dir = _resolve_workspace_candidate(settings, run.id)
    node_rows = list(session.scalars(select(NodeORM).where(NodeORM.version_id == version_id)).all())
    diagram_elems: set[str] = set()
    for node in node_rows:
        diagram_elems.add(node.stable_key)
        diagram_elems.add(node.name)
        diagram_elems.add(str(node.id))

    doc_refs: set[str] = set()
    ans_refs: set[str] = set()
    input_ids: set[uuid.UUID] = set()

    attached_inputs = list(
        session.scalars(
            select(InputORM)
            .join(RunInputORM, RunInputORM.input_id == InputORM.id)
            .where(RunInputORM.run_id == run.id)
        ).all()
    )
    project_inputs = list(
        session.scalars(select(InputORM).where(InputORM.project_id == run.project_id)).all()
    )
    seen_inputs = {row.id: row for row in [*project_inputs, *attached_inputs]}

    index = EvidenceSourceIndex.from_workspace_and_elements(
        workspace_dir=ws_dir,
        diagram_elements=diagram_elems,
        document_refs=doc_refs,
        answer_refs=ans_refs,
        input_ids=seen_inputs.keys(),
    )

    for inp in seen_inputs.values():
        input_ids.add(inp.id)
        index.input_ids.add(inp.id)
        filename = str((inp.meta or {}).get("filename", "")).strip()
        if inp.kind == "document" and filename:
            index.document_refs.add(filename)
        if not artifact_store.exists(inp.storage_uri):
            continue
        payload = artifact_store.get_bytes(inp.storage_uri)
        if inp.kind == "zip" or (inp.kind == "iac" and payload.startswith(b"PK\x03\x04")):
            index.add_zip_bytes(payload)
        elif inp.kind == "iac" and filename:
            index.add_text_file(filename, payload.decode("utf-8", errors="replace"))
        elif inp.kind == "diagram" and filename:
            text = payload.decode("utf-8", errors="replace")
            index.diagram_texts[filename] = text
            for ident in extract_diagram_identifiers(text):
                index.diagram_elements.add(ident)
                index.diagram_elements.add(f"{filename}#{ident}")
        elif inp.kind == "document" and filename:
            index.document_refs.add(filename)
            if not filename.lower().endswith((".pdf", ".png", ".jpg", ".jpeg")):
                index.add_text_file(filename, payload.decode("utf-8", errors="replace"))

    return index


def execute_verifying_stage(
    *,
    session_factory: sessionmaker[Session],
    settings: AppSettings,
    tenant_id: uuid.UUID,
    run_id: uuid.UUID,
    input_hash: str,
    provider: LLMProvider | None = None,
    artifact_store: ArtifactStore | None = None,
) -> StageExecutionResult:
    """Verify cited evidence, run P-VERIFY-THREAT, propagate confidence, and sanitize text."""
    _ = input_hash
    store = artifact_store or FilesystemArtifactStore(artifact_uri=settings.artifact_uri)
    warnings: list[str] = []
    tokens_in = 0
    tokens_out = 0
    cost_usd = 0.0

    with tenant_session(session_factory, tenant_id) as session:
        run = session.scalar(select(RunORM).where(RunORM.id == run_id).with_for_update())
        if run is None:
            raise NotFoundError(f"Run {run_id} was not found")

        if run.result_version_id is None:
            session.commit()
            return StageExecutionResult(
                outcome=StageExecutionOutcome.COMPLETED,
                counts={"threats_checked": 0},
            )

        version = session.scalar(
            select(ModelVersionORM).where(ModelVersionORM.id == run.result_version_id)
        )
        if version is None:
            raise NotFoundError(f"Model version {run.result_version_id} was not found")

        hybrid_report = reconcile_version_hybrid_drift_in_session(
            session,
            version_id=version.id,
            project_id=run.project_id,
            emit_alerts=(run.approach == "hybrid"),
        )
        if hybrid_report.drift_count > 0:
            warnings.append("design_vs_code_drift_detected")

        threats = list(
            session.scalars(
                select(ThreatORM)
                .where(ThreatORM.version_id == version.id)
                .order_by(ThreatORM.created_at.asc(), ThreatORM.id.asc())
            ).all()
        )
        if not threats:
            session.commit()
            return StageExecutionResult(
                outcome=StageExecutionOutcome.COMPLETED,
                counts={
                    "threats_checked": 0,
                    "hybrid_drift_count": hybrid_report.drift_count,
                },
                warnings=warnings,
                result_version_id=version.id,
            )

        threat_ids = [t.id for t in threats]
        ev_by_threat: dict[uuid.UUID, list[EvidenceORM]] = {}
        for ev in session.scalars(
            select(EvidenceORM).where(
                EvidenceORM.owner_kind == "threat",
                EvidenceORM.owner_id.in_(threat_ids),
            )
        ).all():
            ev_by_threat.setdefault(ev.owner_id, []).append(ev)

        fact_links = list(
            session.scalars(
                select(ThreatFactORM).where(ThreatFactORM.threat_id.in_(threat_ids))
            ).all()
        )
        fact_ids_all = {link.fact_id for link in fact_links}
        facts_by_id: dict[uuid.UUID, FactORM] = {}
        if fact_ids_all:
            for fact in session.scalars(select(FactORM).where(FactORM.id.in_(fact_ids_all))).all():
                facts_by_id[fact.id] = fact

        facts_by_threat: dict[uuid.UUID, list[FactORM]] = {}
        for link in fact_links:
            f_row = facts_by_id.get(link.fact_id)
            if f_row is not None:
                facts_by_threat.setdefault(link.threat_id, []).append(f_row)

        target_nodes_by_threat: dict[uuid.UUID, list[uuid.UUID]] = {}
        for tgt in session.scalars(
            select(ThreatTargetORM).where(
                ThreatTargetORM.threat_id.in_(threat_ids),
                ThreatTargetORM.target_kind == "node",
            )
        ).all():
            target_nodes_by_threat.setdefault(tgt.threat_id, []).append(tgt.target_id)

        existing_gate_reasons = {
            row.reason.split(":", 2)[:2][1]
            if row.reason.startswith("verifier_contradicted:")
            else row.reason
            for row in session.scalars(
                select(GateItemORM).where(
                    GateItemORM.version_id == version.id,
                    GateItemORM.state == "open",
                )
            ).all()
        }

        source_index = _build_stage_source_index(
            session=session,
            settings=settings,
            run=run,
            version_id=version.id,
            artifact_store=store,
        )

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
        gateway = LLMGateway(settings=settings, provider=provider) if llm_enabled else None
        if not llm_enabled:
            warnings.append("llm_unavailable_deterministic_only")
            warnings.append("rules_only_mode")

        # FR-V-4 (cross-source conflicts) & FR-V-8 (fact contradictions) across all version facts
        all_version_facts = list(
            session.scalars(select(FactORM).where(FactORM.version_id == version.id)).all()
        )
        all_fact_ids = [f.id for f in all_version_facts]
        origins_by_fact: dict[uuid.UUID, list[str]] = {}
        if all_fact_ids:
            for fev in session.scalars(
                select(EvidenceORM).where(
                    EvidenceORM.owner_kind == "fact",
                    EvidenceORM.owner_id.in_(all_fact_ids),
                )
            ).all():
                origins_by_fact.setdefault(fev.owner_id, []).append(fev.kind)

        fact_snapshots = [
            FactSnapshotForCheck(
                id=f.id,
                subject_kind=f.subject_kind,
                subject_id=f.subject_id,
                key=f.key,
                value=f.value,
                source_type=f.source_type,
                origins=tuple(
                    f"{f.source_type.value}:{okind}"
                    for okind in (origins_by_fact.get(f.id) or ["none"])
                ),
                status=f.status,
            )
            for f in all_version_facts
        ]
        cross_conflicts = detect_cross_source_conflicts(fact_snapshots)
        fact_contradictions = detect_fact_contradictions(fact_snapshots)

        conflicting_fact_ids: set[uuid.UUID] = set()
        gate_items_opened = 0

        for conflict in cross_conflicts:
            conflicting_fact_ids.update(conflict.affected_fact_ids)
            if conflict.gate_reason not in existing_gate_reasons:
                session.add(
                    GateItemORM(
                        id=uuid7(),
                        tenant_id=tenant_id,
                        run_id=run.id,
                        version_id=version.id,
                        fact_id=conflict.affected_fact_ids[0]
                        if conflict.affected_fact_ids
                        else None,
                        node_id=conflict.subject_id if conflict.subject_kind == "node" else None,
                        reason=conflict.gate_reason[:300],
                        priority=0.90,
                        state="open",
                    )
                )
                existing_gate_reasons.add(conflict.gate_reason)
                gate_items_opened += 1

        for contra in fact_contradictions:
            conflicting_fact_ids.update(contra.affected_fact_ids)
            if contra.gate_reason not in existing_gate_reasons:
                session.add(
                    GateItemORM(
                        id=uuid7(),
                        tenant_id=tenant_id,
                        run_id=run.id,
                        version_id=version.id,
                        fact_id=contra.affected_fact_ids[0] if contra.affected_fact_ids else None,
                        node_id=contra.subject_id if contra.subject_kind == "node" else None,
                        reason=contra.gate_reason[:300],
                        priority=0.92,
                        state="open",
                    )
                )
                existing_gate_reasons.add(contra.gate_reason)
                gate_items_opened += 1

        verified_cnt = 0
        plausible_cnt = 0
        needs_info_cnt = 0
        blocked_cnt = 0
        contradicted_cnt = len(fact_contradictions)
        llm_failed_warned = False
        llm_used_successfully = False
        unstable_cnt = 0

        stability_candidates: list[tuple[ThreatORM, list[str], str]] = []

        inc_cfg = run.config.get("incremental") if isinstance(run.config, dict) else None
        carried_keys = (
            set(inc_cfg.get("carried_threat_keys") or []) if isinstance(inc_cfg, dict) else set()
        )
        raw_sample_size = (
            run.config.get("stability_sample_size") if isinstance(run.config, dict) else None
        )
        if raw_sample_size is None and db_llm_cfg is not None:
            raw_sample_size = db_llm_cfg.get("stability_sample_size")
        stability_sample_size = int(
            raw_sample_size if raw_sample_size is not None else settings.llm.stability_sample_size
        )

        for threat in threats:
            linked_facts = facts_by_threat.get(threat.id, [])
            sup_confidences = [float(f.confidence) for f in linked_facts]
            sup_statuses: list[FactStatus] = [f.status for f in linked_facts]
            conditions = [f"{f.key}={json_repr(f.value)}" for f in linked_facts[:4]] or [
                f"Evidence substantiates: {threat.title}"
            ]
            # Unchanged carried-forward threats do not re-invoke LLM P-VERIFY-THREAT (FR-M-7)
            threat_gw = None if threat.threat_key in carried_keys else gateway

            decision = verify_threat_record(
                threat_key=threat.threat_key,
                title=threat.title,
                scenario=threat.scenario,
                evidence=ev_by_threat.get(threat.id, []),
                current_confidence=float(threat.confidence),
                current_state=threat.state,
                supporting_fact_confidences=sup_confidences,
                supporting_fact_statuses=sup_statuses,
                required_conditions=conditions,
                source_index=source_index,
                gateway=threat_gw,
                run_id=run.id,
                session=session,
                risk_rationale=threat.risk_rationale,
            )

            threat.title = decision.sanitized_title
            threat.scenario = decision.sanitized_scenario
            if decision.sanitized_rationale is not None:
                threat.risk_rationale = decision.sanitized_rationale
            threat.confidence = decision.confidence
            effective_verif = decision.verification
            effective_state = decision.state

            # Downgrade threats backed by conflicting or contradictory facts to NEEDS_INFO
            if any(f.id in conflicting_fact_ids for f in linked_facts):
                effective_verif = VerificationState.NEEDS_INFO
                if effective_state not in _TERMINAL_STATES:
                    effective_state = ThreatState.NEEDS_INFO

            threat.verification = effective_verif
            threat.state = effective_state

            tokens_in += decision.tokens_in
            tokens_out += decision.tokens_out
            cost_usd += decision.cost_usd
            if decision.llm_called and not decision.llm_failed:
                llm_used_successfully = True
                if (
                    decision.llm_verdict is not None
                    and not decision.blocked
                    and threat.threat_key not in carried_keys
                ):
                    stability_candidates.append((threat, conditions, decision.llm_verdict))
            if decision.llm_failed and not llm_failed_warned:
                warnings.append("llm_unavailable_deterministic_only")
                llm_failed_warned = True

            if decision.blocked:
                blocked_cnt += 1
            if decision.contradicted:
                contradicted_cnt += 1
            if effective_verif == VerificationState.VERIFIED:
                verified_cnt += 1
            elif effective_verif == VerificationState.PLAUSIBLE:
                plausible_cnt += 1
            else:
                needs_info_cnt += 1

            if (
                decision.open_gate_item
                and decision.gate_reason
                and threat.threat_key not in existing_gate_reasons
            ):
                primary_fact_id = linked_facts[0].id if linked_facts else None
                node_targets = target_nodes_by_threat.get(threat.id, [])
                primary_node_id = node_targets[0] if node_targets else None
                session.add(
                    GateItemORM(
                        id=uuid7(),
                        tenant_id=tenant_id,
                        run_id=run.id,
                        version_id=version.id,
                        fact_id=primary_fact_id,
                        node_id=primary_node_id,
                        reason=decision.gate_reason,
                        priority=0.95,
                        state="open",
                    )
                )
                existing_gate_reasons.add(threat.threat_key)
                gate_items_opened += 1

        # FR-V-5: Optional alternate-seed stability check on sampled non-carried threats
        if gateway is not None and stability_sample_size > 0 and stability_candidates:
            sampled = sorted(stability_candidates, key=lambda item: item[0].threat_key)[
                :stability_sample_size
            ]
            for s_threat, s_conds, p1_verdict in sampled:
                p2_verdict, st_in, st_out, st_cost = sample_threat_stability(
                    threat_key=s_threat.threat_key,
                    title=s_threat.title,
                    scenario=s_threat.scenario,
                    evidence=ev_by_threat.get(s_threat.id, []),
                    required_conditions=s_conds,
                    source_index=source_index,
                    gateway=gateway,
                    run_id=run.id,
                    session=session,
                )
                tokens_in += st_in
                tokens_out += st_out
                cost_usd += st_cost
                if p2_verdict is None:
                    continue
                stability = evaluate_stability_verdicts(
                    threat_id=s_threat.id,
                    pass1_verdict=p1_verdict,
                    pass2_verdict=p2_verdict,
                    sample_seed=42,
                    temperature=0.35,
                )
                meta = dict(s_threat.risk_override or {})
                meta["stability"] = {
                    "stable": stability.stable,
                    "pass1_verdict": stability.pass1_verdict,
                    "pass2_verdict": stability.pass2_verdict,
                    "sample_seed": stability.sample_seed,
                    "temperature": stability.temperature,
                }
                s_threat.risk_override = meta
                if not stability.stable:
                    unstable_cnt += 1

        if unstable_cnt > 0:
            warnings.append("unstable_threats_detected")

        cfg = dict(run.config)
        cfg["rules_only"] = rules_cap.model_dump()
        if llm_used_successfully:
            prompt_vers = dict(cfg.get("prompt_versions") or {})
            prompt_vers["P-VERIFY-THREAT"] = "v1"
            cfg["prompt_versions"] = prompt_vers
        run.config = cfg

        session.commit()

    return StageExecutionResult(
        outcome=StageExecutionOutcome.COMPLETED,
        counts={
            "threats_checked": len(threats),
            "verified": verified_cnt,
            "plausible": plausible_cnt,
            "needs_info": needs_info_cnt,
            "blocked_invalid_evidence": blocked_cnt,
            "contradicted": contradicted_cnt,
            "cross_source_conflicts": len(cross_conflicts),
            "contradictions": len(fact_contradictions),
            "unstable_threats": unstable_cnt,
            "gate_items_opened": gate_items_opened,
            "hybrid_drift_count": hybrid_report.drift_count,
        },
        tokens_in=tokens_in,
        tokens_out=tokens_out,
        cost_usd=cost_usd,
        warnings=warnings,
        result_version_id=version.id,
    )


def json_repr(value: object) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "unknown"
    return str(value)
