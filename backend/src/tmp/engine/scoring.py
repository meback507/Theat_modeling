"""Pipeline stage execution handler for `scoring` (Step 18).

Requirements: FR-T-6, FR-T-7, FR-T-10.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from tmp.core.common.capabilities import compute_rules_only_capabilities
from tmp.core.common.config import AppSettings
from tmp.core.common.db import system_session, tenant_session
from tmp.core.common.exceptions import NotFoundError, ServiceUnavailableError
from tmp.core.kb.importer import import_builtin_kb
from tmp.core.kb.orm import KBMappingORM, KBSourceORM
from tmp.core.llm.gateway import GatewayRequest, LLMGateway
from tmp.core.llm.prompts import DataBlock
from tmp.core.llm.providers import LLMProvider
from tmp.core.model.enums import EdgeType, FactStatus, Severity
from tmp.core.model.orm import (
    ControlAppliedORM,
    EdgeORM,
    EvidenceORM,
    FactORM,
    ModelVersionORM,
    NodeORM,
    ProjectORM,
    RunORM,
    ThreatFactORM,
    ThreatORM,
    ThreatTargetORM,
)
from tmp.core.model.platform_settings import load_effective_llm_settings
from tmp.core.model.risk import (
    RiskSettingsConfig,
    compute_deterministic_risk_score,
    compute_version_coverage_360_in_session,
    load_risk_settings_in_session,
)
from tmp.core.model.run_service import StageExecutionOutcome, StageExecutionResult
from tmp.engine.controls import compute_residual_risk, evaluate_threat_controls

_DEFAULT_LIKELIHOOD_BY_SEVERITY = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}
_DEFAULT_IMPACT_BY_SEVERITY = {
    Severity.CRITICAL: 5,
    Severity.HIGH: 4,
    Severity.MEDIUM: 3,
    Severity.LOW: 2,
    Severity.INFO: 1,
}


def _ensure_mitigations_kb(session_factory: sessionmaker[Session]) -> None:
    """Import built-in KB bundles (including `mitigations`) once using privileged system_session."""
    with system_session(session_factory) as sys_sess:
        exists = sys_sess.scalar(select(KBSourceORM.id).where(KBSourceORM.id == "mitigations"))
        if exists is None:
            import_builtin_kb(session=sys_sess)
            sys_sess.commit()


def _baseline_factors_for(
    *,
    threat: ThreatORM,
    project: ProjectORM,
    linked_facts: list[FactORM],
) -> tuple[int, int, dict[str, Any]]:
    base_sev = threat.risk_level or Severity.MEDIUM
    l_val = threat.likelihood or _DEFAULT_LIKELIHOOD_BY_SEVERITY.get(base_sev, 3)
    i_val = threat.impact or _DEFAULT_IMPACT_BY_SEVERITY.get(base_sev, 3)

    exposure = (project.exposure or "unknown").lower()
    if exposure == "internet":
        l_val = max(l_val, 4)
    sens = [str(s).lower() for s in (project.data_sensitivity or [])]
    if any(k in sens for k in {"pii", "pci", "phi", "credentials", "financial"}):
        i_val = max(i_val, 4)

    for fact in linked_facts:
        if (
            fact.key == "authz.object_level_check"
            and fact.value is False
            and fact.status == FactStatus.CONFIRMED
        ):
            l_val = max(l_val, 4)
        if fact.key == "deploy.exposure" and str(fact.value).lower() == "internet":
            exposure = "internet"
            l_val = max(l_val, 4)

    factors: dict[str, Any] = {
        "exposure": exposure,
        "skill_required": "low" if l_val >= 4 else "medium",
        "authn_required": "unknown",
        "data_class": ",".join(sens) if sens else "unknown",
        "scope": "multi_tenant" if i_val >= 4 else "single_service",
    }
    return l_val, i_val, factors


def _load_mitigation_standard_mappings(session: Session) -> dict[str, list[str]]:
    rows = list(
        session.scalars(select(KBMappingORM).where(KBMappingORM.from_source == "mitigations")).all()
    )
    out: dict[str, list[str]] = {}
    for row in rows:
        out.setdefault(row.from_code, []).append(f"{row.to_source}:{row.to_code}")
    for codes in out.values():
        codes.sort()
    return out


def execute_scoring_stage(
    *,
    session_factory: sessionmaker[Session],
    settings: AppSettings,
    tenant_id: uuid.UUID,
    run_id: uuid.UUID,
    input_hash: str,
    provider: LLMProvider | None = None,
) -> StageExecutionResult:
    """Score risk deterministically via P-RISK-FACTORS, evaluate controls, and build 360 matrix."""
    _ = input_hash
    _ensure_mitigations_kb(session_factory)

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
                counts={"threats_scored": 0},
            )

        version = session.scalar(
            select(ModelVersionORM).where(ModelVersionORM.id == run.result_version_id)
        )
        if version is None:
            raise NotFoundError(f"Model version {run.result_version_id} was not found")

        project = session.scalar(select(ProjectORM).where(ProjectORM.id == run.project_id))
        if project is None:
            raise NotFoundError(f"Project {run.project_id} was not found")

        risk_cfg: RiskSettingsConfig = load_risk_settings_in_session(session, tenant_id)
        catalog_standards = _load_mitigation_standard_mappings(session)

        threats = list(
            session.scalars(
                select(ThreatORM)
                .where(ThreatORM.version_id == version.id)
                .order_by(ThreatORM.created_at.asc(), ThreatORM.id.asc())
            ).all()
        )
        node_rows = list(
            session.scalars(select(NodeORM).where(NodeORM.version_id == version.id)).all()
        )
        edge_rows = list(
            session.scalars(select(EdgeORM).where(EdgeORM.version_id == version.id)).all()
        )
        fact_rows = list(
            session.scalars(select(FactORM).where(FactORM.version_id == version.id)).all()
        )

        # Index control nodes and protected targets via `protects` / `contains` edges or parent link
        control_node_ids = {n.id for n in node_rows if n.type == "control"}
        protected_by_control: dict[uuid.UUID, set[uuid.UUID]] = {}
        for edge in edge_rows:
            if edge.src_node_id in control_node_ids and edge.type in {
                EdgeType.PROTECTS,
                EdgeType.CONTAINS,
                EdgeType.CALL,
            }:
                protected_by_control.setdefault(edge.src_node_id, set()).add(edge.dst_node_id)
        for node in node_rows:
            if node.id in control_node_ids and node.parent_node_id is not None:
                protected_by_control.setdefault(node.id, set()).add(node.parent_node_id)

        facts_by_id = {f.id: f for f in fact_rows}
        node_facts_tuples: list[tuple[uuid.UUID, uuid.UUID, str, Any, FactStatus]] = []
        control_node_fact_tuples: list[tuple[set[uuid.UUID], uuid.UUID, str, Any, FactStatus]] = []
        for f in fact_rows:
            if f.subject_kind == "node":
                node_facts_tuples.append((f.subject_id, f.id, f.key, f.value, f.status))
                if f.subject_id in control_node_ids or f.key == "control.present":
                    covered = set(protected_by_control.get(f.subject_id, set()))
                    control_node_fact_tuples.append((covered, f.id, f.key, f.value, f.status))

        threat_ids = [t.id for t in threats]
        targets_by_threat: dict[uuid.UUID, list[uuid.UUID]] = {}
        facts_by_threat: dict[uuid.UUID, list[FactORM]] = {}
        controls_by_threat: dict[uuid.UUID, dict[str, ControlAppliedORM]] = {}
        ev_by_threat: dict[uuid.UUID, list[EvidenceORM]] = {}

        if threat_ids:
            for tgt in session.scalars(
                select(ThreatTargetORM).where(
                    ThreatTargetORM.threat_id.in_(threat_ids),
                    ThreatTargetORM.target_kind == "node",
                )
            ).all():
                targets_by_threat.setdefault(tgt.threat_id, []).append(tgt.target_id)
            for tlink in session.scalars(
                select(ThreatFactORM).where(ThreatFactORM.threat_id.in_(threat_ids))
            ).all():
                frow = facts_by_id.get(tlink.fact_id)
                if frow is not None:
                    facts_by_threat.setdefault(tlink.threat_id, []).append(frow)
            for ctrl in session.scalars(
                select(ControlAppliedORM).where(ControlAppliedORM.threat_id.in_(threat_ids))
            ).all():
                controls_by_threat.setdefault(ctrl.threat_id, {})[ctrl.control_id] = ctrl
            for ev in session.scalars(
                select(EvidenceORM).where(
                    EvidenceORM.owner_kind == "threat",
                    EvidenceORM.owner_id.in_(threat_ids),
                )
            ).all():
                ev_by_threat.setdefault(ev.owner_id, []).append(ev)

        eff_settings, db_llm_cfg = load_effective_llm_settings(session, settings)
        rules_cap = compute_rules_only_capabilities(
            eff_settings,
            db_llm_config=db_llm_cfg,
            provider_override=provider,
        )
        llm_enabled = not rules_cap.rules_only_mode
        gateway = LLMGateway(settings=eff_settings, provider=provider) if llm_enabled else None
        if not llm_enabled:
            warnings.append("llm_unavailable_deterministic_only")

        controls_evaluated = 0
        controls_present = 0
        llm_used_successfully = False
        llm_failed_warned = False

        project_context_str = json.dumps(
            {
                "exposure": project.exposure or "unknown",
                "data_sensitivity": list(project.data_sensitivity or []),
                "threat_actors": list(project.threat_actors or []),
                "compliance": list(project.compliance or []),
            },
            sort_keys=True,
        )

        inc_cfg = run.config.get("incremental") if isinstance(run.config, dict) else None
        carried_keys = (
            set(inc_cfg.get("carried_threat_keys") or []) if isinstance(inc_cfg, dict) else set()
        )

        for threat in threats:
            linked_facts = facts_by_threat.get(threat.id, [])
            if threat.risk_override and isinstance(threat.risk_override, dict):
                ovr = threat.risk_override
                l_val = int(ovr.get("likelihood", threat.likelihood or 3))
                i_val = int(ovr.get("impact", threat.impact or 3))
                fac_dict = dict(ovr.get("factors") or {})
                scored = compute_deterministic_risk_score(
                    settings=risk_cfg, likelihood=l_val, impact=i_val, factors=fac_dict
                )
                threat.likelihood = scored.likelihood
                threat.impact = scored.impact
                threat.risk_score = scored.risk_score
                threat.risk_level = scored.risk_level
                base_risk_level = scored.risk_level
            elif (
                threat.threat_key in carried_keys
                and threat.risk_score is not None
                and threat.risk_level is not None
            ):
                # Carried-forward unchanged threat keeps baseline risk without LLM re-call
                base_risk_level = threat.risk_level
            else:
                l_val, i_val, factors = _baseline_factors_for(
                    threat=threat, project=project, linked_facts=linked_facts
                )
                rationale_parts: list[str] = []

                if gateway is not None:
                    ev_blocks = [
                        DataBlock(
                            kind=ev.kind,
                            ref=ev.ref,
                            start_line=(ev.range or {}).get("start_line")
                            if isinstance(ev.range, dict)
                            else None,
                            end_line=(ev.range or {}).get("end_line")
                            if isinstance(ev.range, dict)
                            else None,
                            content=ev.excerpt_redacted or ev.ref,
                        )
                        for ev in ev_by_threat.get(threat.id, [])[:3]
                    ]
                    facts_str = json.dumps(
                        [
                            {"key": f.key, "value": f.value, "status": f.status.value}
                            for f in linked_facts[:6]
                        ],
                        sort_keys=True,
                    )
                    try:
                        outcome = gateway.invoke(
                            GatewayRequest(
                                prompt_id="P-RISK-FACTORS",
                                prompt_version="v1",
                                variables={
                                    "threat": json.dumps(
                                        {
                                            "threat_key": threat.threat_key,
                                            "title": threat.title,
                                            "scenario": threat.scenario[:400],
                                            "layer": threat.layer.value,
                                        },
                                        sort_keys=True,
                                    ),
                                    "project_context": project_context_str,
                                    "facts": facts_str,
                                },
                                data_blocks=ev_blocks,
                                run_id=run.id,
                                stage="scoring",
                            ),
                            session=session,
                        )
                        tokens_in += outcome.tokens_in
                        tokens_out += outcome.tokens_out
                        cost_usd += outcome.cost_usd
                        if outcome.status == "ok":
                            llm_used_successfully = True
                            l_obj = outcome.data.get("likelihood") or {}
                            i_obj = outcome.data.get("impact") or {}
                            if isinstance(l_obj, dict) and isinstance(i_obj, dict):
                                l_val = int(l_obj.get("value", l_val))
                                i_val = int(i_obj.get("value", i_val))
                                factors.update(dict(l_obj.get("factors") or {}))
                                factors.update(dict(i_obj.get("factors") or {}))
                                if l_obj.get("rationale"):
                                    rationale_parts.append(f"L: {l_obj['rationale']}")
                                if i_obj.get("rationale"):
                                    rationale_parts.append(f"I: {i_obj['rationale']}")
                    except ServiceUnavailableError:
                        if not llm_failed_warned:
                            warnings.append("llm_unavailable_deterministic_only")
                            llm_failed_warned = True

                scored = compute_deterministic_risk_score(
                    settings=risk_cfg, likelihood=l_val, impact=i_val, factors=factors
                )
                threat.likelihood = scored.likelihood
                threat.impact = scored.impact
                threat.risk_score = scored.risk_score
                threat.risk_level = scored.risk_level
                threat.risk_factors = factors
                if rationale_parts:
                    threat.risk_rationale = " | ".join(rationale_parts)[:600]
                base_risk_level = scored.risk_level

            # FR-T-7: Evaluate mapped controls & residual risk
            existing_map = controls_by_threat.get(threat.id, {})
            assessments = evaluate_threat_controls(
                threat_weakness_class=threat.weakness_class,
                threat_layer=threat.layer,
                existing_control_ids=existing_map.keys(),
                target_node_ids=targets_by_threat.get(threat.id, ()),
                node_facts=node_facts_tuples,
                control_node_facts=control_node_fact_tuples,
                catalog_standards=catalog_standards,
            )
            for item in assessments:
                controls_evaluated += 1
                if item.status == "present":
                    controls_present += 1
                row = existing_map.get(item.control_id)
                if row is None:
                    session.add(
                        ControlAppliedORM(
                            tenant_id=tenant_id,
                            threat_id=threat.id,
                            control_id=item.control_id,
                            status=item.status,
                            evidence_fact_id=item.evidence_fact_id,
                        )
                    )
                else:
                    row.status = item.status
                    row.evidence_fact_id = item.evidence_fact_id

            threat.residual_risk = compute_residual_risk(base_risk_level, assessments)

        # FR-T-10: Merge 360 layer coverage matrix inside coverage_report (keep tier percentages)
        cov360 = compute_version_coverage_360_in_session(session=session, version_id=version.id)
        updated_cov = dict(version.coverage_report or {})
        updated_cov["layer_matrix"] = cov360.model_dump(mode="json")
        version.coverage_report = updated_cov

        if llm_used_successfully:
            cfg = dict(run.config)
            prompt_vers = dict(cfg.get("prompt_versions") or {})
            prompt_vers["P-RISK-FACTORS"] = "v1"
            cfg["prompt_versions"] = prompt_vers
            run.config = cfg

        session.commit()

    return StageExecutionResult(
        outcome=StageExecutionOutcome.COMPLETED,
        counts={
            "threats_scored": len(threats),
            "controls_evaluated": controls_evaluated,
            "controls_present": controls_present,
            "layers_assessed": cov360.layers_assessed,
            "layers_not_assessed": cov360.layers_not_assessed,
        },
        tokens_in=tokens_in,
        tokens_out=tokens_out,
        cost_usd=cost_usd,
        warnings=warnings,
        result_version_id=version.id,
    )
