"""PASTA 7-stage methodology workflow mapping and summary builder (FR-T-12)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from pydantic import BaseModel, Field


class PastaStageDefinition(BaseModel):
    """Canonical PASTA methodology stage metadata."""

    stage_number: int
    stage_id: str
    code: str
    title: str
    objective: str


PASTA_STAGE_DEFINITIONS: tuple[PastaStageDefinition, ...] = (
    PastaStageDefinition(
        stage_number=1,
        stage_id="pasta_1_objectives",
        code="Stage1",
        title="Define Business Objectives",
        objective="Capture business invariants, sensitive data classes, and compliance drivers.",
    ),
    PastaStageDefinition(
        stage_number=2,
        stage_id="pasta_2_technical_scope",
        code="Stage2",
        title="Define Technical Scope",
        objective="Inventory application components, AI modules, datastores, and runtime hosts.",
    ),
    PastaStageDefinition(
        stage_number=3,
        stage_id="pasta_3_application_decomposition",
        code="Stage3",
        title="Decompose Application",
        objective="Map entry points, trust boundaries, actors, and data flows.",
    ),
    PastaStageDefinition(
        stage_number=4,
        stage_id="pasta_4_threat_analysis",
        code="Stage4",
        title="Threat Analysis",
        objective="Correlate ATT&CK, ATLAS, OWASP, and STRIDE threat scenarios to assets.",
    ),
    PastaStageDefinition(
        stage_number=5,
        stage_id="pasta_5_vulnerability_analysis",
        code="Stage5",
        title="Vulnerability & Weakness Analysis",
        objective="Bind CWE/CAPEC weaknesses, code sinks, and missing security facts.",
    ),
    PastaStageDefinition(
        stage_number=6,
        stage_id="pasta_6_attack_modeling",
        code="Stage6",
        title="Attack Modeling & Attack Trees",
        objective="Build grounded exploit preconditions and abuse/attack tree paths.",
    ),
    PastaStageDefinition(
        stage_number=7,
        stage_id="pasta_7_risk_impact",
        code="Stage7",
        title="Risk & Impact Analysis",
        objective="Evaluate risk, verified controls, and compensating countermeasures.",
    ),
)

_STAGE_BY_CODE: dict[str, PastaStageDefinition] = {s.code: s for s in PASTA_STAGE_DEFINITIONS}


class PastaStageSummary(BaseModel):
    """Populated PASTA stage summary for a model version."""

    stage_number: int
    stage_id: str
    code: str
    title: str
    objective: str
    element_count: int = 0
    threat_count: int = 0
    highlights: list[str] = Field(default_factory=list)
    threat_keys: list[str] = Field(default_factory=list)


class PastaWorkflowPlan(BaseModel):
    """Full 7-stage PASTA workflow view derived deterministically from model version state."""

    methodology: str
    stages: list[PastaStageSummary] = Field(default_factory=list)


def classify_threat_pasta_stage(
    *,
    layer: str | None = None,
    tags: Sequence[tuple[str, str]] = (),
    attack_vector: str = "",
    weakness_class: str = "",
    has_controls: bool = False,
) -> PastaStageDefinition:
    """Assign a threat deterministically to its primary PASTA workflow stage."""
    schemes = {s.upper() for s, _ in tags}
    if has_controls:
        return _STAGE_BY_CODE["Stage7"]
    if "abuse" in attack_vector.lower() or "chain" in attack_vector.lower() or "CAPEC" in schemes:
        return _STAGE_BY_CODE["Stage6"]
    if "CWE" in schemes or weakness_class.lower().startswith("cwe-"):
        return _STAGE_BY_CODE["Stage5"]
    if schemes & {"ATT&CK", "ATT&CK-CLOUD", "ATLAS", "OWASP-LLM", "OWASP-API"}:
        return _STAGE_BY_CODE["Stage4"]
    if layer == "business_context":
        return _STAGE_BY_CODE["Stage1"]
    return _STAGE_BY_CODE["Stage4"]


def build_pasta_workflow_plan(
    *,
    methodology: str,
    nodes: Sequence[Mapping[str, Any]],
    edges: Sequence[Mapping[str, Any]],
    facts: Sequence[Mapping[str, Any]],
    threats: Sequence[Mapping[str, Any]],
) -> PastaWorkflowPlan:
    """Organize version nodes, edges, facts, and threats across PASTA Stages 1-7."""
    buckets: dict[int, PastaStageSummary] = {
        s.stage_number: PastaStageSummary(
            stage_number=s.stage_number,
            stage_id=s.stage_id,
            code=s.code,
            title=s.title,
            objective=s.objective,
        )
        for s in PASTA_STAGE_DEFINITIONS
    }

    # Stage 1: Business context facts & data classifications
    for fact in facts:
        fkey = str(fact.get("key") or "")
        flayer = str(fact.get("layer") or "")
        if flayer == "business_context" or fkey in {"biz.invariant", "data.classes"}:
            buckets[1].element_count += 1
            if len(buckets[1].highlights) < 5:
                buckets[1].highlights.append(f"{fkey}={fact.get('value')}")

    # Stage 2: Technical scope (components, datastores, env_items, AI components)
    for node in nodes:
        ntype = str(node.get("type") or "")
        nname = str(node.get("name") or node.get("stable_key") or "")
        if ntype in {"component", "datastore", "env_item", "external_system"}:
            buckets[2].element_count += 1
            if len(buckets[2].highlights) < 6 and nname:
                buckets[2].highlights.append(nname)
        elif ntype in {"trust_boundary", "actor"} or "endpoint" in ntype:
            buckets[3].element_count += 1
            if len(buckets[3].highlights) < 6 and nname:
                buckets[3].highlights.append(nname)

    for _edge in edges:
        buckets[3].element_count += 1

    # Stages 4-7: Threat analysis, vulnerabilities, attack modeling, and risk controls
    for th in threats:
        t_layer = str(th.get("layer") or "")
        t_vec = str(th.get("attack_vector") or "")
        t_wk = str(th.get("weakness_class") or "")
        t_key = str(th.get("threat_key") or th.get("id") or "")
        t_title = str(th.get("title") or t_key)
        raw_tags = th.get("tags") or []
        tag_pairs: list[tuple[str, str]] = []
        for tg in raw_tags:
            if isinstance(tg, dict):
                tag_pairs.append((str(tg.get("scheme") or ""), str(tg.get("code") or "")))
            elif isinstance(tg, tuple) and len(tg) == 2:
                tag_pairs.append((str(tg[0]), str(tg[1])))

        # Always register threats in Stage 4 threat analysis, Stage 6 attack trees, and Stage 7 risk
        buckets[4].threat_count += 1
        if t_key and t_key not in buckets[4].threat_keys:
            buckets[4].threat_keys.append(t_key)
        if len(buckets[4].highlights) < 6:
            buckets[4].highlights.append(t_title)

        primary = classify_threat_pasta_stage(
            layer=t_layer,
            tags=tag_pairs,
            attack_vector=t_vec,
            weakness_class=t_wk,
            has_controls=int(th.get("control_count") or 0) > 0,
        )
        if primary.stage_number == 5 or any(s.upper() in {"CWE", "CAPEC"} for s, _ in tag_pairs):
            buckets[5].threat_count += 1
            if t_key and t_key not in buckets[5].threat_keys:
                buckets[5].threat_keys.append(t_key)
            if len(buckets[5].highlights) < 6 and t_wk:
                buckets[5].highlights.append(f"{t_wk}: {t_title}")

        buckets[6].threat_count += 1
        if t_key and t_key not in buckets[6].threat_keys:
            buckets[6].threat_keys.append(t_key)
        if len(buckets[6].highlights) < 6:
            buckets[6].highlights.append(f"Attack tree ready: {t_title}")

        if int(th.get("control_count") or 0) > 0 or th.get("risk_level"):
            buckets[7].threat_count += 1
            if t_key and t_key not in buckets[7].threat_keys:
                buckets[7].threat_keys.append(t_key)
            if len(buckets[7].highlights) < 6:
                buckets[7].highlights.append(f"[{th.get('risk_level') or 'unscored'}] {t_title}")

    return PastaWorkflowPlan(
        methodology=methodology or "stride",
        stages=[buckets[idx] for idx in sorted(buckets)],
    )
