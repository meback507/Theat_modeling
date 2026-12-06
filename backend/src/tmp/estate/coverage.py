"""IT Estate MITRE ATT&CK control coverage mapping & gap analysis (FR-IT-5, FR-IT-6, FR-IT-8)."""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from tmp.core.model.enums import FactStatus
from tmp.estate.catalog import OPAQUE_APP_DISCLAIMER
from tmp.estate.paths import EstateGraphFact, EstateGraphNode, RankedAttackPath

CoverageStatus = Literal["covered", "partial", "gap", "unknown"]


@dataclass(frozen=True)
class _ControlRule:
    fact_key: str
    polarity: Literal["positive", "inverse_exposure"]


@dataclass(frozen=True)
class _TechniqueSpec:
    technique_id: str
    technique_name: str
    tactic: str
    controls: tuple[_ControlRule, ...]


_ESTATE_TECHNIQUE_SPECS: dict[str, _TechniqueSpec] = {
    "T1190": _TechniqueSpec(
        technique_id="T1190",
        technique_name="Exploit Public-Facing Application",
        tactic="Initial Access",
        controls=(
            _ControlRule("network.firewall_deny_present", "positive"),
            _ControlRule("deploy.network_segmented", "positive"),
            _ControlRule("endpoint.edr_present", "positive"),
        ),
    ),
    "T1133": _TechniqueSpec(
        technique_id="T1133",
        technique_name="External Remote Services",
        tactic="Initial Access",
        controls=(
            _ControlRule("authn.mfa_enforced", "positive"),
            _ControlRule("network.firewall_deny_present", "positive"),
            _ControlRule("network.ssh_exposed", "inverse_exposure"),
            _ControlRule("network.rdp_exposed", "inverse_exposure"),
        ),
    ),
    "T1021": _TechniqueSpec(
        technique_id="T1021",
        technique_name="Remote Services",
        tactic="Lateral Movement",
        controls=(
            _ControlRule("network.ssh_exposed", "inverse_exposure"),
            _ControlRule("network.rdp_exposed", "inverse_exposure"),
            _ControlRule("authn.mfa_enforced", "positive"),
            _ControlRule("deploy.network_segmented", "positive"),
        ),
    ),
    "T1570": _TechniqueSpec(
        technique_id="T1570",
        technique_name="Lateral Tool Transfer",
        tactic="Lateral Movement",
        controls=(
            _ControlRule("deploy.network_segmented", "positive"),
            _ControlRule("endpoint.edr_present", "positive"),
        ),
    ),
    "T1078": _TechniqueSpec(
        technique_id="T1078",
        technique_name="Valid Accounts",
        tactic="Privilege Escalation",
        controls=(
            _ControlRule("authn.mfa_enforced", "positive"),
            _ControlRule("endpoint.edr_present", "positive"),
        ),
    ),
    "T1078.002": _TechniqueSpec(
        technique_id="T1078.002",
        technique_name="Domain Accounts",
        tactic="Privilege Escalation",
        controls=(
            _ControlRule("authn.mfa_enforced", "positive"),
            _ControlRule("endpoint.edr_present", "positive"),
        ),
    ),
    "T1078.004": _TechniqueSpec(
        technique_id="T1078.004",
        technique_name="Cloud Accounts",
        tactic="Privilege Escalation",
        controls=(
            _ControlRule("authn.mfa_enforced", "positive"),
            _ControlRule("network.firewall_deny_present", "positive"),
        ),
    ),
    "T1199": _TechniqueSpec(
        technique_id="T1199",
        technique_name="Trusted Relationship",
        tactic="Initial Access",
        controls=(
            _ControlRule("deploy.network_segmented", "positive"),
            _ControlRule("authn.mfa_enforced", "positive"),
        ),
    ),
    "T1484": _TechniqueSpec(
        technique_id="T1484",
        technique_name="Domain Policy Modification",
        tactic="Privilege Escalation",
        controls=(_ControlRule("authn.mfa_enforced", "positive"),),
    ),
    "T1530": _TechniqueSpec(
        technique_id="T1530",
        technique_name="Data from Cloud Storage",
        tactic="Collection",
        controls=(
            _ControlRule("data.encryption_at_rest", "positive"),
            _ControlRule("authn.mfa_enforced", "positive"),
            _ControlRule("deploy.network_segmented", "positive"),
        ),
    ),
    "T1005": _TechniqueSpec(
        technique_id="T1005",
        technique_name="Data from Local System",
        tactic="Collection",
        controls=(
            _ControlRule("endpoint.edr_present", "positive"),
            _ControlRule("data.encryption_at_rest", "positive"),
        ),
    ),
}


class EstateAttackCoverageItem(BaseModel):
    """Coverage status for one MITRE ATT&CK technique mapped against estate controls."""

    model_config = ConfigDict(frozen=True)

    technique_id: str
    technique_name: str
    tactic: str
    status: CoverageStatus
    path_count: int
    path_ids: list[str] = Field(default_factory=list)
    affected_assets: list[str] = Field(default_factory=list)
    controls_verified: list[str] = Field(default_factory=list)
    controls_gaps: list[str] = Field(default_factory=list)
    controls_unknown: list[str] = Field(default_factory=list)
    searched: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)


class EstateAttackCoverageMap(BaseModel):
    """Aggregate IT Estate ATT&CK control coverage map (FR-IT-5, FR-IT-6)."""

    model_config = ConfigDict(frozen=True)

    total_techniques: int
    covered_count: int
    partial_count: int
    gap_count: int
    unknown_count: int
    opaque_app_count: int
    opaque_app_notice: str = OPAQUE_APP_DISCLAIMER
    items: list[EstateAttackCoverageItem] = Field(default_factory=list)


def _split_technique_label(label: str) -> tuple[str, str]:
    parts = label.strip().split(" ", 1)
    tech_id = parts[0].strip()
    tech_name = parts[1].strip() if len(parts) > 1 else tech_id
    return tech_id, tech_name


def _unwrap_value(value: Any) -> Any:
    if isinstance(value, Mapping) and value.get("unknown") is True:
        return {"unknown": True}
    if isinstance(value, Mapping) and "value" in value:
        return value["value"]
    return value


def _classify_fact(
    *,
    subj_key: str,
    fact: EstateGraphFact,
    polarity: Literal["positive", "inverse_exposure"],
    verified: list[str],
    gaps: list[str],
    unknowns: list[str],
    searched_out: set[str],
) -> None:
    raw = _unwrap_value(fact.value)
    if fact.searched:
        searched_out.update(s for s in fact.searched if s)

    if fact.status == FactStatus.UNKNOWN or raw == {"unknown": True}:
        unknowns.append(f"{subj_key}:{fact.key} (unknown)")
        searched_out.add(f"estate_fact:{fact.key}")
        return

    if polarity == "positive":
        if raw is True and fact.status in {FactStatus.CONFIRMED, FactStatus.PROPOSED}:
            verified.append(f"{subj_key}:{fact.key}=true")
        elif raw is False:
            gaps.append(f"{subj_key}:{fact.key}=false")
            searched_out.add(f"estate_fact:{fact.key}")
    else:
        if raw is False and fact.status in {FactStatus.CONFIRMED, FactStatus.PROPOSED}:
            verified.append(f"{subj_key}:{fact.key}=false")
        elif raw is True:
            gaps.append(f"{subj_key}:{fact.key}=true")
            searched_out.add(f"estate_fact:{fact.key}")


def _resolve_status(
    *,
    verified: Sequence[str],
    gaps: Sequence[str],
    unknowns: Sequence[str],
) -> CoverageStatus:
    has_v = len(verified) > 0
    has_g = len(gaps) > 0
    has_u = len(unknowns) > 0

    if has_v and not has_g and not has_u:
        return "covered"
    if has_v and (has_g or has_u):
        return "partial"
    if has_g:
        return "gap"
    return "unknown"


def build_estate_attack_coverage_map(
    *,
    paths: Sequence[RankedAttackPath],
    nodes: Sequence[EstateGraphNode],
    facts: Sequence[EstateGraphFact],
) -> EstateAttackCoverageMap:
    """Build deterministic ATT&CK technique vs control coverage map from paths & facts."""
    node_by_key = {n.stable_key: n for n in nodes}
    node_by_id = {n.id: n for n in nodes}
    facts_by_node: dict[uuid.UUID, list[EstateGraphFact]] = {}
    for fact in facts:
        facts_by_node.setdefault(fact.subject_id, []).append(fact)

    path_ids_by_tech: dict[str, list[str]] = {}
    assets_by_tech: dict[str, set[str]] = {}
    ev_by_tech: dict[str, set[str]] = {}
    observed_names: dict[str, str] = {}

    for path in paths:
        for hop in path.hops:
            for raw_label in hop.techniques:
                tid, tname = _split_technique_label(raw_label)
                observed_names.setdefault(tid, tname)
                p_list = path_ids_by_tech.setdefault(tid, [])
                if path.path_id not in p_list:
                    p_list.append(path.path_id)
                a_set = assets_by_tech.setdefault(tid, set())
                a_set.add(hop.src_key)
                a_set.add(hop.dst_key)
                e_set = ev_by_tech.setdefault(tid, set())
                e_set.update(hop.evidence_refs)

    # Evaluate every observed path technique plus baseline estate taxonomy techniques
    ordered_ids = list(dict.fromkeys([*path_ids_by_tech.keys(), *_ESTATE_TECHNIQUE_SPECS.keys()]))
    items: list[EstateAttackCoverageItem] = []

    for tid in ordered_ids:
        spec = _ESTATE_TECHNIQUE_SPECS.get(tid)
        tname = spec.technique_name if spec else observed_names.get(tid, tid)
        tactic = spec.tactic if spec else "Enterprise"
        control_rules = (
            spec.controls
            if spec
            else (
                _ControlRule("authn.mfa_enforced", "positive"),
                _ControlRule("network.firewall_deny_present", "positive"),
            )
        )

        affected_keys = sorted(assets_by_tech.get(tid, set()))
        candidate_node_ids = [node_by_key[k].id for k in affected_keys if k in node_by_key]
        target_nodes = [node_by_id[nid] for nid in candidate_node_ids if nid in node_by_id]
        if not target_nodes:
            target_nodes = list(nodes)

        verified: list[str] = []
        gaps: list[str] = []
        unknowns: list[str] = []
        searched_set: set[str] = set()
        ev_refs = sorted(ev_by_tech.get(tid, set()))

        rule_by_key = {r.fact_key: r.polarity for r in control_rules}
        for node in sorted(target_nodes, key=lambda n: n.stable_key):
            for fact in facts_by_node.get(node.id, ()):
                pol = rule_by_key.get(fact.key)
                if pol is None:
                    continue
                _classify_fact(
                    subj_key=node.stable_key,
                    fact=fact,
                    polarity=pol,
                    verified=verified,
                    gaps=gaps,
                    unknowns=unknowns,
                    searched_out=searched_set,
                )
            for ev in node.evidence:
                if ev.ref and ev.ref not in ev_refs:
                    ev_refs.append(ev.ref)

        status = _resolve_status(verified=verified, gaps=gaps, unknowns=unknowns)
        if status == "unknown" and not searched_set:
            for rule in control_rules:
                searched_set.add(f"estate_fact:{rule.fact_key}")

        p_ids = path_ids_by_tech.get(tid, [])
        items.append(
            EstateAttackCoverageItem(
                technique_id=tid,
                technique_name=tname,
                tactic=tactic,
                status=status,
                path_count=len(p_ids),
                path_ids=p_ids,
                affected_assets=affected_keys,
                controls_verified=sorted(dict.fromkeys(verified)),
                controls_gaps=sorted(dict.fromkeys(gaps)),
                controls_unknown=sorted(dict.fromkeys(unknowns)),
                searched=sorted(searched_set),
                evidence_refs=sorted(dict.fromkeys(ev_refs)),
            )
        )

    covered_cnt = sum(1 for i in items if i.status == "covered")
    partial_cnt = sum(1 for i in items if i.status == "partial")
    gap_cnt = sum(1 for i in items if i.status == "gap")
    unknown_cnt = sum(1 for i in items if i.status == "unknown")
    opaque_cnt = sum(1 for n in nodes if n.node_type == "application_asset")

    return EstateAttackCoverageMap(
        total_techniques=len(items),
        covered_count=covered_cnt,
        partial_count=partial_cnt,
        gap_count=gap_cnt,
        unknown_count=unknown_cnt,
        opaque_app_count=opaque_cnt,
        opaque_app_notice=OPAQUE_APP_DISCLAIMER,
        items=items,
    )
