"""Deterministic factor evaluator, tier rules, and `P-VULN-EXPLAIN` drafter (FR-X-5, FR-X-7..11)."""

from __future__ import annotations

import datetime as dt
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from tmp.core.common.exceptions import ValidationError
from tmp.core.llm.gateway import GatewayRequest, LLMGateway
from tmp.core.llm.prompts import DataBlock
from tmp.core.model.enums import Severity
from tmp.vuln.guard import (
    TIER_ORDER,
    VerifiedControlRecord,
    attack_class_matches,
    canonicalize_attack_class,
    extract_control_evidence_tokens,
)
from tmp.vuln.models import NormalizedFinding

_CVE_FIND_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_NO_CONTEXT_BANNER = "No architectural context. Ranking uses exploit data only."

_SENSITIVE_DATA_HINTS = {"pii", "phi", "pci", "financial", "secret", "credentials", "restricted"}


@dataclass(frozen=True, slots=True)
class ExploitIntelRecord:
    """Cached exploit intelligence row hydrated from `vuln_exploit_intel`."""

    cve: str
    epss: float | None = None
    kev: bool | None = None
    source_date: dt.date | None = None


@dataclass(frozen=True, slots=True)
class DeterministicTierDecision:
    """Result of deterministic factor-based vulnerability prioritization."""

    tier: str
    auto_upgraded: bool
    eligible_for_downgrade_proposal: bool
    suggested_downgrade_tier: str | None
    confidence: float
    rationale: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class TierExplanationResult:
    """Bounded explanation and re-review triggers derived strictly for fixed tier."""

    explanation: str
    review_again_if: list[str]
    llm_used: bool
    prompt_id: str | None = None
    prompt_version: str | None = None


def extract_cves_from_findings(findings: Sequence[NormalizedFinding]) -> list[str]:
    """Collect unique uppercase CVE identifiers mentioned across a finding group."""
    cves: set[str] = set()
    for f in findings:
        for cid in f.cve_ids:
            m = _CVE_FIND_RE.search(str(cid))
            if m:
                cves.add(m.group(0).upper())
        for text in (f.rule_id, f.title, f.root_cause_key, json.dumps(f.location, default=str)):
            for m in _CVE_FIND_RE.finditer(text or ""):
                cves.add(m.group(0).upper())
    return sorted(cves)


def _find_node_entry(
    otm_doc: dict[str, Any], stable_key: str | None
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    if not stable_key:
        return None, {}
    for section in ("components", "assets", "trustZones"):
        items = otm_doc.get(section)
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            attrs = item.get("attributes")
            attrs_dict: dict[str, Any] = dict(attrs) if isinstance(attrs, dict) else {}
            tmp_raw = attrs_dict.get("tmp")
            tmp_meta: dict[str, Any] = dict(tmp_raw) if isinstance(tmp_raw, dict) else {}
            skey = str(tmp_meta.get("stable_key") or item.get("id") or "").strip()
            if skey == stable_key:
                return item, tmp_meta
    return None, {}


def _facts_map(tmp_meta: dict[str, Any]) -> dict[str, Any]:
    raw_facts = tmp_meta.get("facts")
    if not isinstance(raw_facts, list):
        return {}
    out: dict[str, Any] = {}
    for item in raw_facts:
        if isinstance(item, dict) and item.get("key"):
            out[str(item["key"])] = item.get("value")
    return out


def evaluate_finding_factors(
    *,
    findings: Sequence[NormalizedFinding],
    otm_doc: dict[str, Any] | None,
    snapshot_source: str,
    mapped_node_stable_key: str | None,
    verified_controls: Sequence[VerifiedControlRecord],
    exploit_intel: dict[str, ExploitIntelRecord],
    questionnaire: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate all FR-X-8 prioritization factors deterministically from frozen snapshot."""
    doc = dict(otm_doc or {})
    has_arch_context = snapshot_source != "none" and doc.get("mode") != "none"
    context_label = (
        str(doc.get("banner") or _NO_CONTEXT_BANNER)
        if not has_arch_context
        else f"Frozen {snapshot_source} snapshot"
    )
    q = dict(questionnaire or {})

    # CWEs & CVEs across raw findings
    cwes = sorted({canonicalize_attack_class(c) for f in findings for c in f.cwe if c.strip()})
    cves = extract_cves_from_findings(findings)
    rule_ids = sorted({f.rule_id for f in findings if f.rule_id})
    has_dast_hit = any(f.source_format.startswith("zap") for f in findings)

    node_item, node_tmp = _facts_map_and_item = (
        _find_node_entry(doc, mapped_node_stable_key) if has_arch_context else (None, {})
    )
    facts_by_key = _facts_map(node_tmp)
    node_attrs_raw = node_tmp.get("attrs")
    node_attrs: dict[str, Any] = dict(node_attrs_raw) if isinstance(node_attrs_raw, dict) else {}

    # 1. Reachability
    reach_val = "unknown"
    reach_ev: list[str] = []
    if not has_arch_context:
        if isinstance(q.get("reachable"), bool):
            reach_val = "reachable" if q["reachable"] else "unreachable"
            reach_ev.append("questionnaire.reachable")
    elif node_item is not None:
        raw_reach = str(
            facts_by_key.get("reachability") or node_attrs.get("reachability") or ""
        ).lower()
        if raw_reach in {"unreachable", "dead_code"}:
            reach_val = "unreachable"
            reach_ev.append(f"{mapped_node_stable_key}:reachability={raw_reach}")
        elif has_dast_hit or node_tmp.get("node_type") in {
            "app.http_endpoint",
            "entry_point",
            "entry_point.graphql",
        }:
            reach_val = "reachable"
            reach_ev.append(f"node:{mapped_node_stable_key}")
        else:
            flows = doc.get("dataflows")
            inbound = (
                [
                    df
                    for df in flows
                    if isinstance(df, dict)
                    and str(df.get("destination") or "") == mapped_node_stable_key
                ]
                if isinstance(flows, list)
                else []
            )
            if inbound:
                reach_val = "reachable"
                reach_ev.extend(f"dataflow:{df.get('id')}" for df in inbound[:3])
            else:
                reach_val = "partial"
                reach_ev.append(f"mapped:{mapped_node_stable_key}")

    # 2. Exposure
    exp_val = "unknown"
    exp_ev: list[str] = []
    if not has_arch_context:
        q_exp = str(q.get("exposure") or "").strip().lower()
        if q_exp in {"internet", "public", "external"}:
            exp_val = "internet"
            exp_ev.append(f"questionnaire.exposure={q_exp}")
        elif q_exp in {"internal", "authenticated_internal", "private", "isolated"}:
            exp_val = "internal_only" if q_exp != "isolated" else "isolated"
            exp_ev.append(f"questionnaire.exposure={q_exp}")
    elif node_item is not None:
        raw_exp = str(
            facts_by_key.get("exposure")
            or facts_by_key.get("network.exposure")
            or node_attrs.get("exposure")
            or ""
        ).lower()
        if raw_exp in {"internet", "public", "external"} or node_tmp.get("node_type") in {
            "app.http_endpoint",
            "entry_point",
        }:
            exp_val = "internet"
            exp_ev.append(f"exposure:{mapped_node_stable_key}")
        elif raw_exp in {"internal", "private", "isolated"}:
            exp_val = raw_exp if raw_exp == "isolated" else "internal_only"
            exp_ev.append(f"fact.exposure={raw_exp}")

    # 3. Authentication
    auth_val = "unknown"
    auth_ev: list[str] = []
    if not has_arch_context:
        if isinstance(q.get("auth_required"), bool):
            auth_val = "enforced" if q["auth_required"] else "none"
            auth_ev.append(f"questionnaire.auth_required={q['auth_required']}")
    elif node_item is not None:
        raw_auth = facts_by_key.get("authn.required")
        if raw_auth is None:
            raw_auth = node_attrs.get("auth_required")
        if raw_auth is True or str(raw_auth).lower() in {"enforced", "required", "true"}:
            auth_val = "enforced"
            auth_ev.append(f"{mapped_node_stable_key}:authn.required=true")
        elif raw_auth is False or str(raw_auth).lower() in {"none", "false", "public"}:
            auth_val = "none"
            auth_ev.append(f"{mapped_node_stable_key}:authn.required=false")

    # 4. Data affected
    data_val = "unknown"
    data_ev: list[str] = []
    if not has_arch_context:
        q_data = str(q.get("data_classification") or "").strip().lower()
        if q_data in _SENSITIVE_DATA_HINTS:
            data_val = "restricted_pii_financial"
            data_ev.append(f"questionnaire.data_classification={q_data}")
        elif q_data:
            data_val = q_data
            data_ev.append(f"questionnaire.data_classification={q_data}")
    else:
        raw_dc = str(
            facts_by_key.get("data.classification") or node_attrs.get("data_classification") or ""
        ).lower()
        if any(h in raw_dc for h in _SENSITIVE_DATA_HINTS):
            data_val = "restricted_pii_financial"
            data_ev.append(f"node_data={raw_dc}")
        else:
            raw_assets = doc.get("assets")
            if isinstance(raw_assets, list) and raw_assets and node_item is not None:
                data_val = "internal"
                data_ev.append("snapshot.assets")

    # 5. Verified controls per attack class (FR-X-11)
    matched_verified: list[dict[str, Any]] = []
    matched_unverified: list[dict[str, Any]] = []
    primary_rule = rule_ids[0] if rule_ids else ""
    for ctrl in verified_controls:
        if not attack_class_matches(ctrl.attack_class, cwes, rule_id=primary_rule):
            continue
        item_dict = {
            "control_key": ctrl.control_key,
            "attack_class": ctrl.attack_class,
            "effectiveness": ctrl.effectiveness,
            "verified": ctrl.verified,
            "evidence": dict(ctrl.evidence),
            "evidence_tokens": sorted(extract_control_evidence_tokens(ctrl)),
        }
        if ctrl.verified and ctrl.effectiveness in {"reduces", "blocks"}:
            matched_verified.append(item_dict)
        else:
            matched_unverified.append(item_dict)

    # 6. Exploit intelligence (EPSS + CISA KEV)
    max_epss: float | None = None
    any_kev = False
    intel_dates: list[str] = []
    for cve in cves:
        rec = exploit_intel.get(cve)
        if rec is None:
            continue
        if rec.epss is not None:
            max_epss = rec.epss if max_epss is None else max(max_epss, rec.epss)
        if rec.kev:
            any_kev = True
        if rec.source_date is not None:
            intel_dates.append(rec.source_date.isoformat())

    # 7. Linked modeled threat (from frozen snapshot threats[])
    linked_threat: dict[str, Any] | None = None
    if has_arch_context:
        raw_threats = doc.get("threats")
        if isinstance(raw_threats, list):
            for th in raw_threats:
                if not isinstance(th, dict):
                    continue
                th_attrs_raw = th.get("attributes")
                th_attrs: dict[str, Any] = (
                    dict(th_attrs_raw) if isinstance(th_attrs_raw, dict) else {}
                )
                th_tmp_raw = th_attrs.get("tmp")
                th_tmp: dict[str, Any] = dict(th_tmp_raw) if isinstance(th_tmp_raw, dict) else {}

                targets = th_tmp.get("target_node_keys") or th.get("targets") or []
                t_key = str(th_tmp.get("threat_key") or th.get("threat_key") or th.get("id") or "")
                t_wc_raw = str(th_tmp.get("weakness_class") or th.get("weakness_class") or "")
                th_wc = canonicalize_attack_class(t_wc_raw)
                node_hit = mapped_node_stable_key is not None and mapped_node_stable_key in targets
                wc_hit = bool(th_wc and th_wc in cwes)
                if node_hit or (mapped_node_stable_key is None and wc_hit):
                    linked_threat = {
                        "threat_key": t_key,
                        "title": th.get("name") or th.get("title"),
                        "weakness_class": t_wc_raw or None,
                        "state": th.get("state"),
                        "verification": th_tmp.get("verification") or th.get("verification"),
                        "confidence": th_tmp.get("confidence") or th.get("confidence"),
                    }
                    if node_hit and wc_hit:
                        break

    evidence_refs = sorted(
        {
            str(f.evidence.get("ref") or "")
            for f in findings
            if isinstance(f.evidence, dict) and f.evidence.get("ref")
        }
        | set(reach_ev)
        | set(exp_ev)
        | set(auth_ev)
        | set(data_ev)
    )

    return {
        "architectural_context": has_arch_context,
        "context_label": context_label,
        "snapshot_source": snapshot_source,
        "mapped_node_stable_key": mapped_node_stable_key,
        "cwes": cwes,
        "cves": cves,
        "reachability": {"value": reach_val, "evidence": reach_ev},
        "exposure": {"value": exp_val, "evidence": exp_ev},
        "authentication": {"value": auth_val, "evidence": auth_ev},
        "data_affected": {"value": data_val, "evidence": data_ev},
        "verified_controls": matched_verified,
        "unverified_controls": matched_unverified,
        "known_exploitation": {
            "kev": any_kev,
            "max_epss": max_epss,
            "cves": cves,
            "source_dates": sorted(set(intel_dates)),
        },
        "linked_threat": linked_threat,
        "evidence_refs": [e for e in evidence_refs if e],
        "re_review_required": False,
    }


def compute_deterministic_tier(
    *,
    original_severity: Severity,
    factors: dict[str, Any],
) -> DeterministicTierDecision:
    """Compute tier strictly deterministically per FR-X-5, FR-X-8, and FR-X-9."""
    baseline_by_sev: dict[Severity, str] = {
        Severity.CRITICAL: "act_now",
        Severity.HIGH: "fix_soon",
        Severity.MEDIUM: "track",
        Severity.LOW: "deprioritized",
        Severity.INFO: "deprioritized",
    }
    base_tier = baseline_by_sev.get(original_severity, "track")
    rank = TIER_ORDER[base_tier]
    rationale: list[str] = [
        f"Baseline from original_severity={original_severity.value} -> {base_tier}"
    ]

    intel = dict(factors.get("known_exploitation") or {})
    kev = bool(intel.get("kev"))
    max_epss = float(intel["max_epss"]) if intel.get("max_epss") is not None else 0.0
    exp_val = str((factors.get("exposure") or {}).get("value") or "unknown")
    auth_val = str((factors.get("authentication") or {}).get("value") or "unknown")
    data_val = str((factors.get("data_affected") or {}).get("value") or "unknown")
    reach_val = str((factors.get("reachability") or {}).get("value") or "unknown")
    linked = factors.get("linked_threat")
    verified_ctrls = list(factors.get("verified_controls") or [])
    has_blocking = any(c.get("effectiveness") == "blocks" for c in verified_ctrls)
    has_reducing = any(c.get("effectiveness") == "reduces" for c in verified_ctrls)

    auto_upgraded = False

    def _upgrade_to(target: str, why: str) -> None:
        nonlocal rank, auto_upgraded
        if TIER_ORDER[target] > rank:
            rank = TIER_ORDER[target]
            auto_upgraded = True
            rationale.append(why)

    # Automatic upgrades (FR-X-9: "Upgrades may be automatic")
    if kev:
        _upgrade_to("act_now", "CISA KEV confirmed active exploitation -> upgraded to act_now")
    elif max_epss >= 0.7:
        _upgrade_to("act_now", f"EPSS={max_epss:.2f} >= 0.70 -> upgraded to act_now")
    elif max_epss >= 0.2:
        _upgrade_to("fix_soon", f"EPSS={max_epss:.2f} >= 0.20 -> upgraded to fix_soon")

    if exp_val == "internet" and auth_val == "none":
        target = (
            "act_now" if original_severity in {Severity.CRITICAL, Severity.HIGH} else "fix_soon"
        )
        _upgrade_to(target, "Internet exposure with no authentication -> upgraded")

    if data_val == "restricted_pii_financial" and reach_val == "reachable":
        if original_severity == Severity.HIGH:
            _upgrade_to(
                "act_now", "Reachable path affecting restricted PII/financial data -> act_now"
            )

    if isinstance(linked, dict) and linked.get("state") in {"accepted", "proposed", "needs_info"}:
        if linked.get("verification") == "verified" and original_severity == Severity.HIGH:
            _upgrade_to("act_now", "Linked active verified threat in frozen model -> act_now")

    is_high_or_crit = original_severity in {Severity.HIGH, Severity.CRITICAL}
    eligible_for_downgrade = False
    suggested_tier: str | None = None

    if is_high_or_crit:
        # FR-X-9: NEVER auto-downgrade high/critical without verified controls + sign-off!
        if has_blocking or reach_val == "unreachable" or (has_reducing and auth_val == "enforced"):
            eligible_for_downgrade = True
            suggested_tier = "track" if has_blocking or reach_val == "unreachable" else "fix_soon"
            if suggested_tier == base_tier:
                suggested_tier = "track"
            rationale.append(
                "High/critical finding cannot auto-downgrade; verified mitigating "
                "evidence enables guarded proposal"
            )
    else:
        # Non-high/critical may drop lower when verified blocking controls exist (non-KEV)
        if not kev and has_blocking and rank > TIER_ORDER["deprioritized"]:
            rank = TIER_ORDER["deprioritized"]
            rationale.append("Verified blocking control for non-high finding -> deprioritized")
        elif (
            not kev and (has_reducing or reach_val == "unreachable") and rank > TIER_ORDER["track"]
        ):
            rank = TIER_ORDER["track"]
            rationale.append("Verified reducing control / unreachable non-high finding -> track")

    final_tier = next(k for k, v in TIER_ORDER.items() if v == rank)
    conf = 0.9 if factors.get("architectural_context") else 0.75
    if not factors.get("mapped_node_stable_key") and factors.get("architectural_context"):
        conf = 0.7

    return DeterministicTierDecision(
        tier=final_tier,
        auto_upgraded=auto_upgraded,
        eligible_for_downgrade_proposal=eligible_for_downgrade,
        suggested_downgrade_tier=suggested_tier,
        confidence=conf,
        rationale=rationale,
    )


def draft_tier_explanation(
    *,
    tier: str,
    original_severity: Severity,
    factors: dict[str, Any],
    linked_threat_key: str | None,
    gateway: LLMGateway | None = None,
) -> TierExplanationResult:
    """Draft grounded tier explanation via `P-VULN-EXPLAIN` or deterministic fallback (`FR-X-7`).

    NEVER accepts or trusts any `tier` value from LLM output.
    """
    has_arch = bool(factors.get("architectural_context"))
    context_label = str(
        factors.get("context_label") or (_NO_CONTEXT_BANNER if not has_arch else "Frozen snapshot")
    )
    intel = dict(factors.get("known_exploitation") or {})
    reach = str((factors.get("reachability") or {}).get("value") or "unknown")
    exp = str((factors.get("exposure") or {}).get("value") or "unknown")
    verified_ctrls = list(factors.get("verified_controls") or [])

    default_triggers = [
        "Verified blocking or reducing control evidence is added or revoked",
        "Frozen architectural snapshot or component mapping changes",
        "EPSS score or CISA KEV status changes for affected CVEs",
    ]
    det_parts = [
        f"Tier '{tier}' assigned deterministically (original severity: {original_severity.value}).",
    ]
    if not has_arch:
        det_parts.append(context_label)
    if intel.get("kev"):
        det_parts.append("Listed in CISA KEV active exploitation catalog.")
    elif intel.get("max_epss") is not None:
        det_parts.append(f"Peak EPSS score: {float(intel['max_epss']):.4f}.")
    det_parts.append(
        f"Reachability: {reach}; exposure: {exp}; verified controls: {len(verified_ctrls)}."
    )
    if linked_threat_key:
        det_parts.append(f"Linked modeled threat: {linked_threat_key}.")
    deterministic_explanation = " ".join(det_parts)

    if gateway is None:
        return TierExplanationResult(
            explanation=deterministic_explanation,
            review_again_if=default_triggers,
            llm_used=False,
        )

    compact_factors = {
        "reachability": factors.get("reachability"),
        "exposure": factors.get("exposure"),
        "authentication": factors.get("authentication"),
        "data_affected": factors.get("data_affected"),
        "verified_controls_count": len(verified_ctrls),
        "known_exploitation": intel,
    }
    try:
        outcome = gateway.invoke(
            GatewayRequest(
                prompt_id="P-VULN-EXPLAIN",
                prompt_version="v1",
                variables={
                    "tier": tier,
                    "original_severity": original_severity.value,
                    "architectural_context_label": context_label,
                    "linked_threat_key": linked_threat_key or "none",
                    "factors_json": json.dumps(compact_factors, sort_keys=True),
                },
                data_blocks=[
                    DataBlock(
                        kind="factors",
                        ref="assessment_factors",
                        start_line=1,
                        end_line=20,
                        content=json.dumps(compact_factors, sort_keys=True),
                    )
                ],
            )
        )
    except ValidationError:
        return TierExplanationResult(
            explanation=deterministic_explanation,
            review_again_if=default_triggers,
            llm_used=False,
        )

    if outcome.status != "ok":
        return TierExplanationResult(
            explanation=deterministic_explanation,
            review_again_if=default_triggers,
            llm_used=False,
            prompt_id="P-VULN-EXPLAIN",
            prompt_version="v1",
        )

    data = dict(outcome.data)
    text = str(data.get("explanation") or "").strip()
    triggers = [str(x).strip() for x in (data.get("review_again_if") or []) if str(x).strip()]
    if not text or original_severity.value not in text.lower():
        text = f"Original severity {original_severity.value}: {text or deterministic_explanation}"
    if not has_arch and "no architectural context" not in text.lower():
        text = f"{_NO_CONTEXT_BANNER} {text}"
    if not triggers:
        triggers = default_triggers

    return TierExplanationResult(
        explanation=text,
        review_again_if=triggers,
        llm_used=True,
        prompt_id="P-VULN-EXPLAIN",
        prompt_version="v1",
    )


__all__ = [
    "DeterministicTierDecision",
    "ExploitIntelRecord",
    "TierExplanationResult",
    "VerifiedControlRecord",
    "compute_deterministic_tier",
    "draft_tier_explanation",
    "evaluate_finding_factors",
    "extract_cves_from_findings",
]
