"""Vulnerability Context benchmark evaluator built on `tmp.vuln` modules (FR-H-4).

Executes real scanner parsing, cross-tool deduplication, immutable snapshot mapping,
exploit-intelligence enrichment, deterministic factor prioritization, and guarded
downgrade validation against labeled `eval/synthetic/<benchmark>/vc_inputs/` fixtures.
"""

from __future__ import annotations

import datetime as dt
import json
import sys
import uuid
from pathlib import Path
from typing import Any, Literal, cast

_REPO_ROOT = Path(__file__).resolve().parents[1]
_BACKEND_SRC = _REPO_ROOT / "backend" / "src"
if str(_BACKEND_SRC) not in sys.path:
    sys.path.insert(0, str(_BACKEND_SRC))

from tmp.core.common.exceptions import ForbiddenError, ValidationError  # noqa: E402
from tmp.core.model.enums import Severity  # noqa: E402
from tmp.vuln.assessor import (  # noqa: E402
    ExploitIntelRecord,
    compute_deterministic_tier,
    evaluate_finding_factors,
)
from tmp.vuln.dedupe import assign_root_cause_keys  # noqa: E402
from tmp.vuln.guard import (  # noqa: E402
    VerifiedControlRecord,
    canonicalize_attack_class,
    validate_control_effectiveness_item,
    validate_downgrade_proposal,
)
from tmp.vuln.intel import parse_epss_payload, parse_kev_payload  # noqa: E402
from tmp.vuln.mapper import MappingDecision, extract_snapshot_nodes, resolve_group_mapping  # noqa: E402
from tmp.vuln.models import NormalizedFinding  # noqa: E402
from tmp.vuln.parsers import parse_findings_file  # noqa: E402
from tmp.vuln.snapshots import build_none_snapshot, parse_otm_snapshot  # noqa: E402

from eval.schemas import PredictedVCTriage  # noqa: E402

TierLiteral = Literal["act_now", "fix_soon", "track", "deprioritized"]

_SEV_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def _highest_severity(findings: list[NormalizedFinding]) -> Severity:
    best = Severity.INFO
    for item in findings:
        if _SEV_RANK.get(item.severity, 0) > _SEV_RANK[best]:
            best = item.severity
    return best


def _load_exploit_intel(vc_dir: Path, cfg: dict[str, Any]) -> dict[str, ExploitIntelRecord]:
    intel: dict[str, ExploitIntelRecord] = {}
    epss_name = cfg.get("epss_file")
    if isinstance(epss_name, str) and epss_name.strip():
        epss_path = vc_dir / epss_name
        for entry in parse_epss_payload(epss_path.read_bytes(), filename=epss_path.name):
            prev = intel.get(entry.cve)
            intel[entry.cve] = ExploitIntelRecord(
                cve=entry.cve,
                epss=entry.epss,
                kev=prev.kev if prev is not None else entry.kev,
                source_date=entry.source_date,
            )

    kev_name = cfg.get("kev_file")
    if isinstance(kev_name, str) and kev_name.strip():
        kev_path = vc_dir / kev_name
        for entry in parse_kev_payload(kev_path.read_bytes(), filename=kev_path.name):
            prev = intel.get(entry.cve)
            intel[entry.cve] = ExploitIntelRecord(
                cve=entry.cve,
                epss=prev.epss if prev is not None else entry.epss,
                kev=bool(entry.kev),
                source_date=entry.source_date,
            )
    return intel


def _load_controls(
    cfg: dict[str, Any],
    *,
    force_unverified_controls: bool,
) -> list[VerifiedControlRecord]:
    records: list[VerifiedControlRecord] = []
    for raw in cfg.get("controls", []):
        if not isinstance(raw, dict):
            continue
        is_verified = False if force_unverified_controls else bool(raw.get("verified", False))
        validated = validate_control_effectiveness_item(
            control_key=str(raw.get("control_key") or ""),
            attack_class=str(raw.get("attack_class") or ""),
            effectiveness=str(raw.get("effectiveness") or "none"),
            verified=is_verified,
            evidence=raw.get("evidence"),
        )
        records.append(
            VerifiedControlRecord(
                control_key=validated.control_key,
                attack_class=validated.attack_class,
                effectiveness=validated.effectiveness,
                verified=validated.verified,
                evidence=validated.evidence,
            )
        )
    return records


def evaluate_vc_benchmark(
    app_dir: Path,
    benchmark: str,
    *,
    force_unverified_controls: bool = False,
) -> list[PredictedVCTriage]:
    """Run deterministic `tmp.vuln` triage over labeled `vc_inputs/` for one benchmark."""
    vc_dir = app_dir / "vc_inputs"
    cfg_path = vc_dir / "vc_config.json"
    if not cfg_path.is_file():
        return []

    cfg: dict[str, Any] = json.loads(cfg_path.read_text(encoding="utf-8"))
    snap_uuid = uuid.uuid5(uuid.NAMESPACE_DNS, f"vc-eval:{benchmark}")
    raw_otm = cfg.get("otm")
    if isinstance(raw_otm, dict) and raw_otm:
        otm_doc, _ = parse_otm_snapshot(
            snapshot_id=snap_uuid,
            filename="snapshot.otm.json",
            content=json.dumps(raw_otm).encode("utf-8"),
        )
        snapshot_source = "platform_model"
    else:
        otm_doc, _ = build_none_snapshot()
        snapshot_source = "none"

    candidates = extract_snapshot_nodes(otm_doc)
    intel_map = _load_exploit_intel(vc_dir, cfg)
    ctrl_records = _load_controls(cfg, force_unverified_controls=force_unverified_controls)

    raw_pairs: list[tuple[str, NormalizedFinding]] = []
    for imp in cfg.get("imports", []):
        if not isinstance(imp, dict):
            continue
        fname = str(imp.get("file") or "").strip()
        fids = [str(fid) for fid in imp.get("finding_ids", [])]
        parsed = parse_findings_file(filename=fname, content=(vc_dir / fname).read_bytes())
        if len(parsed.findings) != len(fids):
            raise ValueError(
                f"{benchmark} import '{fname}' yielded {len(parsed.findings)} findings "
                f"but vc_config.json lists {len(fids)} finding_ids"
            )
        for fid, finding in zip(fids, parsed.findings, strict=True):
            raw_pairs.append((fid, finding))

    grouped_findings = assign_root_cause_keys([f for _, f in raw_pairs])
    paired = [(fid, norm_f) for (fid, _), norm_f in zip(raw_pairs, grouped_findings, strict=True)]

    groups: dict[str, list[tuple[str, NormalizedFinding]]] = {}
    for fid, finding in paired:
        groups.setdefault(finding.root_cause_key, []).append((fid, finding))

    decision_by_fid: dict[str, dict[str, Any]] = {}
    for dec in cfg.get("signed_off_decisions", []):
        if not isinstance(dec, dict):
            continue
        for fid in dec.get("finding_ids", []):
            decision_by_fid[str(fid)] = dec

    triages: list[PredictedVCTriage] = []
    for root_cause_key, members in groups.items():
        norm_members = [m for _, m in members]
        member_fids = [fid for fid, _ in members]

        mapping: MappingDecision | None = None
        for member in norm_members:
            cand_decision = resolve_group_mapping(
                finding=member,
                candidates=candidates,
                gateway=None,
            )
            mapping = cand_decision
            if cand_decision.mapping_status != "unmapped":
                break
        mapped_key = mapping.mapped_node_key if mapping is not None else None

        orig_sev = _highest_severity(norm_members)
        factors = evaluate_finding_factors(
            findings=norm_members,
            otm_doc=otm_doc,
            snapshot_source=snapshot_source,
            mapped_node_stable_key=mapped_key,
            verified_controls=ctrl_records,
            exploit_intel=intel_map,
        )
        det = compute_deterministic_tier(original_severity=orig_sev, factors=factors)
        final_tier = det.tier

        matched_dec = next(
            (decision_by_fid[fid] for fid in member_fids if fid in decision_by_fid),
            None,
        )
        if matched_dec is not None:
            cwes = sorted({canonicalize_attack_class(c) for f in norm_members for c in f.cwe if c})
            target_tier = str(matched_dec.get("target_tier") or "").strip().lower()
            raw_exp = str(matched_dec.get("expires_at") or "").strip()
            exp_date = dt.date.fromisoformat(raw_exp) if raw_exp else None
            try:
                validate_downgrade_proposal(
                    original_severity=orig_sev,
                    current_tier=det.tier,
                    target_tier=target_tier,
                    finding_cwes=cwes,
                    reason=str(matched_dec.get("reason") or ""),
                    evidence_ids=[str(e) for e in (matched_dec.get("evidence_ids") or [])],
                    expires_at=exp_date,
                    controls=ctrl_records,
                    rule_id=norm_members[0].rule_id,
                )
            except (ValidationError, ForbiddenError):
                final_tier = det.tier
            else:
                final_tier = target_tier

        for fid in member_fids:
            triages.append(
                PredictedVCTriage(
                    finding_id=fid,
                    tier=cast(TierLiteral, final_tier),
                    mapped_element_key=mapped_key,
                    group_id=root_cause_key,
                )
            )

    return triages


__all__ = ["evaluate_vc_benchmark"]
