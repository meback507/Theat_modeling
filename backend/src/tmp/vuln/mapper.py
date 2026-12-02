"""Deterministic + LLM-assisted mapping between finding groups and frozen snapshots.

Requirements: FR-X-6, FR-X-7.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from tmp.core.llm.gateway import GatewayRequest, LLMGateway
from tmp.core.llm.prompts import DataBlock
from tmp.vuln.dedupe import extract_package_coordinates, normalize_file_path
from tmp.vuln.models import NormalizedFinding

_PARAM_SEG_RE = re.compile(r"^(\{[^}]+\}|:[^/]+|<[^>]+>)$")


@dataclass(frozen=True, slots=True)
class SnapshotNodeCandidate:
    """Indexed node extracted solely from a frozen `vuln_snapshots.otm` bundle."""

    node_id: uuid.UUID
    stable_key: str
    name: str
    node_type: str
    file_paths: tuple[str, ...] = ()
    urls: tuple[str, ...] = ()
    packages: tuple[str, ...] = ()
    resources: tuple[str, ...] = ()
    facts: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class MappingDecision:
    """Result of mapping a finding group against frozen snapshot candidates."""

    mapped_node_id: uuid.UUID | None
    mapped_node_key: str | None
    mapping_confidence: float | None
    mapping_status: str
    rationale: str | None = None


def _coerce_uuid(raw_id: Any, fallback_key: str) -> uuid.UUID:
    try:
        return uuid.UUID(str(raw_id))
    except (ValueError, TypeError):
        return uuid.uuid5(uuid.NAMESPACE_URL, f"tmp-snapshot:{fallback_key}")


def _extract_pkg_name(raw: Any) -> str:
    txt = str(raw or "").strip().lower()
    if not txt:
        return ""
    if txt.startswith("pkg:"):
        txt = txt[4:].split("?", 1)[0].split("#", 1)[0].split("@", 1)[0].rsplit("/", 1)[-1]
    elif "@" in txt and not txt.startswith("@"):
        txt = txt.split("@", 1)[0]
    elif "@" in txt and txt.count("@") >= 2:
        txt = txt.rsplit("@", 1)[0]
    if ":" in txt:
        txt = txt.rsplit(":", 1)[-1]
    return txt.strip()


def extract_snapshot_nodes(otm_doc: dict[str, Any]) -> list[SnapshotNodeCandidate]:
    """Extract normalized mappable candidates strictly from frozen `vuln_snapshots.otm`."""
    candidates: list[SnapshotNodeCandidate] = []
    if otm_doc.get("mode") == "none":
        return candidates

    for section_key, default_type in (
        ("components", "component"),
        ("assets", "data_asset"),
        ("trustZones", "trust_boundary"),
    ):
        raw_items = otm_doc.get(section_key)
        if not isinstance(raw_items, list):
            continue
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            raw_attrs = item.get("attributes")
            attrs: dict[str, Any] = dict(raw_attrs) if isinstance(raw_attrs, dict) else {}
            raw_tmp = attrs.get("tmp")
            tmp_meta: dict[str, Any] = dict(raw_tmp) if isinstance(raw_tmp, dict) else {}
            stable_key = str(
                tmp_meta.get("stable_key") or item.get("id") or item.get("name") or ""
            ).strip()
            if not stable_key:
                continue
            node_id = _coerce_uuid(tmp_meta.get("node_id"), stable_key)
            node_type = str(tmp_meta.get("node_type") or item.get("type") or default_type).strip()
            name = str(item.get("name") or stable_key).strip()

            file_paths = [
                norm
                for p in (tmp_meta.get("file_paths") or [])
                if (norm := normalize_file_path(str(p)))
            ]
            urls = [str(u).strip() for u in (tmp_meta.get("urls") or []) if str(u).strip()]
            packages = [
                pkg for p in (tmp_meta.get("packages") or []) if (pkg := _extract_pkg_name(p))
            ]
            resources = [
                str(r).strip().lower() for r in (tmp_meta.get("resources") or []) if str(r).strip()
            ]
            facts = [dict(f) for f in (tmp_meta.get("facts") or []) if isinstance(f, dict)]

            candidates.append(
                SnapshotNodeCandidate(
                    node_id=node_id,
                    stable_key=stable_key,
                    name=name,
                    node_type=node_type,
                    file_paths=tuple(sorted(set(file_paths))),
                    urls=tuple(sorted(set(urls))),
                    packages=tuple(sorted(set(packages))),
                    resources=tuple(sorted(set(resources))),
                    facts=facts,
                )
            )
    return candidates


def _split_url_signature(raw_url: str, fallback_method: str = "") -> tuple[str, str]:
    txt = raw_url.strip()
    method = fallback_method.strip().upper()
    parts = txt.split(None, 1)
    if len(parts) == 2 and parts[0].upper() in {
        "GET",
        "POST",
        "PUT",
        "PATCH",
        "DELETE",
        "HEAD",
        "OPTIONS",
    }:
        method = parts[0].upper()
        txt = parts[1].strip()
    if "://" in txt:
        parsed = urlparse(txt)
        path = (parsed.path or "/").rstrip("/") or "/"
    else:
        path = (txt.split("?", 1)[0] or "/").rstrip("/") or "/"
    return method, path.lower()


def _path_matches_template(actual_path: str, template_path: str) -> tuple[bool, bool]:
    if actual_path == template_path:
        return True, True
    a_segs = [s for s in actual_path.split("/") if s]
    t_segs = [s for s in template_path.split("/") if s]
    if len(a_segs) != len(t_segs):
        return False, False
    for a_seg, t_seg in zip(a_segs, t_segs, strict=True):
        if a_seg == t_seg:
            continue
        if _PARAM_SEG_RE.match(t_seg):
            continue
        return False, False
    return True, False


def _deterministic_scores(
    *,
    finding: NormalizedFinding,
    candidates: list[SnapshotNodeCandidate],
) -> list[tuple[SnapshotNodeCandidate, float, str]]:
    loc = finding.location
    hits: dict[str, tuple[SnapshotNodeCandidate, float, str]] = {}

    def _record(cand: SnapshotNodeCandidate, score: float, reason: str) -> None:
        prev = hits.get(cand.stable_key)
        if prev is None or score > prev[1]:
            hits[cand.stable_key] = (cand, score, reason)

    # 1. URL -> endpoint mapping (FR-X-6)
    if loc.get("url"):
        f_method, f_path = _split_url_signature(str(loc["url"]), str(loc.get("method") or ""))
        for cand in candidates:
            for c_url in cand.urls:
                c_method, c_path = _split_url_signature(c_url)
                matched, exact = _path_matches_template(f_path, c_path)
                if not matched:
                    continue
                same_method = not f_method or not c_method or f_method == c_method
                if exact and same_method:
                    _record(cand, 0.95, f"Exact URL & method match ({c_url})")
                elif same_method:
                    _record(cand, 0.90, f"Endpoint path template match ({c_url})")
                else:
                    _record(cand, 0.80, f"Endpoint path match ({c_url})")

    # 2. Resource ID -> infrastructure node (FR-X-6)
    if loc.get("resource"):
        res_key = str(loc["resource"]).strip().lower()
        for cand in candidates:
            if res_key in cand.resources or cand.stable_key.lower() == f"env_item:{res_key}":
                _record(cand, 0.92, f"Infrastructure resource ID match ({res_key})")

    # 3. Package -> component dependency (FR-X-6)
    if loc.get("package") or loc.get("purl"):
        pkg_name, _ver = extract_package_coordinates(loc)
        if pkg_name:
            for cand in candidates:
                if pkg_name in cand.packages:
                    _record(cand, 0.90, f"Component package dependency match ({pkg_name})")

    # 4. File & line -> component (FR-X-6)
    if loc.get("file"):
        f_norm = normalize_file_path(str(loc["file"]))
        if f_norm and not (loc.get("package") or loc.get("purl")):
            for cand in candidates:
                for c_path in cand.file_paths:
                    if f_norm == c_path:
                        _record(cand, 0.92, f"Exact file ownership match ({c_path})")
                    elif f_norm.endswith("/" + c_path) or c_path.endswith("/" + f_norm):
                        _record(cand, 0.85, f"Relative file ownership match ({c_path})")

    ordered = sorted(hits.values(), key=lambda x: (-x[1], x[0].stable_key))
    return ordered


def _invoke_p_vuln_map(
    *,
    finding: NormalizedFinding,
    ambiguous_candidates: list[SnapshotNodeCandidate],
    gateway: LLMGateway,
) -> MappingDecision | None:
    if not ambiguous_candidates:
        return None
    limited = ambiguous_candidates[:10]
    candidate_by_key = {c.stable_key: c for c in limited}
    candidates_payload = [
        {
            "stable_key": c.stable_key,
            "name": c.name,
            "node_type": c.node_type,
            "file_paths": list(c.file_paths[:5]),
            "urls": list(c.urls[:5]),
            "packages": list(c.packages[:5]),
            "resources": list(c.resources[:5]),
        }
        for c in limited
    ]
    finding_meta = {
        "tool": finding.tool,
        "rule_id": finding.rule_id,
        "cwe": list(finding.cwe),
        "severity": finding.severity.value,
        "location": dict(finding.location),
    }
    outcome = gateway.invoke(
        GatewayRequest(
            prompt_id="P-VULN-MAP",
            prompt_version="v1",
            variables={
                "finding_summary": json.dumps(finding_meta, sort_keys=True),
                "candidate_nodes_json": json.dumps(candidates_payload, sort_keys=True),
            },
            data_blocks=[
                DataBlock(
                    kind="finding",
                    ref=str(finding.evidence.get("ref") or finding.rule_id),
                    content=f"{finding.title} | {json.dumps(finding.location, sort_keys=True)}",
                )
            ],
        )
    )
    if outcome.status != "ok":
        return None
    chosen_key = outcome.data.get("node_stable_key")
    if not isinstance(chosen_key, str) or chosen_key not in candidate_by_key:
        return None
    chosen = candidate_by_key[chosen_key]
    raw_conf = outcome.data.get("confidence")
    conf = float(raw_conf) if isinstance(raw_conf, (int, float)) else 0.5
    conf = max(0.0, min(0.8, round(conf, 2)))
    return MappingDecision(
        mapped_node_id=chosen.node_id,
        mapped_node_key=chosen.stable_key,
        mapping_confidence=conf,
        mapping_status="llm_mapped",
        rationale=str(outcome.data.get("rationale") or "")[:400],
    )


def resolve_group_mapping(
    *,
    finding: NormalizedFinding,
    candidates: list[SnapshotNodeCandidate],
    gateway: LLMGateway | None = None,
) -> MappingDecision:
    """Resolve group mapping deterministically first, falling back to P-VULN-MAP on ambiguity."""
    if not candidates:
        return MappingDecision(
            mapped_node_id=None,
            mapped_node_key=None,
            mapping_confidence=None,
            mapping_status="unmapped",
        )

    scored = _deterministic_scores(finding=finding, candidates=candidates)
    if not scored:
        return MappingDecision(
            mapped_node_id=None,
            mapped_node_key=None,
            mapping_confidence=None,
            mapping_status="unmapped",
        )

    top_cand, top_score, top_reason = scored[0]
    if len(scored) == 1 or top_score > scored[1][1] + 0.05:
        return MappingDecision(
            mapped_node_id=top_cand.node_id,
            mapped_node_key=top_cand.stable_key,
            mapping_confidence=round(top_score, 2),
            mapping_status="auto_mapped",
            rationale=top_reason,
        )

    # Ambiguous tie across multiple candidate nodes -> consult P-VULN-MAP if available (FR-X-7)
    tied = [c for c, score, _ in scored if abs(score - top_score) <= 0.05]
    if gateway is not None:
        llm_res = _invoke_p_vuln_map(
            finding=finding,
            ambiguous_candidates=tied,
            gateway=gateway,
        )
        if llm_res is not None:
            return llm_res

    return MappingDecision(
        mapped_node_id=None,
        mapped_node_key=None,
        mapping_confidence=None,
        mapping_status="unmapped",
    )
