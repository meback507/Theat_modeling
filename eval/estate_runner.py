"""Reference IT Estate offline evaluation runner (Step 42 / Phase 4 Exit, FR-IT-1..8)."""

from __future__ import annotations

import json
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[1]
_BACKEND_SRC = _REPO_ROOT / "backend" / "src"
if str(_BACKEND_SRC) not in sys.path:
    sys.path.insert(0, str(_BACKEND_SRC))

from tmp.estate.catalog import OPAQUE_APP_DISCLAIMER, EstateScope  # noqa: E402
from tmp.estate.coverage import build_estate_attack_coverage_map  # noqa: E402
from tmp.estate.exports import render_estate_export  # noqa: E402
from tmp.estate.ingestors import merge_estate_ingestions, parse_estate_source  # noqa: E402
from tmp.estate.paths import (  # noqa: E402
    EstateGraphEdge,
    EstateGraphFact,
    EstateGraphNode,
    rank_estate_paths_in_memory,
)

_EVAL_ESTATE_NS = uuid.UUID("88888888-8888-4888-8888-888888888888")

_SOURCE_SPECS: tuple[tuple[str, str, str], ...] = (
    ("edge_firewall.csv", "firewall", "design"),
    ("iac_network.tf", "iac", "design"),
    ("ad_entra.json", "ad_entra", "observed"),
    ("cmdb.csv", "cmdb", "observed"),
    ("cloud_snapshot.json", "cloud_snapshot", "observed"),
    ("flow_logs.csv", "flow_log", "observed"),
)


@dataclass(frozen=True)
class EstateEvalResult:
    """Result metrics and threshold checks for a synthetic IT Estate benchmark."""

    benchmark: str
    passed: bool
    attack_path_recall: float
    top_path_ranking_correct: bool
    design_vs_observed_accuracy: float
    coverage_accuracy: float
    evidence_validity_rate: float
    stability: float
    opaque_app_disclaimer_present: bool
    primary_output_is_ranked_paths: bool
    unknown_controls_have_searched: bool
    violations: list[str] = field(default_factory=list)
    exports: dict[str, str] = field(default_factory=dict)


def _node_uuid(stable_key: str) -> uuid.UUID:
    return uuid.uuid5(_EVAL_ESTATE_NS, f"node:{stable_key}")


def _edge_uuid(stable_key: str) -> uuid.UUID:
    return uuid.uuid5(_EVAL_ESTATE_NS, f"edge:{stable_key}")


def _run_static_estate_pipeline(
    *,
    bench_dir: Path,
    scope: EstateScope,
) -> tuple[Any, list[Any], Any, dict[str, str]]:
    ingested = [
        parse_estate_source(
            source_kind=source_kind,
            filename=filename,
            content=(bench_dir / filename).read_bytes(),
            origin=origin,  # type: ignore[arg-type]
        )
        for filename, source_kind, origin in _SOURCE_SPECS
        if (bench_dir / filename).is_file()
    ]
    merged = merge_estate_ingestions(ingested)

    g_nodes = [
        EstateGraphNode(
            id=_node_uuid(n.stable_key),
            stable_key=n.stable_key,
            node_type=n.node_type,
            name=n.name,
            layer=n.layer,
            attrs=dict(n.attrs),
            evidence=(n.evidence,),
        )
        for n in merged.nodes
    ]
    node_id_by_key = {n.stable_key: n.id for n in g_nodes}

    g_edges = [
        EstateGraphEdge(
            id=_edge_uuid(f"{e.edge_type}:{e.src_key}->{e.dst_key}"),
            edge_type=e.edge_type,
            src_id=node_id_by_key[e.src_key],
            dst_id=node_id_by_key[e.dst_key],
            attrs=dict(e.attrs),
            evidence=(e.evidence,),
        )
        for e in merged.edges
        if e.src_key in node_id_by_key and e.dst_key in node_id_by_key
    ]
    g_facts = [
        EstateGraphFact(
            subject_id=node_id_by_key[f.subject_key],
            key=f.key,
            value={"unknown": True} if f.value == {"unknown": True} else {"value": f.value},
            status=f.status,
            searched=f.searched,
        )
        for f in merged.facts
        if f.subject_key in node_id_by_key
    ]

    crown_keys = {cj.asset_key for cj in scope.crown_jewels}
    ranked = rank_estate_paths_in_memory(
        nodes=g_nodes,
        edges=g_edges,
        facts=g_facts,
        crown_jewel_keys=crown_keys,
    )
    cov_map = build_estate_attack_coverage_map(
        paths=ranked,
        nodes=g_nodes,
        facts=g_facts,
    )
    exports: dict[str, str] = {}
    for fmt in ("md", "json", "csv"):
        rendered = render_estate_export(
            fmt=fmt,
            project_name="Reference Enterprise IT Estate",
            version_label="eval-v1",
            scope=scope,
            paths=ranked,
            coverage=cov_map,
            conflicts=merged.conflicts,
        )
        exports[fmt] = rendered.content_bytes.decode("utf-8")

    return merged, ranked, cov_map, exports


def evaluate_estate_benchmark(benchmark: str = "ref_it_estate") -> EstateEvalResult:
    """Execute and score synthetic IT Estate benchmark against gold ground truth."""
    bench_dir = _REPO_ROOT / "eval" / "synthetic" / benchmark
    gold_path = _REPO_ROOT / "eval" / "gold" / benchmark / "expected.json"
    scope = EstateScope.parse_and_validate(
        json.loads((bench_dir / "scope.json").read_text(encoding="utf-8"))
    )
    gold = json.loads(gold_path.read_text(encoding="utf-8"))

    merged, ranked, cov_map, exports = _run_static_estate_pipeline(bench_dir=bench_dir, scope=scope)
    _, ranked_repeat, _, _ = _run_static_estate_pipeline(bench_dir=bench_dir, scope=scope)

    # 1. Attack path recall & top-path ranking
    predicted_chains = {tuple(p.path_keys) for p in ranked}
    expected_chains = [tuple(c) for c in gold.get("expected_attack_paths", [])]
    matched_chains = sum(1 for c in expected_chains if c in predicted_chains)
    attack_path_recall = matched_chains / max(1, len(expected_chains))

    expected_top = list(gold.get("expected_top_path", []))
    top_path_ranking_correct = bool(ranked and ranked[0].path_keys == expected_top)

    # 2. Design vs Observed accuracy
    expected_conflicts = gold.get("expected_conflicts", [])
    actual_conflict_keys = {
        (c.subject_key, c.fact_key, c.design_value, c.observed_value) for c in merged.conflicts
    }
    matched_conflicts = sum(
        1
        for ec in expected_conflicts
        if (ec["subject_key"], ec["fact_key"], ec["design_value"], ec["observed_value"])
        in actual_conflict_keys
    )
    design_vs_observed_accuracy = matched_conflicts / max(1, len(expected_conflicts))

    # 3. ATT&CK control coverage & unknown searched[] guarantees
    cov_by_id = {item.technique_id: item for item in cov_map.items}
    expected_gaps = list(gold.get("expected_gap_techniques", []))
    matched_gaps = sum(
        1
        for tid in expected_gaps
        if tid in cov_by_id and cov_by_id[tid].status in {"gap", "partial"}
    )
    coverage_accuracy = matched_gaps / max(1, len(expected_gaps))
    unknown_controls_have_searched = all(
        bool(item.searched) for item in cov_map.items if item.status == "unknown"
    )

    # 4. Evidence validity across hops
    all_hops = [h for p in ranked for h in p.hops]
    valid_hops = sum(1 for h in all_hops if len(h.evidence_refs) > 0)
    evidence_validity_rate = valid_hops / max(1, len(all_hops))

    # 5. Stability (exact match across repeated static runs)
    sig_a = [tuple(p.path_keys) for p in ranked]
    sig_b = [tuple(p.path_keys) for p in ranked_repeat]
    stability = 1.0 if sig_a == sig_b and len(sig_a) > 0 else 0.0

    # 6. Opaque app disclaimer & primary output checks (FR-IT-6, FR-IT-8)
    opaque_disclaimer_ok = (
        cov_map.opaque_app_notice == OPAQUE_APP_DISCLAIMER
        and all(p.opaque_app_notice == OPAQUE_APP_DISCLAIMER for p in ranked)
        and all(OPAQUE_APP_DISCLAIMER in body for body in exports.values())
        and all(
            any(n.stable_key == exp and n.node_type == "application_asset" for n in merged.nodes)
            for exp in gold.get("expected_opaque_assets", [])
        )
    )
    json_payload = json.loads(exports["json"])
    primary_ok = (
        json_payload.get("primary_output_kind") == "attack_path"
        and len(json_payload.get("ranked_attack_paths", [])) == len(ranked)
        and exports["md"].index("Ranked Attack Paths")
        < exports["md"].index("ATT&CK Control Coverage")
    )

    violations: list[str] = []
    if attack_path_recall < 0.90:
        violations.append(f"attack_path_recall={attack_path_recall:.2f} < 0.90")
    if not top_path_ranking_correct:
        violations.append("top_path_ranking_correct=False")
    if design_vs_observed_accuracy < 1.0:
        violations.append(f"design_vs_observed_accuracy={design_vs_observed_accuracy:.2f} < 1.00")
    if coverage_accuracy < 0.90:
        violations.append(f"coverage_accuracy={coverage_accuracy:.2f} < 0.90")
    if evidence_validity_rate < 1.0:
        violations.append(f"evidence_validity_rate={evidence_validity_rate:.2f} < 1.00")
    if stability < 1.0:
        violations.append(f"stability={stability:.2f} < 1.00")
    if not opaque_disclaimer_ok:
        violations.append("opaque_app_disclaimer_present=False")
    if not primary_ok:
        violations.append("primary_output_is_ranked_paths=False")
    if not unknown_controls_have_searched:
        violations.append("unknown_controls_have_searched=False")

    return EstateEvalResult(
        benchmark=benchmark,
        passed=len(violations) == 0,
        attack_path_recall=attack_path_recall,
        top_path_ranking_correct=top_path_ranking_correct,
        design_vs_observed_accuracy=design_vs_observed_accuracy,
        coverage_accuracy=coverage_accuracy,
        evidence_validity_rate=evidence_validity_rate,
        stability=stability,
        opaque_app_disclaimer_present=opaque_disclaimer_ok,
        primary_output_is_ranked_paths=primary_ok,
        unknown_controls_have_searched=unknown_controls_have_searched,
        violations=violations,
        exports=exports,
    )


if __name__ == "__main__":
    result = evaluate_estate_benchmark()
    print(
        json.dumps(
            {
                "benchmark": result.benchmark,
                "passed": result.passed,
                "attack_path_recall": result.attack_path_recall,
                "top_path_ranking_correct": result.top_path_ranking_correct,
                "design_vs_observed_accuracy": result.design_vs_observed_accuracy,
                "coverage_accuracy": result.coverage_accuracy,
                "evidence_validity_rate": result.evidence_validity_rate,
                "stability": result.stability,
                "opaque_app_disclaimer_present": result.opaque_app_disclaimer_present,
                "primary_output_is_ranked_paths": result.primary_output_is_ranked_paths,
                "unknown_controls_have_searched": result.unknown_controls_have_searched,
                "violations": result.violations,
            },
            indent=2,
        )
    )
    sys.exit(0 if result.passed else 1)
