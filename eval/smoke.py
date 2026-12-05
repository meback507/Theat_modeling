"""Phase 1 & Step 5 evaluation smoke runner executed by `ci/eval-smoke`.

Requirements: FR-H-1, FR-H-2.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from eval.baselines.plain_llm import run_plain_llm_baseline  # noqa: E402
from eval.metrics.calculators import compute_all_metrics  # noqa: E402
from eval.runner import load_gold_suite, resolve_benchmark_dir, run_evaluation  # noqa: E402
from eval.thresholds import DEFAULT_THRESHOLDS_PATH  # noqa: E402

DEFAULT_BENCHMARKS = (
    "mini_payments",
    "mini_spring_billing",
    "mini_payments_artifacts",
    "cloud_ai_arch",
)


def run_smoke() -> int:
    """Verify eval setup, run benchmarks, and assert baseline beats plain_llm."""
    required = [
        REPO_ROOT / "eval" / "benchmarks",
        REPO_ROOT / "eval" / "gold",
        REPO_ROOT / "eval" / "metrics",
        REPO_ROOT / "eval" / "synthetic" / "mini_payments",
        REPO_ROOT / "eval" / "synthetic" / "mini_spring_billing",
        DEFAULT_THRESHOLDS_PATH,
    ]
    missing = [str(p) for p in required if not p.exists()]
    if missing:
        print(json.dumps({"status": "failed", "missing": missing}))
        return 1

    all_passed = True
    last_payload: dict[str, object] = {}
    vc_benchmarks: dict[str, dict[str, float | None]] = {}

    for bench in DEFAULT_BENCHMARKS:
        result = run_evaluation(
            benchmark=bench,
            thresholds_path=DEFAULT_THRESHOLDS_PATH,
            out_root=REPO_ROOT / "eval" / "out",
        )
        app_dir = resolve_benchmark_dir(bench)
        gold_model, gold_threats, gold_findings = load_gold_suite(bench)
        baseline_pred = run_plain_llm_baseline(app_dir, gold_model=gold_model)
        baseline_metrics = compute_all_metrics(
            gold_model=gold_model,
            gold_threats=gold_threats,
            gold_findings=gold_findings,
            predicted=baseline_pred,
            app_root=app_dir,
        )

        beats_evidence = (result.metrics["evidence_validity_rate"] or 0.0) > (
            baseline_metrics.values["evidence_validity_rate"] or 0.0
        )
        beats_stability = (result.metrics["stability"] or 0.0) > (
            baseline_metrics.values["stability"] or 0.0
        )
        beats_precision = (result.metrics["threat_precision"] or 0.0) > (
            baseline_metrics.values["threat_precision"] or 0.0
        )
        bench_ok = result.passed and beats_evidence and beats_stability and beats_precision
        if not bench_ok:
            all_passed = False

        if result.metrics.get("vc_mapping_accuracy") is not None:
            vc_benchmarks[bench] = {
                "wrongly_downgraded_exploitable_findings": result.metrics.get(
                    "wrongly_downgraded_exploitable_findings"
                ),
                "vc_mapping_accuracy": result.metrics.get("vc_mapping_accuracy"),
                "vc_dedupe_accuracy": result.metrics.get("vc_dedupe_accuracy"),
            }

        last_payload = {
            "status": "ok" if bench_ok else "failed",
            "step": 5,
            "benchmark": result.benchmark,
            "run_id": result.run_id,
            "passed": bench_ok,
            "metrics": result.metrics,
            "baseline_evidence_validity": baseline_metrics.values["evidence_validity_rate"],
            "baseline_stability": baseline_metrics.values["stability"],
            "baseline_threat_precision": baseline_metrics.values["threat_precision"],
            "beats_baseline": beats_evidence and beats_stability and beats_precision,
            "violations": [v.model_dump(mode="json") for v in result.violations],
        }

    if vc_benchmarks:
        last_payload["vc_benchmarks"] = vc_benchmarks
    if not all_passed:
        last_payload["status"] = "failed"
        last_payload["passed"] = False

    print(json.dumps(last_payload))
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(run_smoke())
