"""Step 5 evaluation smoke runner executed by `ci/eval-smoke`.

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


def run_smoke() -> int:
    """Verify eval directories/thresholds, execute synthetic smoke benchmark, and check baseline."""
    required = [
        REPO_ROOT / "eval" / "benchmarks",
        REPO_ROOT / "eval" / "gold",
        REPO_ROOT / "eval" / "metrics",
        REPO_ROOT / "eval" / "synthetic" / "mini_payments",
        DEFAULT_THRESHOLDS_PATH,
    ]
    missing = [str(p) for p in required if not p.exists()]
    if missing:
        print(json.dumps({"status": "failed", "missing": missing}))
        return 1

    result = run_evaluation(
        benchmark="mini_payments",
        thresholds_path=DEFAULT_THRESHOLDS_PATH,
        out_root=REPO_ROOT / "eval" / "out",
    )

    app_dir = resolve_benchmark_dir("mini_payments")
    gold_model, gold_threats, gold_findings = load_gold_suite("mini_payments")
    baseline_pred = run_plain_llm_baseline(app_dir, gold_model=gold_model)
    baseline_metrics = compute_all_metrics(
        gold_model=gold_model,
        gold_threats=gold_threats,
        gold_findings=gold_findings,
        predicted=baseline_pred,
        app_root=app_dir,
    )

    payload = {
        "status": "ok" if result.passed else "failed",
        "step": 5,
        "benchmark": result.benchmark,
        "run_id": result.run_id,
        "passed": result.passed,
        "metrics": result.metrics,
        "baseline_evidence_validity": baseline_metrics.values["evidence_validity_rate"],
        "violations": [v.model_dump(mode="json") for v in result.violations],
    }
    print(json.dumps(payload))
    return 0 if result.passed else 1


if __name__ == "__main__":
    raise SystemExit(run_smoke())
