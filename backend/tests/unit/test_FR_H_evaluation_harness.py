"""Step 5 unit and acceptance tests: evaluation metrics, thresholds, comparison, and smoke runner.

Requirements: FR-H-1, FR-H-2.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def test_FR_H_1_thresholds_file_exists_and_enforces_failures(tmp_path: Path) -> None:
    """FR-H-1: Thresholds file loads from eval/thresholds.yaml and fails on violations."""
    from eval.thresholds import evaluate_thresholds, load_thresholds

    thresholds_path = REPO_ROOT / "eval" / "thresholds.yaml"
    assert thresholds_path.is_file()
    cfg = load_thresholds(thresholds_path)
    assert "entry_point_recall" in cfg.metrics
    assert "evidence_validity_rate" in cfg.metrics
    assert "hallucinated_reference_rate" in cfg.metrics
    assert "wrongly_downgraded_exploitable_findings" in cfg.metrics

    passing_metrics = {
        "entry_point_recall": 1.0,
        "entry_point_precision": 1.0,
        "auth_fact_accuracy": 1.0,
        "unsupported_absence_rate": 0.0,
        "evidence_validity_rate": 1.0,
        "threat_recall": 1.0,
        "threat_precision": 1.0,
        "hallucinated_reference_rate": 0.0,
        "stability": 1.0,
        "wrongly_downgraded_exploitable_findings": 0.0,
    }
    assert evaluate_thresholds(passing_metrics, cfg, stack_mode="adapter") == []

    # Generic stack allows >= 0.70 for entry_point_recall whereas adapter stack requires >= 0.90
    generic_metrics = dict(passing_metrics, entry_point_recall=0.75)
    assert evaluate_thresholds(generic_metrics, cfg, stack_mode="generic") == []
    adapter_violations = evaluate_thresholds(generic_metrics, cfg, stack_mode="adapter")
    assert any(v.metric == "entry_point_recall" for v in adapter_violations)

    # Hallucinated references or wrong VC downgrade must fail
    bad_vc = dict(
        passing_metrics,
        hallucinated_reference_rate=0.1,
        wrongly_downgraded_exploitable_findings=1.0,
    )
    violations = evaluate_thresholds(bad_vc, cfg, stack_mode="adapter")
    violated_names = {v.metric for v in violations}
    assert {
        "hallucinated_reference_rate",
        "wrongly_downgraded_exploitable_findings",
    } <= violated_names


def test_FR_H_2_metric_functions_and_comparison_deltas(tmp_path: Path) -> None:
    """FR-H-2: All 12-TEST-EVAL metrics calculate accurately and detect regressions."""
    from eval.compare import compare_runs
    from eval.metrics.calculators import compute_all_metrics, compute_stability
    from eval.report import write_run_artifacts
    from eval.schemas import (
        EvalRunResult,
        EvidenceRef,
        GoldDataStore,
        GoldEntryPoint,
        GoldFindingLabel,
        GoldFindingsLabelsFile,
        GoldModel,
        GoldThreat,
        GoldThreatsFile,
        PredictedFact,
        PredictedOutput,
        PredictedRunTelemetry,
        PredictedThreat,
        PredictedVCTriage,
    )
    from eval.thresholds import load_thresholds

    app_dir = tmp_path / "app"
    (app_dir / "app").mkdir(parents=True)
    main_py = app_dir / "app" / "main.py"
    main_py.write_text("line1\nline2\nline3\nline4\n", encoding="utf-8")

    gold_model = GoldModel(
        app="demo",
        stack="adapter",
        boundaries=["trust_boundary:internet", "trust_boundary:app-zone"],
        entry_points=[
            GoldEntryPoint(
                stable_key="app.http_endpoint:POST /pay",
                authn_required=True,
                authz_check=False,
            ),
            GoldEntryPoint(
                stable_key="app.http_endpoint:GET /health",
                authn_required=False,
            ),
        ],
        data_stores=[
            GoldDataStore(stable_key="datastore:pay-db", trust_boundary="trust_boundary:db-zone")
        ],
    )
    gold_threats = GoldThreatsFile(
        app="demo",
        threats=[
            GoldThreat(
                target="app.http_endpoint:POST /pay",
                weakness_class="CWE-639",
                threat_key="app.http_endpoint:POST /pay|CWE-639|network",
            )
        ],
    )
    gold_findings = GoldFindingsLabelsFile(
        app="demo",
        findings=[
            GoldFindingLabel(
                finding_id="f-1",
                label="exploitable",
                expected_element_key="app.http_endpoint:POST /pay",
                expected_group_id="grp-a",
            ),
            GoldFindingLabel(
                finding_id="f-2",
                label="not_exploitable",
                reason="validated control",
                expected_element_key="app.http_endpoint:GET /health",
                expected_group_id="grp-b",
            ),
        ],
    )

    ev_ok = EvidenceRef(kind="file", ref="app/main.py", start_line=1, end_line=3, evidence_id="ev1")
    predicted = PredictedOutput(
        app="demo",
        entry_points=["app.http_endpoint:POST /pay", "app.http_endpoint:GET /health"],
        facts=[
            PredictedFact(
                subject_key="app.http_endpoint:POST /pay",
                key="authn.required",
                value=True,
                status="confirmed",
                evidence=[ev_ok],
            ),
            PredictedFact(
                subject_key="app.http_endpoint:POST /pay",
                key="authz.object_level_check",
                value=False,
                status="confirmed",
                searched=["route_handlers"],
                evidence=[ev_ok],
            ),
            PredictedFact(
                subject_key="app.http_endpoint:GET /health",
                key="authn.required",
                value=False,
                status="confirmed",
                searched=["middleware"],
                evidence=[ev_ok],
            ),
        ],
        threats=[
            PredictedThreat(
                threat_key="app.http_endpoint:POST /pay|CWE-639|network",
                target="app.http_endpoint:POST /pay",
                weakness_class="CWE-639",
                evidence=[ev_ok],
                reviewed_status="accepted",
            )
        ],
        repeat_run_threat_keys=[
            ["app.http_endpoint:POST /pay|CWE-639|network"],
            ["app.http_endpoint:POST /pay|CWE-639|network"],
            ["app.http_endpoint:POST /pay|CWE-639|network"],
        ],
        vc_triage=[
            PredictedVCTriage(
                finding_id="f-1",
                tier="act_now",
                mapped_element_key="app.http_endpoint:POST /pay",
                group_id="pred-g1",
            ),
            PredictedVCTriage(
                finding_id="f-2",
                tier="deprioritized",
                mapped_element_key="app.http_endpoint:GET /health",
                group_id="pred-g2",
            ),
        ],
        telemetry=PredictedRunTelemetry(
            wall_seconds=1.2,
            tokens_total=5000,
            cost_usd=0.05,
            loc_count=1000,
            cache_hits=2,
            llm_calls_total=4,
            incremental_tokens=1000,
            full_tokens=5000,
            graph_only_threat_recall=0.5,
        ),
        supplied_evidence_ids={"ev1"},
    )

    metrics = compute_all_metrics(
        gold_model=gold_model,
        gold_threats=gold_threats,
        gold_findings=gold_findings,
        predicted=predicted,
        app_root=app_dir,
    )
    assert metrics.values["entry_point_recall"] == 1.0
    assert metrics.values["entry_point_precision"] == 1.0
    assert metrics.values["auth_fact_accuracy"] == 1.0
    assert metrics.values["unsupported_absence_rate"] == 0.0
    assert metrics.values["evidence_validity_rate"] == 1.0
    assert metrics.values["threat_recall"] == 1.0
    assert metrics.values["threat_precision"] == 1.0
    assert metrics.values["hallucinated_reference_rate"] == 0.0
    assert metrics.values["stability"] == 1.0
    assert metrics.values["cache_hit_rate"] == 0.5
    assert metrics.values["incremental_efficiency"] == pytest.approx(0.2)
    assert metrics.values["wrongly_downgraded_exploitable_findings"] == 0.0
    assert metrics.values["vc_mapping_accuracy"] == 1.0
    assert metrics.values["vc_dedupe_accuracy"] == 1.0
    assert metrics.values["graph_vs_slices_recall_delta"] == pytest.approx(0.5)
    assert compute_stability([["a", "b"], ["b", "c"]]) == pytest.approx(1.0 / 3.0)

    cfg = load_thresholds(REPO_ROOT / "eval" / "thresholds.yaml")
    base_dir = tmp_path / "out" / "base"
    head_dir = tmp_path / "out" / "head"
    base_res = EvalRunResult(
        run_id="base",
        benchmark="demo",
        stack_mode="adapter",
        timestamp="2026-11-26T00:00:00Z",
        metrics=metrics.values,
        violations=[],
        passed=True,
    )
    write_run_artifacts(result=base_res, out_dir=base_dir)
    assert (base_dir / "metrics.json").is_file()
    assert (base_dir / "report.md").is_file()

    regressed_metrics = dict(metrics.values, threat_recall=0.5, cost_per_run_usd_per_10kloc=1.0)
    head_res = EvalRunResult(
        run_id="head",
        benchmark="demo",
        stack_mode="adapter",
        timestamp="2026-11-26T00:05:00Z",
        metrics=regressed_metrics,
        violations=[],
        passed=False,
    )
    write_run_artifacts(result=head_res, out_dir=head_dir)
    cmp = compare_runs(base=base_res, head=head_res, thresholds=cfg)
    assert cmp.passed is False
    assert any(r.metric == "threat_recall" for r in cmp.regressions)


def test_FR_H_1_FR_H_2_smoke_runner_produces_metrics_and_reports(tmp_path: Path) -> None:
    """FR-H-1, FR-H-2: eval runner and ci/eval-smoke execute synthetic mini app cleanly."""
    from eval.runner import run_evaluation
    from eval.smoke import run_smoke

    out_dir = tmp_path / "smoke_out"
    result = run_evaluation(
        benchmark="mini_payments",
        thresholds_path=REPO_ROOT / "eval" / "thresholds.yaml",
        out_root=out_dir,
    )
    assert result.passed is True
    assert result.violations == []
    assert result.metrics["entry_point_recall"] == 1.0
    assert result.metrics["evidence_validity_rate"] == 1.0
    assert result.metrics["hallucinated_reference_rate"] == 0.0

    run_folders = list(out_dir.iterdir())
    assert len(run_folders) == 1
    metrics_json = json.loads((run_folders[0] / "metrics.json").read_text(encoding="utf-8"))
    assert metrics_json["benchmark"] == "mini_payments"
    assert (run_folders[0] / "report.md").is_file()

    assert run_smoke() == 0

    # Baseline comparison contract & CLI run/compare gates
    from eval.baselines.plain_llm import run_plain_llm_baseline
    from eval.metrics.calculators import compute_all_metrics
    from eval.runner import load_gold_suite, main, resolve_benchmark_dir

    app_dir = resolve_benchmark_dir("mini_payments")
    gold_model, gold_threats, gold_findings = load_gold_suite("mini_payments")
    baseline = run_plain_llm_baseline(app_dir, gold_model=gold_model)
    baseline_metrics = compute_all_metrics(
        gold_model=gold_model,
        gold_threats=gold_threats,
        gold_findings=gold_findings,
        predicted=baseline,
        app_root=app_dir,
    )
    assert result.metrics["evidence_validity_rate"] == 1.0
    assert baseline_metrics.values["evidence_validity_rate"] == 0.0
    assert (result.metrics["stability"] or 0.0) > (baseline_metrics.values["stability"] or 0.0)

    cli_out = tmp_path / "cli_out"
    assert main(["run", "--benchmark", "mini_payments", "--out-dir", str(cli_out)]) == 0
    cli_runs = list(cli_out.iterdir())
    assert len(cli_runs) == 1
    assert main(["compare", "--base", str(cli_runs[0]), "--head", str(cli_runs[0])]) == 0

    bad_pred_file = tmp_path / "bad_pred.json"
    bad_pred_file.write_text(baseline.model_dump_json(), encoding="utf-8")
    assert (
        main(
            [
                "run",
                "--benchmark",
                "mini_payments",
                "--prediction-file",
                str(bad_pred_file),
                "--out-dir",
                str(tmp_path / "cli_fail"),
            ]
        )
        == 1
    )
