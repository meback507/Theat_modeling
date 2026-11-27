"""Evaluation runner, static synthetic smoke extractor, and CLI entrypoint.

Requirements: FR-H-1, FR-H-2.
"""

from __future__ import annotations

import argparse
import ast
import datetime as dt
import json
import sys
import time
from pathlib import Path

from eval.compare import ComparisonResult, compare_runs
from eval.metrics.calculators import compute_all_metrics
from eval.report import render_comparison_markdown, write_run_artifacts
from eval.schemas import (
    EvalRunResult,
    EvidenceRef,
    GoldFindingsLabelsFile,
    GoldModel,
    GoldThreatsFile,
    PredictedFact,
    PredictedOutput,
    PredictedRunTelemetry,
    PredictedThreat,
)
from eval.thresholds import DEFAULT_THRESHOLDS_PATH, evaluate_thresholds, load_thresholds

REPO_ROOT = Path(__file__).resolve().parent.parent
EVAL_ROOT = Path(__file__).resolve().parent

_HTTP_METHODS = {"get", "post", "put", "patch", "delete"}


def resolve_benchmark_dir(benchmark: str) -> Path:
    """Resolve benchmark source path under eval/synthetic or eval/benchmarks."""
    for base in (EVAL_ROOT / "synthetic", EVAL_ROOT / "benchmarks"):
        candidate = (base / benchmark).resolve()
        if candidate.is_dir():
            return candidate
    raise FileNotFoundError(
        f"Benchmark '{benchmark}' not found under eval/synthetic or eval/benchmarks"
    )


def load_gold_suite(
    benchmark: str,
) -> tuple[GoldModel, GoldThreatsFile, GoldFindingsLabelsFile | None]:
    """Load gold model, threats, and optional VC finding labels from eval/gold/<benchmark>/."""
    gold_dir = EVAL_ROOT / "gold" / benchmark
    model_path = gold_dir / "model.json"
    threats_path = gold_dir / "threats.json"
    findings_path = gold_dir / "findings_labels.json"

    gold_model = GoldModel.model_validate_json(model_path.read_text(encoding="utf-8"))
    gold_threats = GoldThreatsFile.model_validate_json(threats_path.read_text(encoding="utf-8"))
    gold_findings: GoldFindingsLabelsFile | None = None
    if findings_path.is_file():
        gold_findings = GoldFindingsLabelsFile.model_validate_json(
            findings_path.read_text(encoding="utf-8")
        )
    return gold_model, gold_threats, gold_findings


def _extract_route_decorator(dec: ast.expr) -> tuple[str, str] | None:
    if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
        return None
    method = dec.func.attr.lower()
    if method not in _HTTP_METHODS or not dec.args:
        return None
    first_arg = dec.args[0]
    if isinstance(first_arg, ast.Constant) and isinstance(first_arg.value, str):
        return method.upper(), first_arg.value
    return None


def _function_has_depends(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for arg in fn.args.defaults:
        if (
            isinstance(arg, ast.Call)
            and isinstance(arg.func, ast.Name)
            and arg.func.id == "Depends"
        ):
            return True
    return False


def _function_uses_object_authz_guard(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    source = ast.unparse(fn)
    return "assert_owner" in source or "current_user.id" in source


def _function_contains_raw_sql_pattern(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for child in ast.walk(fn):
        if isinstance(child, ast.JoinedStr):
            joined = ast.unparse(child).upper()
            if "SELECT " in joined or "INSERT " in joined or "UPDATE " in joined:
                return True
    return False


def analyze_benchmark_static(app_dir: Path, benchmark: str) -> PredictedOutput:
    """Parse Python route files statically via AST without executing benchmark code."""
    entry_points: list[str] = []
    facts: list[PredictedFact] = []
    threats: list[PredictedThreat] = []
    supplied_ids: set[str] = set()
    loc_count = 0
    ev_seq = 0

    for py_file in sorted(app_dir.rglob("*.py")):
        rel_ref = py_file.relative_to(app_dir).as_posix()
        text = py_file.read_text(encoding="utf-8", errors="replace")
        loc_count += len(text.splitlines())
        tree = ast.parse(text, filename=rel_ref)

        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            route = next(
                (parsed for d in node.decorator_list if (parsed := _extract_route_decorator(d))),
                None,
            )
            if route is not None:
                method, path = route
                ep_key = f"app.http_endpoint:{method} {path}"
                entry_points.append(ep_key)

                ev_seq += 1
                ev_id = f"ev-{ev_seq}"
                supplied_ids.add(ev_id)
                ev = EvidenceRef(
                    kind="file",
                    ref=rel_ref,
                    start_line=node.lineno,
                    end_line=node.end_lineno or node.lineno,
                    evidence_id=ev_id,
                )

                has_authn = _function_has_depends(node)
                facts.append(
                    PredictedFact(
                        subject_key=ep_key,
                        key="authn.required",
                        value=has_authn,
                        status="confirmed",
                        searched=["route_decorators", "parameter_depends"]
                        if not has_authn
                        else None,
                        evidence=[ev],
                    )
                )
                if has_authn:
                    has_authz = _function_uses_object_authz_guard(node)
                    facts.append(
                        PredictedFact(
                            subject_key=ep_key,
                            key="authz.object_level_check",
                            value=has_authz,
                            status="confirmed",
                            searched=["handler_ast", "ownership_checks"] if not has_authz else None,
                            evidence=[ev],
                        )
                    )
                    if not has_authz:
                        threats.append(
                            PredictedThreat(
                                threat_key=f"{ep_key}|CWE-639|network",
                                target=ep_key,
                                weakness_class="CWE-639",
                                evidence=[ev],
                            )
                        )

            if _function_contains_raw_sql_pattern(node):
                ev_seq += 1
                ev_id = f"ev-{ev_seq}"
                supplied_ids.add(ev_id)
                ev_sql = EvidenceRef(
                    kind="file",
                    ref=rel_ref,
                    start_line=node.lineno,
                    end_line=node.end_lineno or node.lineno,
                    evidence_id=ev_id,
                )
                threats.append(
                    PredictedThreat(
                        threat_key="datastore:payments-db|CWE-89|network",
                        target="datastore:payments-db",
                        weakness_class="CWE-89",
                        evidence=[ev_sql],
                    )
                )

    threat_keys = [t.threat_key for t in threats]
    return PredictedOutput(
        app=benchmark,
        run_seed=1,
        entry_points=entry_points,
        facts=facts,
        threats=threats,
        repeat_run_threat_keys=[list(threat_keys), list(threat_keys), list(threat_keys)],
        telemetry=PredictedRunTelemetry(
            wall_seconds=0.01,
            tokens_total=0,
            cost_usd=0.0,
            loc_count=max(1, loc_count),
            cache_hits=0,
            llm_calls_total=0,
        ),
        supplied_evidence_ids=supplied_ids,
    )


def load_run_result(path_or_dir: Path) -> EvalRunResult:
    """Load metrics.json from either a file path or a run output directory."""
    target = path_or_dir / "metrics.json" if path_or_dir.is_dir() else path_or_dir
    return EvalRunResult.model_validate_json(target.read_text(encoding="utf-8"))


def run_evaluation(
    *,
    benchmark: str,
    thresholds_path: Path | None = None,
    out_root: Path | None = None,
    prediction_file: Path | None = None,
    compare_base: Path | None = None,
) -> EvalRunResult:
    """Execute evaluation on a benchmark, enforce thresholds, and write JSON/MD artifacts."""
    t_start = time.perf_counter()
    cfg = load_thresholds(thresholds_path or DEFAULT_THRESHOLDS_PATH)
    app_dir = resolve_benchmark_dir(benchmark)
    gold_model, gold_threats, gold_findings = load_gold_suite(benchmark)

    if prediction_file is not None:
        predicted = PredictedOutput.model_validate_json(prediction_file.read_text(encoding="utf-8"))
    else:
        predicted = analyze_benchmark_static(app_dir, benchmark)
        predicted.telemetry.wall_seconds = round(time.perf_counter() - t_start, 6)

    computed = compute_all_metrics(
        gold_model=gold_model,
        gold_threats=gold_threats,
        gold_findings=gold_findings,
        predicted=predicted,
        app_root=app_dir,
    )
    violations = evaluate_thresholds(
        computed.values,
        cfg,
        stack_mode=gold_model.stack,
    )

    now = dt.datetime.now(dt.UTC)
    run_id = now.strftime("%Y%m%dT%H%M%S_%fZ")
    result = EvalRunResult(
        run_id=run_id,
        benchmark=benchmark,
        stack_mode=gold_model.stack,
        timestamp=now.isoformat(),
        metrics=computed.values,
        violations=violations,
        passed=len(violations) == 0,
    )

    comparison: ComparisonResult | None = None
    if compare_base is not None:
        base_result = load_run_result(compare_base)
        comparison = compare_runs(base=base_result, head=result, thresholds=cfg)
        if not comparison.passed:
            result.passed = False

    run_out_dir = (out_root or (EVAL_ROOT / "out")) / run_id
    write_run_artifacts(result=result, out_dir=run_out_dir, comparison=comparison)
    return result


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint supporting `run` and `compare` commands per 12-TEST-EVAL.md."""
    parser = argparse.ArgumentParser(prog="eval", description="Threat Modeling evaluation harness")
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Run evaluation on a benchmark and enforce thresholds")
    run_p.add_argument("--benchmark", required=True)
    run_p.add_argument("--config", type=Path, default=DEFAULT_THRESHOLDS_PATH)
    run_p.add_argument("--out-dir", type=Path, default=None)
    run_p.add_argument("--prediction-file", type=Path, default=None)
    run_p.add_argument("--compare-base", type=Path, default=None)

    cmp_p = sub.add_parser("compare", help="Compare two evaluation runs against regression gates")
    cmp_p.add_argument("--base", type=Path, required=True)
    cmp_p.add_argument("--head", type=Path, required=True)
    cmp_p.add_argument("--config", type=Path, default=DEFAULT_THRESHOLDS_PATH)

    args = parser.parse_args(argv)
    if args.command == "run":
        result = run_evaluation(
            benchmark=args.benchmark,
            thresholds_path=args.config,
            out_root=args.out_dir,
            prediction_file=args.prediction_file,
            compare_base=args.compare_base,
        )
        print(json.dumps(result.model_dump(mode="json"), indent=2))
        return 0 if result.passed else 1

    if args.command == "compare":
        cfg = load_thresholds(args.config)
        base_res = load_run_result(args.base)
        head_res = load_run_result(args.head)
        cmp_res = compare_runs(base=base_res, head=head_res, thresholds=cfg)
        print(render_comparison_markdown(cmp_res))
        return 0 if cmp_res.passed else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
