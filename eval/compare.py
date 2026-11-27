"""Run-over-run evaluation comparison and regression detection.

Requirements: FR-H-2.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

from eval.schemas import EvalRunResult
from eval.thresholds import ThresholdsConfig, ThresholdViolation, evaluate_thresholds


class MetricDelta(BaseModel):
    """Delta between base and head run values for a single metric."""

    metric: str
    base: float | None
    head: float | None
    delta: float | None
    regressed: bool = False
    message: str = ""


class RegressionViolation(BaseModel):
    """Detected quality drop or cost regression beyond configured tolerance."""

    metric: str
    base: float
    head: float
    delta: float
    reason: str


class ComparisonResult(BaseModel):
    """Summary of metric deltas, threshold failures, and regression violations."""

    base_run_id: str
    head_run_id: str
    deltas: list[MetricDelta] = Field(default_factory=list)
    regressions: list[RegressionViolation] = Field(default_factory=list)
    threshold_violations: list[ThresholdViolation] = Field(default_factory=list)
    passed: bool


def compare_runs(
    *,
    base: EvalRunResult,
    head: EvalRunResult,
    thresholds: ThresholdsConfig,
) -> ComparisonResult:
    """Compare head metrics against base run and fail on threshold or regression breaches."""
    threshold_violations = evaluate_thresholds(head.metrics, thresholds, stack_mode=head.stack_mode)
    all_keys = sorted(set(base.metrics.keys()) | set(head.metrics.keys()))
    deltas: list[MetricDelta] = []
    regressions: list[RegressionViolation] = []

    for metric in all_keys:
        base_val = base.metrics.get(metric)
        head_val = head.metrics.get(metric)
        delta_val: float | None = None
        if base_val is not None and head_val is not None:
            delta_val = round(head_val - base_val, 6)

        regressed = False
        reason = ""
        rule = thresholds.metrics.get(metric)
        if rule is not None and base_val is not None and head_val is not None:
            if (
                rule.op == ">="
                and rule.max_regression is not None
                and (base_val - head_val) > rule.max_regression
            ):
                regressed = True
                reason = (
                    f"{metric} dropped by {base_val - head_val:.4f} "
                    f"(allowed max regression {rule.max_regression:.4f})"
                )
            elif (
                rule.op == "<="
                and rule.max_regression is not None
                and (head_val - base_val) > rule.max_regression
            ):
                regressed = True
                reason = (
                    f"{metric} increased by {head_val - base_val:.4f} "
                    f"(allowed max regression {rule.max_regression:.4f})"
                )
            elif (
                rule.op == "tracked"
                and rule.max_relative_increase is not None
                and base_val > 0
                and ((head_val - base_val) / base_val) > rule.max_relative_increase
            ):
                regressed = True
                pct = ((head_val - base_val) / base_val) * 100.0
                reason = (
                    f"{metric} increased by {pct:.1f}% "
                    f"(allowed max {rule.max_relative_increase * 100.0:.1f}%)"
                )

        if regressed and delta_val is not None and base_val is not None and head_val is not None:
            regressions.append(
                RegressionViolation(
                    metric=metric,
                    base=base_val,
                    head=head_val,
                    delta=delta_val,
                    reason=reason,
                )
            )
        deltas.append(
            MetricDelta(
                metric=metric,
                base=base_val,
                head=head_val,
                delta=delta_val,
                regressed=regressed,
                message=reason,
            )
        )

    passed = len(threshold_violations) == 0 and len(regressions) == 0
    return ComparisonResult(
        base_run_id=base.run_id,
        head_run_id=head.run_id,
        deltas=deltas,
        regressions=regressions,
        threshold_violations=threshold_violations,
        passed=passed,
    )
