"""Evaluation threshold configuration loader and gate evaluator.

Requirements: FR-H-1, FR-H-2.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel

DEFAULT_THRESHOLDS_PATH = Path(__file__).resolve().parent / "thresholds.yaml"

ThresholdOp = Literal[">=", "<=", "==", "tracked"]


class ThresholdRule(BaseModel):
    """Threshold and regression tolerance rule for a single evaluation metric."""

    op: ThresholdOp
    value: float | None = None
    generic_stack_value: float | None = None
    max_regression: float | None = None
    max_relative_increase: float | None = None
    blocking: bool = True


class ThresholdsConfig(BaseModel):
    """Parsed evaluation threshold policy loaded from eval/thresholds.yaml."""

    version: int = 1
    metrics: dict[str, ThresholdRule]


class ThresholdViolation(BaseModel):
    """A single violated threshold rule for a metric."""

    metric: str
    actual: float
    expected: str
    blocking: bool
    message: str


def load_thresholds(path: Path | None = None) -> ThresholdsConfig:
    """Load and validate threshold rules from YAML."""
    target = path or DEFAULT_THRESHOLDS_PATH
    if not target.is_file():
        raise FileNotFoundError(f"Thresholds file not found: {target}")
    raw = yaml.safe_load(target.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Thresholds file {target} must contain a mapping")
    return ThresholdsConfig.model_validate(raw)


def effective_threshold(rule: ThresholdRule, *, stack_mode: str = "adapter") -> float | None:
    """Resolve the active threshold value for the current extraction stack mode."""
    if stack_mode == "generic" and rule.generic_stack_value is not None:
        return rule.generic_stack_value
    return rule.value


def _passes(actual: float, op: ThresholdOp, target: float) -> bool:
    if op == ">=":
        return actual >= target
    if op == "<=":
        return actual <= target
    if op == "==":
        return abs(actual - target) <= 1e-9
    return True


def evaluate_thresholds(
    metrics: Mapping[str, float | None],
    config: ThresholdsConfig,
    *,
    stack_mode: str = "adapter",
    include_non_blocking: bool = False,
) -> list[ThresholdViolation]:
    """Evaluate all applicable threshold rules against computed evaluation metrics."""
    violations: list[ThresholdViolation] = []
    for metric_name, rule in config.metrics.items():
        if rule.op == "tracked":
            continue
        if not rule.blocking and not include_non_blocking:
            continue
        actual = metrics.get(metric_name)
        if actual is None:
            continue
        target = effective_threshold(rule, stack_mode=stack_mode)
        if target is None:
            continue
        if not _passes(actual, rule.op, target):
            expected_str = f"{rule.op} {target}"
            violations.append(
                ThresholdViolation(
                    metric=metric_name,
                    actual=actual,
                    expected=expected_str,
                    blocking=rule.blocking,
                    message=(
                        f"Metric '{metric_name}' value {actual:.4f} violated gate {expected_str}"
                    ),
                )
            )
    return violations
