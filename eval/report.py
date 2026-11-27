"""JSON and Markdown report serialization for evaluation runs.

Requirements: FR-H-2.
"""

from __future__ import annotations

from pathlib import Path

from eval.compare import ComparisonResult
from eval.schemas import EvalRunResult


def _fmt_num(val: float | None) -> str:
    return "-" if val is None else f"{val:.4f}"


def render_comparison_markdown(comparison: ComparisonResult) -> str:
    """Format run-to-run deltas and regression checks as Markdown."""
    lines = [
        f"## Comparison: `{comparison.base_run_id}` -> `{comparison.head_run_id}`",
        "",
        f"Comparison Status: **{'PASS' if comparison.passed else 'FAIL'}**",
        "",
        "| Metric | Base | Head | Delta | Status |",
        "|---|---|---|---|---|",
    ]
    for d in comparison.deltas:
        delta_str = "-" if d.delta is None else f"{d.delta:+.4f}"
        status = "REGRESSED" if d.regressed else "OK"
        lines.append(
            f"| `{d.metric}` | {_fmt_num(d.base)} | {_fmt_num(d.head)} | {delta_str} | {status} |"
        )
    if comparison.regressions:
        lines.extend(["", "### Regressions", ""])
        for reg in comparison.regressions:
            lines.append(f"- **{reg.metric}**: {reg.reason}")
    return "\n".join(lines) + "\n"


def render_markdown_report(
    result: EvalRunResult,
    *,
    comparison: ComparisonResult | None = None,
) -> str:
    """Render an evaluation run summary into Markdown format."""
    lines = [
        f"# Evaluation Report — `{result.benchmark}` ({result.run_id})",
        "",
        f"- **Timestamp:** {result.timestamp}",
        f"- **Stack Mode:** `{result.stack_mode}`",
        f"- **Gate Result:** **{'PASS' if result.passed else 'FAIL'}**",
        "",
        "## Metrics",
        "",
        "| Metric | Value |",
        "|---|---|",
    ]
    for metric in sorted(result.metrics.keys()):
        lines.append(f"| `{metric}` | {_fmt_num(result.metrics[metric])} |")

    if result.violations:
        lines.extend(["", "## Threshold Violations", ""])
        for v in result.violations:
            lines.append(f"- **{v.metric}**: {v.message}")

    if comparison is not None:
        lines.extend(["", render_comparison_markdown(comparison).rstrip()])

    return "\n".join(lines) + "\n"


def write_run_artifacts(
    *,
    result: EvalRunResult,
    out_dir: Path,
    comparison: ComparisonResult | None = None,
) -> tuple[Path, Path]:
    """Write metrics.json and report.md into out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    metrics_path = out_dir / "metrics.json"
    report_path = out_dir / "report.md"

    metrics_path.write_text(result.model_dump_json(indent=2) + "\n", encoding="utf-8")
    report_path.write_text(
        render_markdown_report(result, comparison=comparison),
        encoding="utf-8",
    )
    return metrics_path, report_path
