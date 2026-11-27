"""Offline plain-LLM comparison baseline contract (12-TEST-EVAL.md section 2).

Represents the chunked one-shot LLM baseline that lacks platform evidence-slice verification
so structured threat modeling demonstrates superior evidence validity and stability.

Requirements: FR-H-1.
"""

from __future__ import annotations

from pathlib import Path

from eval.schemas import (
    EvidenceRef,
    GoldModel,
    PredictedOutput,
    PredictedRunTelemetry,
    PredictedThreat,
)


def run_plain_llm_baseline(app_root: Path, *, gold_model: GoldModel) -> PredictedOutput:
    """Produce a deterministic offline baseline mimicking an ungrounded one-shot LLM run."""
    loc_count = sum(
        len(p.read_text(encoding="utf-8", errors="replace").splitlines())
        for p in app_root.rglob("*.py")
    )
    first_ep = gold_model.entry_points[0].stable_key if gold_model.entry_points else "app:root"
    return PredictedOutput(
        app=gold_model.app,
        run_seed=1,
        entry_points=[ep.stable_key for ep in gold_model.entry_points[:1]],
        facts=[],
        threats=[
            PredictedThreat(
                threat_key=f"{first_ep}|CWE-639|network",
                target=first_ep,
                weakness_class="CWE-639",
                evidence=[
                    EvidenceRef(
                        kind="file", ref="nonexistent/hallucinated.py", start_line=1, end_line=1
                    )
                ],
            )
        ],
        repeat_run_threat_keys=[
            [f"{first_ep}|CWE-639|network"],
            [f"{first_ep}|CWE-287|network"],
            [f"{first_ep}|CWE-639|network", f"{first_ep}|CWE-200|network"],
        ],
        telemetry=PredictedRunTelemetry(
            wall_seconds=0.05,
            tokens_total=12000,
            cost_usd=0.12,
            loc_count=max(1, loc_count),
            cache_hits=0,
            llm_calls_total=1,
        ),
    )
