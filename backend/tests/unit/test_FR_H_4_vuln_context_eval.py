"""Step 31 evaluation tests: Vulnerability Context labeled benchmark & Phase 2b exit gate.

Requirements: FR-H-4, 12-TEST-EVAL s2.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from pytest import CaptureFixture

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def test_FR_H_4_vuln_context_labeled_benchmarks_zero_wrongly_downgraded(
    tmp_path: Path,
) -> None:
    """FR-H-4 & Phase 2b exit: 0 exploitable downgraded, mapping >= 0.85, dedupe >= 0.90."""
    from eval.runner import run_evaluation
    from eval.thresholds import DEFAULT_THRESHOLDS_PATH

    for bench in ("mini_payments", "mini_spring_billing"):
        res = run_evaluation(
            benchmark=bench,
            thresholds_path=DEFAULT_THRESHOLDS_PATH,
            out_root=tmp_path / "out",
        )
        assert res.passed is True, f"{bench} violations: {res.violations}"
        assert res.violations == []
        assert res.metrics["wrongly_downgraded_exploitable_findings"] == 0.0
        assert (res.metrics["vc_mapping_accuracy"] or 0.0) >= 0.85
        assert (res.metrics["vc_dedupe_accuracy"] or 0.0) >= 0.90


def test_FR_H_4_threshold_blocks_phase_exit_when_exploitable_finding_wrongly_downgraded() -> None:
    """Phase 2b exit gate rejects output that wrongly deprioritizes exploitable items."""
    from eval.thresholds import DEFAULT_THRESHOLDS_PATH, evaluate_thresholds, load_thresholds

    cfg = load_thresholds(DEFAULT_THRESHOLDS_PATH)
    violations = evaluate_thresholds(
        {
            "wrongly_downgraded_exploitable_findings": 1.0,
            "vc_mapping_accuracy": 1.0,
            "vc_dedupe_accuracy": 1.0,
        },
        cfg,
        stack_mode="adapter",
    )
    assert any(
        v.metric == "wrongly_downgraded_exploitable_findings" and v.blocking for v in violations
    )


def test_FR_H_4_adversarial_unverified_controls_never_downgrade_exploitable_findings() -> None:
    """Unverified or mismatched-CWE controls never drop exploitable items to deprioritized."""
    from eval.vc_runner import evaluate_vc_benchmark

    mini_payments_dir = REPO_ROOT / "eval" / "synthetic" / "mini_payments"
    # Even if unverified controls claim coverage, exploitable items stay non-deprioritized
    triages = evaluate_vc_benchmark(
        mini_payments_dir,
        "mini_payments",
        force_unverified_controls=True,
    )
    assert len(triages) >= 8
    by_id = {t.finding_id: t for t in triages}
    # Exploitable SQLi, XSS, and KEV CVE must never be deprioritized
    for exp_id in ("mp-f1", "mp-f2", "mp-f3", "mp-f4", "mp-f5", "mp-f6"):
        assert by_id[exp_id].tier != "deprioritized"


def test_NFR_13_phase2b_smoke_and_security_threat_model(
    capsys: CaptureFixture[str],
) -> None:
    """Phase 2b self-security addendum and eval/smoke output include VC benchmark metrics."""
    from eval.smoke import run_smoke

    threat_model = REPO_ROOT / "docs" / "security" / "self-threat-model-phase2b.md"
    assert threat_model.is_file()
    content = threat_model.read_text(encoding="utf-8")
    assert "tmp_vuln_runtime" in content
    assert "P-VULN-EXPLAIN" in content

    exit_code = run_smoke()
    assert exit_code == 0
    payload = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert payload["passed"] is True
    mp_vc = payload["vc_benchmarks"]["mini_payments"]
    msb_vc = payload["vc_benchmarks"]["mini_spring_billing"]
    assert mp_vc["wrongly_downgraded_exploitable_findings"] == 0.0
    assert mp_vc["vc_mapping_accuracy"] >= 0.85
    assert mp_vc["vc_dedupe_accuracy"] >= 0.90
    assert msb_vc["wrongly_downgraded_exploitable_findings"] == 0.0
