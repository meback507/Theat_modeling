"""Step 25 TDD unit tests: CI diff gate `--fail-on` logic & CI snippets validation.

Requirements: FR-I-2, FR-I-3, NFR-12.
Accept checks (11-BUILD-PLAN.md Step 25):
- `tmp diff --fail-on` returns exit code 2 when new/reopened unmitigated threats meet severity.
- Returns exit code 0 when threats are below threshold or mitigated/rejected/risk_accepted.
- Ready-made CI snippets in `docs/ci/` parse cleanly and contain no hardcoded tokens.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from tmp.cli.main import build_parser, evaluate_diff_fail_on

REPO_ROOT = Path(__file__).resolve().parents[3]


def _diff_payload(
    *,
    new_threats: list[dict[str, object]] | None = None,
    reopened_threats: list[dict[str, object]] | None = None,
) -> dict[str, object]:
    return {
        "version_a_id": "01930000-0000-7000-8000-000000000001",
        "version_b_id": "01930000-0000-7000-8000-000000000002",
        "new_threats": new_threats or [],
        "reopened_threats": reopened_threats or [],
        "summary": {
            "threats_new": len(new_threats or []),
            "threats_reopened": len(reopened_threats or []),
        },
    }


def test_FR_I_2_diff_fail_on_severity_and_unmitigated_filtering() -> None:
    """FR-I-2: Only unmitigated new/reopened threats >= threshold fail CI gate (exit code 2)."""
    # 1. Mitigated high threat & active low threat must PASS under --fail-on high
    passing_diff = _diff_payload(
        new_threats=[
            {
                "threat_key": "tk-high-mitigated",
                "title": "Mitigated SSRF",
                "state": "mitigated",
                "risk_level": "high",
                "residual_risk": "low",
            },
            {
                "threat_key": "tk-low-active",
                "title": "Verbose banner",
                "state": "proposed",
                "risk_level": "low",
                "residual_risk": "low",
            },
        ]
    )
    ok_res = evaluate_diff_fail_on(passing_diff, fail_on="high")
    assert ok_res["gate_status"] == "pass"
    assert ok_res["blocking_threats"] == []
    assert ok_res["exit_code"] == 0

    # 2. High threat reduced to medium residual risk passes under high, fails under medium
    residual_diff = _diff_payload(
        new_threats=[
            {
                "threat_key": "tk-residual-med",
                "title": "Controlled SQL path",
                "state": "verified",
                "risk_level": "high",
                "residual_risk": "medium",
            }
        ]
    )
    assert evaluate_diff_fail_on(residual_diff, fail_on="high")["exit_code"] == 0
    med_res = evaluate_diff_fail_on(residual_diff, fail_on="medium")
    assert med_res["exit_code"] == 2
    assert med_res["gate_status"] == "fail"
    assert [b["threat_key"] for b in med_res["blocking_threats"]] == ["tk-residual-med"]

    # 3. Reopened active critical threat MUST trigger exit code 2
    reopened_diff = _diff_payload(
        reopened_threats=[
            {
                "threat_key": "tk-reopen-crit",
                "change_kind": "reopened",
                "after": {
                    "threat_key": "tk-reopen-crit",
                    "title": "Auth bypass returned",
                    "state": "proposed",
                    "risk_level": "critical",
                    "residual_risk": "critical",
                },
            }
        ]
    )
    reopen_res = evaluate_diff_fail_on(reopened_diff, fail_on="high")
    assert reopen_res["exit_code"] == 2
    assert reopen_res["blocking_threats"][0]["source"] == "reopened"


def test_FR_I_2_I_3_cli_parser_diff_flags_and_ci_snippets() -> None:
    """FR-I-2 & FR-I-3: CLI parses `tmp diff` flags cleanly & docs/ci snippets are valid."""
    parser = build_parser()
    ns = parser.parse_args(
        ["diff", "--base", "ver-a", "--head", "ver-b", "--fail-on", "high", "--out", "diff.json"]
    )
    assert ns.command == "diff"
    assert ns.base_version_id == "ver-a"
    assert ns.head_version_id == "ver-b"
    assert ns.fail_on == "high"

    ci_dir = REPO_ROOT / "docs" / "ci"
    assert (ci_dir / "README.md").is_file()
    gh_yaml = yaml.safe_load((ci_dir / "github-actions.yml").read_text(encoding="utf-8"))
    assert isinstance(gh_yaml, dict)
    assert "jobs" in gh_yaml
    gl_yaml = yaml.safe_load((ci_dir / "gitlab-ci.yml").read_text(encoding="utf-8"))
    assert isinstance(gl_yaml, dict)
    jenkins_txt = (ci_dir / "Jenkinsfile").read_text(encoding="utf-8")
    assert "tmp diff" in jenkins_txt
    assert "--fail-on" in jenkins_txt
    assert "TMP_TOKEN" in jenkins_txt
