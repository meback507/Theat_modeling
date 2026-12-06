"""Step 42 / Phase 4 Exit TDD tests: Reference IT Estate evaluation & security review.

Requirements: FR-IT-1, FR-IT-2, FR-IT-3, FR-IT-4, FR-IT-5, FR-IT-6, FR-IT-7, FR-IT-8.
"""

from __future__ import annotations

import csv
import io
import json
import sys
from pathlib import Path

import pytest

from tmp.core.common.exceptions import ValidationError
from tmp.estate.catalog import OPAQUE_APP_DISCLAIMER, validate_estate_fact_subject_depth
from tmp.estate.ingestors import parse_estate_source

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from eval.estate_runner import evaluate_estate_benchmark  # noqa: E402


def test_FR_IT_1_8_ref_it_estate_benchmark_passes_all_thresholds() -> None:
    """Reference IT Estate benchmark achieves attack-path recall, ranking, conflict & disclaimer."""
    res = evaluate_estate_benchmark("ref_it_estate")
    assert res.passed is True, f"Estate eval violations: {res.violations}"
    assert res.violations == []
    assert res.attack_path_recall >= 0.90
    assert res.top_path_ranking_correct is True
    assert res.design_vs_observed_accuracy == 1.0
    assert res.coverage_accuracy >= 0.90
    assert res.evidence_validity_rate == 1.0
    assert res.stability == 1.0
    assert res.opaque_app_disclaimer_present is True
    assert res.primary_output_is_ranked_paths is True
    assert res.unknown_controls_have_searched is True


def test_FR_IT_security_adversarial_inputs_redaction_and_opaque_guards() -> None:
    """Adversarial filenames, secrets, CSV formulas, and app-depth facts are safely controlled."""
    # 1. Path traversal filename rejected
    with pytest.raises(ValidationError):
        parse_estate_source(
            source_kind="firewall",
            filename="../../etc/passwd.csv",
            content=b"src_zone,dst_zone,protocol,port,action\na,b,tcp,80,allow\n",
        )

    # 2. Secrets / API tokens embedded in source descriptions are scrubbed from Evidence excerpts
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    fake_email = "secops@corp.invalid"
    secret_payload = json.dumps(
        {
            "idp": {"id": "entra-sec", "name": "Entra ID"},
            "accounts": [
                {
                    "id": "svc-leak",
                    "name": f"{fake_aws} {fake_email}",
                    "tier": "tier1",
                    "mfa": False,
                }
            ],
        }
    ).encode("utf-8")
    parsed = parse_estate_source(
        source_kind="ad_entra",
        filename="secret-leak.json",
        content=secret_payload,
    )
    for node in parsed.nodes:
        excerpt = node.evidence.excerpt_redacted or ""
        assert fake_aws not in excerpt
        assert fake_email not in excerpt
    for fact in parsed.facts:
        for ev in fact.evidence:
            excerpt = ev.excerpt_redacted or ""
            assert fake_aws not in excerpt
            assert fake_email not in excerpt

    # 3. Opaque application_asset rejects deep code-level fact keys (FR-IT-6)
    with pytest.raises(ValidationError):
        validate_estate_fact_subject_depth(
            subject_node_type="application_asset",
            fact_key="http.route.handler",
        )

    # 4. CSV export neutralizes dangerous spreadsheet formulas while keeping opaque disclaimer
    res = evaluate_estate_benchmark("ref_it_estate")
    assert OPAQUE_APP_DISCLAIMER in res.exports["md"]
    assert OPAQUE_APP_DISCLAIMER in res.exports["json"]
    assert OPAQUE_APP_DISCLAIMER in res.exports["csv"]
    csv_rows = list(csv.DictReader(io.StringIO(res.exports["csv"])))
    assert len(csv_rows) >= 1
    for row in csv_rows:
        for val in row.values():
            assert not str(val).startswith(("=", "+", "-", "@"))


def test_phase4_self_threat_model_document_present_and_complete() -> None:
    """Verify docs/security/self-threat-model-phase4.md documents Phase 4 boundaries & controls."""
    tm_path = REPO_ROOT / "docs" / "security" / "self-threat-model-phase4.md"
    assert tm_path.is_file()
    content = tm_path.read_text(encoding="utf-8")
    for required_topic in (
        "OPAQUE_APP_DISCLAIMER",
        "recursive CTE",
        "Design-vs-Observed",
        "import-linter",
        "Redactor",
        "CSV",
    ):
        assert required_topic.lower() in content.lower()
