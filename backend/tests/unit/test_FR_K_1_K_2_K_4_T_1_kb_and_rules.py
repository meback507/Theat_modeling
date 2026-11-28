"""Step 15 TDD unit tests: KB validation/import, starter rules schema, and candidate evaluation.

Requirements: FR-K-1, FR-K-2, FR-K-4, FR-T-1.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from tmp.core.common.exceptions import ValidationError
from tmp.core.kb.importer import (
    KBItemSpec,
    KBSeedBundle,
    KBSourceSpec,
    load_builtin_kb_bundles,
    validate_kb_bundle,
)
from tmp.core.kb.rules_loader import (
    compute_rule_pack_manifests,
    discover_rule_files,
    load_all_starter_rules,
    load_rule_test_cases,
)
from tmp.engine.candidates import canonical_threat_key_for
from tmp.engine.evaluator import evaluate_rules_on_graph

REPO_ROOT = Path(__file__).resolve().parents[3]
RULES_DIR = REPO_ROOT / "backend" / "rules"
KB_DIR = REPO_ROOT / "backend" / "kb"

EXPECTED_STARTER_RULE_IDS = {
    "STR-S-001",
    "STR-S-002",
    "STR-T-001",
    "STR-T-002",
    "STR-R-001",
    "STR-I-001",
    "STR-I-002",
    "STR-D-001",
    "STR-E-001",
    "API-BOLA-001",
    "API-AUTH-001",
    "API-BOPLA-001",
    "API-RES-001",
    "API-BFLA-001",
    "API-SSRF-001",
    "API-MISCONF-001",
    "API-INV-001",
    "SUP-001",
    "SUP-002",
    "ENV-001",
    "ENV-002",
    "ENV-003",
    "OPS-001",
    "GRAPH-001",
    "GRAPH-002",
    "AI-001",
    "PRIV-001",
}


def test_FR_K_1_K_4_kb_bundles_include_licenses_and_reject_long_text() -> None:
    """FR-K-1, FR-K-4: Every KB source has version and license; long copyrighted text is blocked."""
    bundles = load_builtin_kb_bundles(KB_DIR)
    source_ids = {b.source.id for b in bundles}
    assert {
        "cwe",
        "capec",
        "attack_enterprise",
        "attack_cloud",
        "atlas",
        "owasp_top10",
        "owasp_api",
        "owasp_llm",
        "owasp_asvs",
        "linddun",
        "nist_800_53",
        "cis_controls",
        "csa_ccm",
        "mitigations",
    } <= source_ids
    for bundle in bundles:
        validate_kb_bundle(bundle)
        assert bundle.source.version
        assert bundle.source.license

    bad_bundle = KBSeedBundle(
        source=KBSourceSpec(id="bad", name="Bad", version="1.0", license=""),
        items=[KBItemSpec(code="BAD-1", title="Short", body={"summary": "ok"})],
    )
    with pytest.raises(ValidationError):
        validate_kb_bundle(bad_bundle)

    oversized_bundle = KBSeedBundle(
        source=KBSourceSpec(id="bad2", name="Bad 2", version="1.0", license="MIT"),
        items=[KBItemSpec(code="BAD-2", title="Too long", body={"summary": "x" * 700})],
    )
    with pytest.raises(ValidationError):
        validate_kb_bundle(oversized_bundle)


def test_FR_K_2_all_starter_rules_validate_against_schema_and_have_manifests() -> None:
    """FR-K-2: All 27 starter rules pass rule.schema.json and yield deterministic hashes."""
    discovered = discover_rule_files(RULES_DIR)
    rules = load_all_starter_rules(RULES_DIR)
    loaded_ids = {r.id for r in rules}
    assert len(discovered) >= len(EXPECTED_STARTER_RULE_IDS)
    assert EXPECTED_STARTER_RULE_IDS <= loaded_ids

    manifest_a = compute_rule_pack_manifests(rules)
    manifest_b = compute_rule_pack_manifests(list(reversed(rules)))
    assert manifest_a.combined_hash == manifest_b.combined_hash
    assert len(manifest_a.combined_hash) == 64


def test_FR_T_1_every_starter_rule_passes_test_cases_including_unknown_handling() -> None:
    """FR-K-2, FR-T-1: Execute every starter rule unit test case including unknown handling."""
    rules = load_all_starter_rules(RULES_DIR)
    by_id = {r.id: r for r in rules}

    for rule_id in sorted(EXPECTED_STARTER_RULE_IDS):
        rule = by_id[rule_id]
        test_path = RULES_DIR / rule.pack / f"{rule_id}.test.yaml"
        assert test_path.is_file(), f"Missing rule test file: {test_path}"
        suite = load_rule_test_cases(test_path)
        assert suite.cases, f"No test cases in {test_path}"
        assert any(case.covers_unknown for case in suite.cases), (
            f"Rule {rule_id} must explicitly test unknown handling"
        )

        for case in suite.cases:
            candidates = evaluate_rules_on_graph(
                rules=[rule],
                nodes=case.nodes,
                edges=case.edges,
                facts=case.facts,
                project_id=case.project_id,
            )
            assert len(candidates) == case.expect_emitted, (
                f"{rule_id}/{case.name}: expected {case.expect_emitted}, got {len(candidates)}"
            )
            if case.expect_emitted > 0:
                cand = candidates[0]
                assert cand.rule_id == rule_id
                assert cand.tags, f"{rule_id} candidate must carry tags"
                assert cand.mitigation_refs, f"{rule_id} candidate must carry mitigation_refs"
                if case.expect_needs_info is not None:
                    assert cand.needs_info is case.expect_needs_info
                if case.supporting_confidences:
                    expected_min = min(case.supporting_confidences)
                    assert cand.confidence <= expected_min


def test_FR_T_1_canonical_threat_key_deterministic_and_sensitive() -> None:
    """FR-T-1: Canonical threat key depends deterministically on target, weakness, vector."""
    k1 = canonical_threat_key_for(
        target_stable_key="app.http_endpoint:GET /orders/{id}",
        weakness_class="broken_object_level_authorization",
        attack_vector="parameter_tampering",
    )
    k2 = canonical_threat_key_for(
        target_stable_key="app.http_endpoint:GET /orders/{id}",
        weakness_class="broken_object_level_authorization",
        attack_vector="parameter_tampering",
    )
    k3 = canonical_threat_key_for(
        target_stable_key="app.http_endpoint:POST /orders",
        weakness_class="broken_object_level_authorization",
        attack_vector="parameter_tampering",
    )
    assert k1 == k2
    assert k1 != k3
    assert isinstance(k1, str) and len(k1) > 10
    _ = Any
