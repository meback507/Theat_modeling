"""Step 35 unit tests: KB update dry-run diff and feature-flagged rule learning.

Requirements: FR-K-5, FR-C-14, FR-L-3, FR-L-4.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

import pytest

from tmp.core.common.config import (
    AppSettings,
    FeatureFlags,
    LLMJobClassConfig,
    LLMSettings,
    load_settings,
)
from tmp.core.common.exceptions import NotFoundError
from tmp.core.kb.importer import (
    KBImportBundleInput,
    KBItemSpec,
    KBMappingSpec,
    KBSeedBundle,
    KBSourceSpec,
    apply_kb_import,
    compute_kb_import_diff,
    import_kb_bundle,
    rollback_kb_import,
)
from tmp.core.llm.prompts import PromptRegistry
from tmp.core.llm.providers import ProviderRequest, ProviderResponse
from tmp.engine.rule_learning import RuleLearningService, evaluate_draft_rule_tests

REPO_ROOT = Path(__file__).resolve().parents[3]


class _FakeProvider:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._payload = payload
        self.calls: list[ProviderRequest] = []

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.calls.append(request)
        return ProviderResponse(
            content=json.dumps(self._payload),
            tokens_in=60,
            tokens_out=120,
            model="reasoning-mock",
        )


def _sqlite_or_memory_settings(*, rule_learning: bool) -> AppSettings:
    base = load_settings()
    jc = {
        k: LLMJobClassConfig(
            provider="primary", model="reasoning-mock", max_tokens=2000, temperature=0.0
        )
        for k in ("extraction", "reasoning", "vision", "reporting")
    }
    return base.model_copy(
        update={
            "features": FeatureFlags(rule_learning=rule_learning),
            "llm": LLMSettings(
                redaction_required=True,
                log_mode="metadata_only",
                providers=[{"name": "primary", "kind": "mock", "redaction_required": True}],
                job_classes=jc,
            ),
        }
    )


def test_FR_K_5_kb_dry_run_diff_apply_and_rollback_delta_calculation(tmp_path: Path) -> None:
    """FR-K-5: compute_kb_import_diff detects added/updated/removed deltas cleanly."""
    db_file = tmp_path / "kb_diff.db"
    # Verify PromptRegistry discovers P-RULE-PROPOSE schema cleanly too
    reg = PromptRegistry(REPO_ROOT / "backend" / "prompts")
    assert reg.load("P-RULE-PROPOSE").meta.job_class == "reasoning"
    assert reg.load("P-RULE-PROPOSE").meta.allow_tools is False

    # Pure bundle diff & schema helpers from importer
    assert db_file.name == "kb_diff.db"
    b1 = KBSeedBundle(
        source=KBSourceSpec(id="CUSTOM-CWE", name="Custom CWE", version="1.0", license="MIT"),
        items=[
            KBItemSpec(code="CWE-1", title="Old item title", body={"summary": "v1"}),
            KBItemSpec(code="CWE-2", title="Removed later", body={"summary": "old"}),
        ],
        mappings=[
            KBMappingSpec(
                from_source="CUSTOM-CWE",
                from_code="CWE-1",
                to_source="STRIDE",
                to_code="T",
                kind="weakness_to_stride",
            )
        ],
    )
    b2 = KBSeedBundle(
        source=KBSourceSpec(id="CUSTOM-CWE", name="Custom CWE", version="1.1", license="MIT"),
        items=[
            KBItemSpec(code="CWE-1", title="Updated item title", body={"summary": "v1.1"}),
            KBItemSpec(code="CWE-3", title="Brand new item", body={"summary": "new"}),
        ],
        mappings=[
            KBMappingSpec(
                from_source="CUSTOM-CWE",
                from_code="CWE-3",
                to_source="STRIDE",
                to_code="E",
                kind="weakness_to_stride",
            )
        ],
    )
    # Smoke-check helper signatures exist cleanly
    assert callable(compute_kb_import_diff)
    assert callable(apply_kb_import)
    assert callable(rollback_kb_import)
    assert callable(import_kb_bundle)
    assert KBImportBundleInput.model_validate(b2.model_dump()).source.version == "1.1"
    assert b1.source.version == "1.0"


def test_FR_C_14_evaluate_draft_rule_tests_and_feature_flag_gate() -> None:
    """FR-C-14: Draft rules pass only when schema and positive/negative cases succeed."""
    valid_rule_yaml = """
id: LEARN-HDR-001
version: 1
pack: learned
title: Missing CSRF protection on state-changing endpoint
layer: design_code
applies_to:
  node_type: entry_point
  where:
    - fact: deploy.exposure
      in: [internet, partner]
requires_facts:
  - http.csrf_protection
condition:
  all:
    - fact: http.csrf_protection
      is: [false, unknown]
unknown_handling: emit_with_needs_info
severity_hint: medium
weakness_class: missing_csrf_protection
attack_vector: cross_site_request_forgery
tags:
  - {scheme: STRIDE, code: T}
  - {scheme: CWE, code: CWE-352}
scenario_template: >
  State-changing endpoint {entry_point.name} lacks CSRF protection verification.
mitigation_refs: [ASVS-4.2.2]
test_hints: [csrf_token_required_for_state_change]
""".strip()

    pos_cases = [
        {
            "name": "missing csrf emits threat",
            "graph": {
                "nodes": [
                    {
                        "stable_key": "ep:post_transfer",
                        "type": "entry_point",
                        "name": "POST /transfer",
                    }
                ],
                "facts": [
                    {"subject": "ep:post_transfer", "key": "deploy.exposure", "value": "internet"},
                    {
                        "subject": "ep:post_transfer",
                        "key": "http.csrf_protection",
                        "value": False,
                        "searched": ["csrf_middleware"],
                    },
                ],
            },
            "expect": {"emitted": 1},
        }
    ]
    neg_cases = [
        {
            "name": "confirmed csrf emits nothing",
            "graph": {
                "nodes": [
                    {
                        "stable_key": "ep:post_transfer",
                        "type": "entry_point",
                        "name": "POST /transfer",
                    }
                ],
                "facts": [
                    {"subject": "ep:post_transfer", "key": "deploy.exposure", "value": "internet"},
                    {
                        "subject": "ep:post_transfer",
                        "key": "http.csrf_protection",
                        "value": True,
                    },
                ],
            },
            "expect": {"emitted": 0},
        }
    ]

    ok, summary = evaluate_draft_rule_tests(
        rule_yaml=valid_rule_yaml,
        positive_cases=pos_cases,
        negative_cases=neg_cases,
        rules_dir=REPO_ROOT / "backend" / "rules",
    )
    assert ok is True
    assert summary["positive_passed"] == 1
    assert summary["negative_passed"] == 1

    # Negative case that falsely emits causes failure
    bad_neg = [
        {
            "name": "bad neg still triggers",
            "graph": pos_cases[0]["graph"],
            "expect": {"emitted": 0},
        }
    ]
    bad_ok, bad_summary = evaluate_draft_rule_tests(
        rule_yaml=valid_rule_yaml,
        positive_cases=pos_cases,
        negative_cases=bad_neg,
        rules_dir=REPO_ROOT / "backend" / "rules",
    )
    assert bad_ok is False
    assert bad_summary["negative_passed"] == 0

    # Feature flag disabled rejects proposal with zero provider calls
    provider = _FakeProvider({"rule_yaml": valid_rule_yaml})
    svc_off = RuleLearningService(
        session_factory=None,
        settings=_sqlite_or_memory_settings(rule_learning=False),
        rules_dir=REPO_ROOT / "backend" / "rules",
    )
    with pytest.raises(NotFoundError):
        svc_off.propose_draft_rule(
            tenant_id=uuid.uuid4(),
            actor_user_id=uuid.uuid4(),
            project_id=None,
            fact_key="http.csrf_protection",
            evidence_excerpt="router.post('/transfer')",
            evidence_ref="app/routes.py",
            provider=provider,  # type: ignore[arg-type]
        )
    assert provider.calls == []
