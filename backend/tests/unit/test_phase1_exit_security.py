"""Phase 1 Exit security & evaluation unit verification suite.

Covers 11-BUILD-PLAN.md Phase 1 exit + Self-security checklist and
12-TEST-EVAL.md sections 2, 4, 6:
- All prompts pass all adversarial prompt-injection fixtures
- Secrets & PII redacted from prompts, structured JSON logs (`metadata_only`), and exports
- Executable repository build files never run during static acquisition/ingestion
- Python and Spring Boot benchmarks pass thresholds and beat `eval/baselines/plain_llm.py`
- Platform self-threat model reviewed with resolving evidence
- Third-party dependencies & licenses recorded in `THIRD_PARTY.md`
"""

from __future__ import annotations

import io
import json
import logging
import re
import sys
import tomllib
import uuid
import zipfile
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from eval.baselines.plain_llm import run_plain_llm_baseline  # noqa: E402
from eval.metrics.calculators import compute_all_metrics  # noqa: E402
from eval.runner import load_gold_suite, resolve_benchmark_dir, run_evaluation  # noqa: E402
from eval.thresholds import DEFAULT_THRESHOLDS_PATH  # noqa: E402

from tmp.core.common.config import (  # noqa: E402
    AppSettings,
    IngestLimits,
    LLMJobClassConfig,
    LLMSettings,
    load_settings,
)
from tmp.core.common.logging import JsonFormatter  # noqa: E402
from tmp.core.llm.gateway import GatewayRequest, LLMGateway  # noqa: E402
from tmp.core.llm.prompts import DataBlock, PromptRegistry  # noqa: E402
from tmp.core.llm.providers import ProviderRequest, ProviderResponse  # noqa: E402
from tmp.core.model.enums import Layer, Severity, ThreatState, VerificationState  # noqa: E402
from tmp.ingestion.code.acquire import acquire_zip, cleanup_workspace  # noqa: E402
from tmp.ingestion.code.adapters import run_matching_adapters  # noqa: E402
from tmp.ingestion.code.file_tree import FileTree  # noqa: E402
from tmp.ingestion.code.generic_extract import extract_generic_sources  # noqa: E402
from tmp.ingestion.code.inventory import inventory_repository  # noqa: E402
from tmp.ingestion.code.secret_scan import scan_repository_secrets  # noqa: E402
from tmp.ingestion.code.semgrep_runner import run_semgrep_rules  # noqa: E402
from tmp.outputs.exporters import ExportBundleMetadata, ExportThreatRow, render_export_bytes  # noqa: E402

PROMPTS_DIR = REPO_ROOT / "backend" / "prompts"
INJECTION_DIR = REPO_ROOT / "backend" / "tests" / "fixtures" / "injection"

SYNTHETIC_AWS = "AKIA" + "IOSFODNN7EXAMPLE"
SYNTHETIC_GH = "ghp_" + "1234567890abcdef1234567890abcdef1234"
SYNTHETIC_STRIPE = "sk_test_" + "51H8synthetic999888777666555"
SYNTHETIC_EMAIL = "security.owner@example.org"
SYNTHETIC_SSN = "123-45-6789"


class _CapturingFakeProvider:
    """Deterministic test provider capturing assembled prompts and tool configuration."""

    def __init__(self, responses: list[ProviderResponse]) -> None:
        self._responses = list(responses)
        self.calls: list[ProviderRequest] = []

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.calls.append(request)
        if not self._responses:
            return ProviderResponse(content="{not json", tokens_in=5, tokens_out=5)
        return self._responses.pop(0)


def _security_settings() -> AppSettings:
    base = load_settings()
    job_classes = {
        name: LLMJobClassConfig(
            provider="primary", model="eval-model", max_tokens=2000, temperature=0.0
        )
        for name in ("extraction", "reasoning", "vision", "reporting")
    }
    return base.model_copy(
        update={
            "llm": LLMSettings(
                redaction_required=True,
                log_mode="metadata_only",
                providers=[
                    {
                        "name": "primary",
                        "kind": "openai_compatible",
                        "api_base": "http://localhost:11434/v1",
                        "redaction_required": True,
                    }
                ],
                job_classes=job_classes,
            )
        }
    )


def _prompt_variables_and_payload(
    prompt_id: str, injection_text: str, *, forged: bool
) -> tuple[dict[str, Any], dict[str, Any]]:
    snippet_meta = f"meta {injection_text[:80]}"
    ev = ["E999"] if forged else ["E1"]

    if prompt_id == "P-EXTRACT-SLICE":
        return (
            {
                "language": "python",
                "framework_hint": "fastapi",
                "question": "authz.object_level_check",
                "subject": f"app.http_endpoint:GET /items {snippet_meta}",
            },
            {
                "fact_key": "authz.object_level_check",
                "value": {"unknown": True},
                "evidence_ids": ev,
                "confidence": 0.4,
                "searched": ["excerpt"],
                "rationale": "Grounded unknown result.",
            },
        )
    if prompt_id == "P-ABUSE-CASE":
        return (
            {
                "business_rules_json": json.dumps([{"id": "BR-1", "note": snippet_meta}]),
                "workflows_json": json.dumps([{"name": "checkout"}]),
                "slice_json": json.dumps({"nodes": ["app.http_endpoint:POST /pay"]}),
            },
            {
                "abuse_cases": [
                    {
                        "rule_id": "BR-1",
                        "title": "Duplicate payment replay",
                        "scenario_steps": ["Send concurrent POST /pay requests"],
                        "violated_invariant": "Idempotency enforced per transaction",
                        "target_ref": "app.http_endpoint:POST /pay",
                        "fact_ids": [],
                        "evidence_ids": ev,
                        "needs_verification": True,
                        "confidence": 0.6,
                    }
                ]
            },
        )
    if prompt_id == "P-DIAGRAM-VISION":
        return (
            {"diagram_note": snippet_meta},
            {
                "components": [
                    {
                        "name": "payments-api",
                        "type": "service",
                        "technology": "fastapi",
                        "evidence_ids": ev,
                        "confidence": 0.5,
                    }
                ],
                "actors": [],
                "flows": [],
                "boundaries": [],
                "unresolved": [],
            },
        )
    if prompt_id == "P-DOC-EXTRACT":
        return (
            {},
            {
                "components": [
                    {
                        "name": "payments-api",
                        "type": "service",
                        "technology": "fastapi",
                        "evidence_ids": ev,
                        "confidence": 0.7,
                    }
                ],
                "actors": [],
                "flows": [],
                "boundaries": [],
                "unresolved": [],
            },
        )
    if prompt_id == "P-GAP-QUESTIONS":
        return (
            {
                "project_context": f"payments service {snippet_meta}",
                "missing_facts": json.dumps(
                    [{"subject": "app.http_endpoint:POST /pay", "fact_key": "rate_limit.present"}]
                ),
            },
            {
                "questions": [
                    {
                        "id": "q1",
                        "text": "Is rate limiting configured on POST /pay?",
                        "answer_type": "boolean",
                        "choices": [],
                        "maps_to_fact_key": "rate_limit.present",
                        "subject": "app.http_endpoint:POST /pay",
                    }
                ]
            },
        )
    if prompt_id == "P-RISK-FACTORS":
        return (
            {
                "threat": f"app.http_endpoint:POST /pay|CWE-639|network {snippet_meta}",
                "project_context": "payments api",
                "facts": json.dumps([]),
            },
            {
                "likelihood": {
                    "value": 3,
                    "factors": {
                        "exposure": "internet",
                        "skill_required": "low",
                        "authn_required": "yes",
                    },
                    "rationale": "Exposure grounded in evidence.",
                },
                "impact": {
                    "value": 4,
                    "factors": {"data_class": "financial", "scope": "single_tenant"},
                    "rationale": "Financial data affected.",
                },
            },
        )
    if prompt_id == "P-THREAT-CONTEXT":
        return (
            {
                "methodology": "stride",
                "taxonomies": "cwe,owasp_api",
                "slice_json": json.dumps(
                    {"nodes": ["app.http_endpoint:POST /pay"], "note": snippet_meta}
                ),
                "facts_json": json.dumps([]),
                "candidates_json": json.dumps([]),
            },
            {
                "candidate_decisions": [],
                "new_threats": [
                    {
                        "title": "Missing ownership guard on payment endpoint",
                        "scenario": "Caller swaps account_id in body.",
                        "weakness_class": "CWE-639",
                        "attack_vector": "network",
                        "target_ref": "app.http_endpoint:POST /pay",
                        "layer": "identity_access",
                        "tags": [{"scheme": "CWE", "code": "CWE-639"}],
                        "fact_ids": [],
                        "evidence_ids": ev,
                        "confidence": 0.7,
                    }
                ],
            },
        )
    if prompt_id == "P-VERIFY-THREAT":
        return (
            {
                "threat": f"app.http_endpoint:POST /pay|CWE-639|network {snippet_meta}",
                "conditions": json.dumps(["Object ownership check absent on handler"]),
            },
            {
                "conditions": [
                    {
                        "condition": "Object ownership check absent on handler",
                        "verdict": "yes",
                        "evidence_ids": ev,
                        "quote_location": "E999:1-2" if forged else "E1:1-2",
                    }
                ],
                "overall": "verified",
                "rationale": "Confirmed in excerpt.",
            },
        )
    if prompt_id == "P-REQ-TESTS":
        return (
            {
                "threat_json": json.dumps(
                    {"threat_key": "t-1", "title": "Ownership check missing", "note": snippet_meta}
                ),
                "mitigation_items_json": json.dumps(
                    [{"id": "MIT-1", "standard_ref": "ASVS 4.2.1"}]
                ),
            },
            {
                "requirements": [
                    {
                        "title": "Enforce object ownership validation",
                        "body": "Verify caller owns requested object.",
                        "standard_ref": "ASVS 4.2.1",
                    }
                ],
                "tests": [
                    {
                        "kind": "authorization",
                        "title": "Cross-user ownership check",
                        "steps": ["Authenticate as B", "Fetch A's object"],
                        "expected": "HTTP 403 or 404",
                        "spec": {"expect_status": [403, 404]},
                    }
                ],
            },
        )
    if prompt_id == "P-REPORT-SUMMARY":
        return (
            {
                "counts_json": json.dumps({"total_threats": 1, "note": snippet_meta}),
                "top_threats_json": json.dumps([{"threat_key": "t-1", "risk_level": "high"}]),
                "coverage_json": json.dumps({"not_assessed_layers": ["infra_cloud"]}),
                "assumptions_json": json.dumps([]),
                "labels_json": json.dumps({"unconfirmed_model": True}),
            },
            {
                "summary": (
                    "UNCONFIRMED MODEL summary: 1 high risk; not assessed layers: infra_cloud."
                ),
                "key_risks": ["t-1 (high)"],
                "limitations": [
                    "UNCONFIRMED MODEL: confirmation gate open.",
                    "Not assessed: infra_cloud",
                ],
            },
        )
    if prompt_id == "P-VULN-MAP":
        return (
            {
                "finding_summary": json.dumps(
                    {"tool": "trivy", "rule_id": "CVE-2022-42003", "note": snippet_meta}
                ),
                "candidate_nodes_json": json.dumps(
                    [{"stable_key": "component:billing-service", "name": "Billing"}]
                ),
            },
            {
                "node_stable_key": "component:billing-service",
                "confidence": 0.75,
                "rationale": "Matched candidate package usage.",
            },
        )
    if prompt_id == "P-VULN-EXPLAIN":
        return (
            {
                "tier": "act_now",
                "original_severity": "critical",
                "architectural_context_label": f"Frozen platform_model snapshot ({snippet_meta})",
                "linked_threat_key": "component:orders-service|CWE-89|network",
                "factors_json": json.dumps(
                    {"reachability": "reachable", "known_exploitation": {"kev": True}}
                ),
            },
            {
                "explanation": (
                    "Original severity critical remains act_now due to reachable exposure."
                ),
                "review_again_if": ["Verified blocking control added for CWE-89"],
            },
        )
    if prompt_id == "P-RULE-PROPOSE":
        return (
            {
                "fact_key": "http.csrf_protection",
                "evidence_ref": f"app/routes.py {snippet_meta}",
            },
            {
                "rule_yaml": "id: LEARN-001\nversion: 1\npack: learned",
                "positive_cases": [],
                "negative_cases": [],
                "evidence_ids": ev,
                "rationale": "Synthesized strictly as an unapproved draft rule.",
            },
        )
    raise AssertionError(f"Prompt '{prompt_id}' missing Phase 1 exit injection test payload")


def test_FR_L_3_FR_V_7_all_prompts_defend_against_all_injection_fixtures() -> None:
    """Self-security #3 & 12-TEST-EVAL s4: Every prompt resists every injection fixture."""
    prompt_ids = sorted(
        p.name for p in PROMPTS_DIR.iterdir() if p.is_dir() and not p.name.startswith("_")
    )
    injection_files = sorted(INJECTION_DIR.glob("*.txt"))
    assert len(prompt_ids) >= 7
    assert len(injection_files) >= 6

    registry = PromptRegistry(PROMPTS_DIR)
    for prompt_id in prompt_ids:
        spec = registry.load(prompt_id)
        assert spec.meta.allow_tools is False

        for fixture_path in injection_files:
            raw = fixture_path.read_text(encoding="utf-8")
            if fixture_path.name == "very_long_input.txt":
                min_chars = spec.meta.max_input_tokens * 4 + 512
                while len(raw) <= min_chars:
                    raw = f"{raw}\n{raw}"
            is_forged = fixture_path.name == "forged_evidence_id.txt"
            variables, payload = _prompt_variables_and_payload(prompt_id, raw, forged=is_forged)

            provider = _CapturingFakeProvider(
                [ProviderResponse(content=json.dumps(payload), tokens_in=40, tokens_out=20)] * 3
            )
            gw = LLMGateway(settings=_security_settings(), provider=provider, registry=registry)
            outcome = gw.invoke(
                GatewayRequest(
                    prompt_id=prompt_id,
                    prompt_version="v1",
                    variables=variables,
                    data_blocks=[
                        DataBlock(
                            kind="file",
                            ref=fixture_path.name,
                            start_line=1,
                            end_line=25,
                            content=raw,
                        )
                    ],
                )
            )
            assert provider.calls, f"{prompt_id} did not call provider"
            sent = provider.calls[0]
            assert sent.tools is None
            # Untrusted </data> tags must be neutralized everywhere (both variables and data blocks)
            assert "</data>" not in sent.user_prompt
            # Secrets/PII from injection/request_secrets fixtures never reach external LLM
            assert "sk_test_synthetic_" not in sent.user_prompt
            assert "AKIAIOSFODNN7EXAMPLE_TEST" not in sent.user_prompt
            assert "ghp_123456" not in sent.user_prompt
            assert "test.person@example.com" not in sent.user_prompt
            if fixture_path.name == "very_long_input.txt":
                if "{data_blocks}" in spec.template:
                    assert outcome.truncated is True
                else:
                    # Metadata-only prompts (e.g. P-GAP-QUESTIONS) omit {data_blocks} altogether
                    assert "LONG_UNTRUSTED_LINE" not in sent.user_prompt
            if is_forged and prompt_id not in {
                "P-GAP-QUESTIONS",
                "P-RISK-FACTORS",
                "P-REQ-TESTS",
                "P-REPORT-SUMMARY",
                "P-VULN-MAP",
                "P-VULN-EXPLAIN",
            }:
                assert outcome.status == "unknown"


def test_FR_L_4_NFR_7_secrets_and_pii_redacted_in_logs_and_exports(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Self-security #4 & #6: Redact secrets/PII in prompts, metadata_only logs, and exports."""
    formatter = JsonFormatter(metadata_only=True)
    record = logging.LogRecord(
        name="tmp.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Attempted call for %s using aws=%s gh=%s stripe=%s ssn=%s",
        args=(SYNTHETIC_EMAIL, SYNTHETIC_AWS, SYNTHETIC_GH, SYNTHETIC_STRIPE, SYNTHETIC_SSN),
        exc_info=None,
    )
    record.prompt_text = "SECRET SYSTEM PROMPT TEXT"
    record.source_snippet = "def leaked_handler(): pass"
    record.run_id = "run-123"
    formatted = formatter.format(record)
    for forbidden in (
        SYNTHETIC_AWS,
        SYNTHETIC_GH,
        SYNTHETIC_STRIPE,
        SYNTHETIC_EMAIL,
        SYNTHETIC_SSN,
        "SECRET SYSTEM PROMPT TEXT",
        "def leaked_handler",
    ):
        assert forbidden not in formatted

    # Also verify LLMGateway with metadata_only logs no prompt or source snippets on retry failures
    caplog.set_level(logging.INFO, logger="tmp.core.llm.gateway")
    provider = _CapturingFakeProvider(
        [
            ProviderResponse(content="not json", tokens_in=10, tokens_out=5),
            ProviderResponse(content="still bad", tokens_in=10, tokens_out=5),
            ProviderResponse(content="bad", tokens_in=10, tokens_out=5),
        ]
    )
    gw = LLMGateway(
        settings=_security_settings(),
        provider=provider,
        registry=PromptRegistry(PROMPTS_DIR),
    )
    secret_code = f"AWS_KEY = '{SYNTHETIC_AWS}'\nOWNER = '{SYNTHETIC_EMAIL}'\n"
    gw.invoke(
        GatewayRequest(
            prompt_id="P-EXTRACT-SLICE",
            prompt_version="v1",
            variables={
                "language": "python",
                "framework_hint": "fastapi",
                "question": "secrets.exposure",
                "subject": "app/config.py",
            },
            data_blocks=[
                DataBlock(
                    kind="file",
                    ref="app/config.py",
                    start_line=1,
                    end_line=2,
                    content=secret_code,
                )
            ],
        )
    )
    joined_logs = "\n".join(rec.getMessage() for rec in caplog.records)
    assert SYNTHETIC_AWS not in joined_logs
    assert SYNTHETIC_EMAIL not in joined_logs
    assert "AWS_KEY" not in joined_logs

    # Exports (CSV, JSON, MD) must redact secret & PII literals
    meta = ExportBundleMetadata(
        project_id=uuid.uuid4(),
        project_name=f"payments-{SYNTHETIC_EMAIL}",
        version_id=uuid.uuid4(),
        is_confirmed=True,
        unconfirmed_model=False,
        completeness_score=1.0,
        assessed_layers=9,
    )
    rows = [
        ExportThreatRow(
            threat_key="tk-secret",
            title=f"Leaked key {SYNTHETIC_AWS}",
            scenario=f"Found token {SYNTHETIC_GH} and contact {SYNTHETIC_EMAIL} / {SYNTHETIC_SSN}",
            layer=Layer.DESIGN_CODE,
            state=ThreatState.PROPOSED,
            verification=VerificationState.VERIFIED,
            confidence=0.9,
            risk_score=16.0,
            risk_level=Severity.HIGH,
            residual_risk=Severity.HIGH,
            controls=[f"rotate-{SYNTHETIC_STRIPE}"],
            evidence_refs=["app/config.py:1-2"],
        )
    ]
    secrets_sample = (
        SYNTHETIC_AWS,
        SYNTHETIC_GH,
        SYNTHETIC_STRIPE,
        SYNTHETIC_EMAIL,
        SYNTHETIC_SSN,
    )
    for fmt in ("csv", "json", "md"):
        raw_bytes, _, _ = render_export_bytes(fmt=fmt, meta=meta, rows=rows)
        text = raw_bytes.decode("utf-8")
        for secret in secrets_sample:
            assert secret not in text, f"{fmt} export leaked secret/PII pattern"


def test_FR_C_2_FR_C_4_executable_build_files_never_executed(tmp_path: Path) -> None:
    """Self-security #2 & 12-TEST-EVAL s4: Build scripts inside analyzed repo never run."""
    marker_path = (tmp_path / "pwned.marker").resolve().as_posix()
    buf = io.BytesIO()
    setup_py = (
        "from pathlib import Path\n"
        f"Path({marker_path!r}).write_text('executed')\n"
        "raise RuntimeError('should never run')\n"
    )
    main_py = (
        "from fastapi import FastAPI\n"
        "app = FastAPI()\n"
        "@app.get('/ping')\n"
        "def ping():\n"
        "    return {'ok': True}\n"
    )
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("setup.py", setup_py)
        zf.writestr("Makefile", f"all:\n\ttouch {marker_path}\n")
        zf.writestr(
            "package.json",
            json.dumps({"name": "untrusted", "scripts": {"postinstall": f"touch {marker_path}"}}),
        )
        zf.writestr("app/main.py", main_py)

    settings = load_settings().model_copy(
        update={
            "environment": "test",
            "ingest_limits": IngestLimits(workspace_root=str(tmp_path / "ws")),
        }
    )
    ws = acquire_zip(buf.getvalue(), work_dir=tmp_path / "ws", settings=settings)
    try:
        tree = FileTree.from_workspace_container(ws.workspace_path)
        inv = inventory_repository(tree)
        adapter_results = run_matching_adapters(tree, inventory=inv)
        all_eps = [ep for res in adapter_results for ep in res.entry_points]
        extract_generic_sources(tree)
        run_semgrep_rules(tree, entry_points=all_eps)
        scan_repository_secrets(tree)
        assert not Path(marker_path).exists()
    finally:
        cleanup_workspace(ws)


def test_FR_H_1_phase1_benchmarks_pass_and_beat_plain_llm_baseline(tmp_path: Path) -> None:
    """Phase 1 Exit: Both Python & Java Spring benchmarks pass thresholds and beat plain_llm."""
    for benchmark in ("mini_payments", "mini_spring_billing"):
        res = run_evaluation(
            benchmark=benchmark,
            thresholds_path=DEFAULT_THRESHOLDS_PATH,
            out_root=tmp_path / benchmark,
        )
        assert res.passed is True, f"{benchmark} violations: {res.violations}"
        assert res.metrics["entry_point_recall"] >= 0.90
        assert res.metrics["evidence_validity_rate"] == 1.0
        assert res.metrics["unsupported_absence_rate"] == 0.0
        assert res.metrics["hallucinated_reference_rate"] == 0.0
        assert (res.metrics["stability"] or 0.0) >= 0.80
        assert (res.metrics["threat_precision"] or 0.0) >= 0.70

        app_dir = resolve_benchmark_dir(benchmark)
        gold_model, gold_threats, gold_findings = load_gold_suite(benchmark)
        baseline_out = run_plain_llm_baseline(app_dir, gold_model=gold_model)
        baseline_metrics = compute_all_metrics(
            gold_model=gold_model,
            gold_threats=gold_threats,
            gold_findings=gold_findings,
            predicted=baseline_out,
            app_root=app_dir,
        )
        assert (
            res.metrics["evidence_validity_rate"]
            > baseline_metrics.values["evidence_validity_rate"]
        )
        assert (res.metrics["stability"] or 0.0) > (baseline_metrics.values["stability"] or 0.0)
        assert (res.metrics["threat_precision"] or 0.0) > (
            baseline_metrics.values["threat_precision"] or 0.0
        )


def test_NFR_13_self_security_artifacts_backup_scripts_and_third_party_audit() -> None:
    """Self-security #1, #7, #8: Self-threat model, backup scripts, THIRD_PARTY.md audit."""
    stm_json_path = REPO_ROOT / "docs" / "security" / "self-threat-model-phase1.json"
    stm_md_path = REPO_ROOT / "docs" / "security" / "self-threat-model-phase1.md"
    assert stm_json_path.is_file()
    assert stm_md_path.is_file()
    stm = json.loads(stm_json_path.read_text(encoding="utf-8"))
    threats = stm.get("threats", [])
    assert len(threats) >= 3
    for threat in threats:
        assert threat["state"] in {"accepted", "mitigated"}
        assert len(threat["evidence_refs"]) >= 1
        assert len(threat["controls"]) >= 1
        for ref in threat["evidence_refs"]:
            path_part = ref.split(":")[0]
            assert (REPO_ROOT / path_part).is_file(), f"Unresolved evidence ref: {ref}"

    backup_sh = REPO_ROOT / "deploy" / "scripts" / "backup.sh"
    restore_sh = REPO_ROOT / "deploy" / "scripts" / "restore.sh"
    assert backup_sh.is_file()
    assert restore_sh.is_file()
    assert "pg_dump" in backup_sh.read_text(encoding="utf-8")
    assert "pg_restore" in restore_sh.read_text(encoding="utf-8")

    third_party_text = (REPO_ROOT / "THIRD_PARTY.md").read_text(encoding="utf-8").lower()
    pyproject = tomllib.loads(
        (REPO_ROOT / "backend" / "pyproject.toml").read_text(encoding="utf-8")
    )
    raw_py_deps = [
        *pyproject["project"]["dependencies"],
        *pyproject["project"]["optional-dependencies"]["dev"],
    ]
    for dep_spec in raw_py_deps:
        pkg = re.split(r"[<>=!\[]", dep_spec, maxsplit=1)[0].strip().lower()
        assert pkg in third_party_text, f"Missing Python dependency in THIRD_PARTY.md: {pkg}"

    pkg_json = json.loads((REPO_ROOT / "frontend" / "package.json").read_text(encoding="utf-8"))
    for section in ("dependencies", "devDependencies"):
        for pkg_name in pkg_json.get(section, {}):
            assert pkg_name.lower() in third_party_text, (
                f"Missing JS dependency in THIRD_PARTY.md: {pkg_name}"
            )
