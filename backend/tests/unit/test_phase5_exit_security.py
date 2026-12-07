"""Phase 5 Exit security, header, dependency & log non-leakage verification suite.

Requirements: NFR-1..14, FR-A-2, FR-A-6, FR-K-3, FR-L-3, FR-O-8, FR-S-2.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

from fastapi.testclient import TestClient

from tmp.api.app import create_app
from tmp.core.common.config import load_settings
from tmp.core.common.logging import JsonFormatter
from tmp.core.common.redaction import Redactor
from tmp.core.llm.prompts import PromptRegistry

REPO_ROOT = Path(__file__).resolve().parents[3]
PROMPTS_DIR = REPO_ROOT / "backend" / "prompts"


def test_NFR_13_phase5_self_threat_model_and_dependency_reconciliation() -> None:
    """Phase 5 Exit: Self-threat model and THIRD_PARTY dependency reconciliation."""
    md_path = REPO_ROOT / "docs" / "security" / "self-threat-model-phase5.md"
    json_path = REPO_ROOT / "docs" / "security" / "self-threat-model-phase5.json"
    assert md_path.is_file()
    assert json_path.is_file()

    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["phase"] == "5"
    assert data["checklist_complete"] is True
    threats = data["threats"]
    assert len(threats) >= 7
    for threat in threats:
        assert threat["state"] == "mitigated"
        assert len(threat["controls"]) >= 1
        assert len(threat["evidence_refs"]) >= 1
        for ref in threat["evidence_refs"]:
            file_part = ref.split(":")[0]
            assert (REPO_ROOT / file_part).is_file(), f"Missing evidence ref {ref}"

    pkg_json = json.loads((REPO_ROOT / "frontend" / "package.json").read_text(encoding="utf-8"))
    assert pkg_json.get("overrides", {}).get("dompurify") == "3.5.1"

    tp_text = (REPO_ROOT / "THIRD_PARTY.md").read_text(encoding="utf-8").lower()
    for token in ("dompurify", "3.5.1", "cross-spawn", "minimatch", "cryptography"):
        assert token in tp_text, f"Missing Phase 5 dependency entry '{token}' in THIRD_PARTY.md"

    caddy = (REPO_ROOT / "deploy" / "Caddyfile").read_text(encoding="utf-8")
    assert "Content-Security-Policy" in caddy
    assert "X-Content-Type-Options" in caddy
    assert "X-Frame-Options" in caddy


def test_NFR_1_api_security_headers_and_metadata_only_log_non_leakage() -> None:
    """Phase 5 Exit: API emits hardening headers & metadata_only logs redact secrets/PII."""
    app = create_app(load_settings().model_copy(update={"database_url": None}))
    client = TestClient(app)

    for path in ("/api/v1/health", "/api/v1/auth/oidc/config"):
        resp = client.get(path)
        assert resp.status_code == 200
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert resp.headers.get("X-Frame-Options") == "DENY"
        assert resp.headers.get("Referrer-Policy") == "no-referrer"
        assert resp.headers.get("X-Request-Id")

    synthetic_secret = "ghp_" + "9876543210fedcba9876543210fedcba9876"
    synthetic_email = "lead.auditor@corp.example"
    redactor = Redactor()
    res = redactor.redact(f"oidc failure for {synthetic_email} token={synthetic_secret}")
    assert sum(res.counts.values()) >= 2
    assert synthetic_secret not in res.text
    assert synthetic_email not in res.text

    formatter = JsonFormatter()
    record = logging.LogRecord(
        name="tmp.security",
        level=logging.INFO,
        pathname=__file__,
        lineno=68,
        msg=res.text,
        args=(),
        exc_info=None,
    )
    record.run_id = "run-step47"
    record.project_id = "proj-step47"
    record.tenant_id = "tenant-step47"
    formatted = formatter.format(record)
    parsed = json.loads(formatted)
    assert parsed["run_id"] == "run-step47"
    assert synthetic_secret not in formatted
    assert synthetic_email not in formatted


def test_FR_L_3_all_prompt_templates_remain_tool_free() -> None:
    """Phase 5 Exit: Verify every P-* prompt folder declares allow_tools=false cleanly."""
    prompt_ids = sorted(
        p.name for p in PROMPTS_DIR.iterdir() if p.is_dir() and not p.name.startswith("_")
    )
    assert len(prompt_ids) == 13
    registry = PromptRegistry(PROMPTS_DIR)
    for pid in prompt_ids:
        spec = registry.load(pid)
        assert spec.meta.allow_tools is False, f"Prompt {pid} unexpectedly enabled tools"
