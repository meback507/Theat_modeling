"""Step 36 unit tests: Optional Jira, DefectDojo, and SonarQube HTTP adapters.

Requirements: FR-O-7, FR-X-15, AGENTS.md Rule 11.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

import httpx
import pytest

from tmp.adapters.defectdojo import DefectDojoAdapter, DefectDojoAdapterConfig
from tmp.adapters.http_base import (
    NormalizedExternalFinding,
    normalized_findings_to_sarif_bytes,
    read_env_secret,
)
from tmp.adapters.jira import JiraAdapter, JiraAdapterConfig, ThreatExportItem
from tmp.adapters.sonarqube import SonarQubeAdapter, SonarQubeAdapterConfig
from tmp.core.common.exceptions import ConfigurationError, ExternalServiceError


def test_FR_O_7_X_15_adapter_credential_guards_and_sarif_normalization() -> None:
    """Reject inline secrets cleanly, require configured env vars, and render valid SARIF."""
    with pytest.raises(ConfigurationError):
        JiraAdapterConfig(
            base_url="https://jira.example.org",
            project_key="SEC",
            email_env="JIRA_EMAIL",
            token_env="sk-inline-secret-value-9999",  # noqa: S106
        )

    with pytest.raises(ConfigurationError):
        read_env_secret("MISSING_ADAPTER_SECRET_VAR", environ={})

    with pytest.raises(ConfigurationError):
        SonarQubeAdapterConfig(
            base_url="ftp://sonar.example.org",
            project_key="svc",
            token_env="SQ_TOKEN",  # noqa: S106
        )

    findings = [
        NormalizedExternalFinding(
            tool="sonarqube",
            rule_id="python:S3649",
            cwe=["CWE-89"],
            title="SQL query built from untrusted input sk_test_51H8synthetic999888777666555",
            description="Pass parameterized query arguments.",
            severity="high",
            file="app/orders.py",
            line=42,
            external_id="AX-101",
            url=None,
        ),
        NormalizedExternalFinding(
            tool="defectdojo",
            rule_id="ZAP-400",
            cwe=[],
            title="Missing HSTS header",
            description="",
            severity="low",
            file=None,
            line=None,
            url="https://api.example.org/login",
            external_id="DD-1",
        ),
        NormalizedExternalFinding(
            tool="defectdojo",
            rule_id="GEN-1",
            cwe=[],
            title="Architecture gap",
            description="",
            severity="info",
            file=None,
            line=None,
            url=None,
        ),
    ]
    sarif_bytes = normalized_findings_to_sarif_bytes(tool_name="sonarqube", findings=findings)
    sarif = json.loads(sarif_bytes.decode("utf-8"))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "sonarqube"
    res = run["results"][0]
    assert res["ruleId"] == "python:S3649"
    assert "sk_test_51H8synthetic" not in res["message"]["text"]
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "app/orders.py"
    assert len(run["results"]) == 3


def test_FR_O_7_jira_push_and_two_way_status_reconciliation_offline() -> None:
    """FR-O-7: Jira adapter pushes threats and reconciles two-way status updates."""
    requests_seen: list[tuple[str, str, dict[str, Any] | None]] = []
    issue_store: dict[str, str] = {"SEC-10": "Done"}

    def _handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        requests_seen.append((request.method, request.url.path, body))
        if request.method == "POST" and request.url.path == "/rest/api/3/issue":
            issue_store["SEC-11"] = "To Do"
            return httpx.Response(201, json={"id": "10011", "key": "SEC-11"})
        if request.method == "GET" and request.url.path == "/rest/api/3/issue/SEC-10":
            return httpx.Response(
                200,
                json={"key": "SEC-10", "fields": {"status": {"name": issue_store["SEC-10"]}}},
            )
        if request.method == "GET" and request.url.path == "/rest/api/3/issue/SEC-11/transitions":
            return httpx.Response(
                200,
                json={"transitions": [{"id": "31", "name": "Done"}]},
            )
        if request.method == "POST" and request.url.path == "/rest/api/3/issue/SEC-11/transitions":
            assert body is not None
            assert body["transition"]["id"] == "31"
            issue_store["SEC-11"] = "Done"
            return httpx.Response(204)
        return httpx.Response(404, json={"error": "not found"})

    env = {"JIRA_EMAIL": "secbot@example.org", "JIRA_TOKEN": "jira-test-token"}
    cfg = JiraAdapterConfig(
        base_url="https://jira.example.org",
        project_key="SEC",
        email_env="JIRA_EMAIL",
        token_env="JIRA_TOKEN",  # noqa: S106
    )
    adapter = JiraAdapter(cfg, transport=httpx.MockTransport(_handler), environ=env)

    t1 = ThreatExportItem(
        id=str(uuid.uuid4()),
        threat_key="tk:sql-1",
        title="SQL Injection in orders endpoint",
        scenario="Untrusted input reaches raw SQL string.",
        risk_level="high",
        state="accepted",
        weakness_class="CWE-89",
        evidence_refs=["app/orders.py:42"],
    )
    t2 = ThreatExportItem(
        id=str(uuid.uuid4()),
        threat_key="tk:auth-2",
        title="Missing object ownership check",
        scenario="Caller accesses arbitrary account.",
        risk_level="critical",
        state="mitigated",
        weakness_class="CWE-639",
        evidence_refs=["app/accounts.py:19"],
    )
    t3 = ThreatExportItem(
        id=str(uuid.uuid4()),
        threat_key="tk:new-3",
        title="Unbounded rate limit",
        scenario="Public endpoint lacks throttling.",
        risk_level="medium",
        state="proposed",
        weakness_class="CWE-770",
        evidence_refs=["app/login.py:8"],
    )

    sync_res = adapter.reconcile_two_way(
        [t1, t2, t3],
        linked_keys={t1.id: "SEC-10", t2.id: "SEC-11"},
        local_updated_ids={t2.id},
    )
    assert len(sync_res.created) == 1
    assert sync_res.created[0].issue_key == "SEC-11"
    assert len(sync_res.pull_updates) == 1
    assert sync_res.pull_updates[0].threat_id == t1.id
    assert sync_res.pull_updates[0].to_state == "mitigated"
    assert len(sync_res.pushed_transitions) == 1
    assert sync_res.pushed_transitions[0].issue_key == "SEC-11"


def test_FR_O_7_X_15_defectdojo_and_sonarqube_push_pull_offline() -> None:
    """FR-O-7, FR-X-15: DefectDojo engagement push/pull & SonarQube issue pull normalize cleanly."""
    seen_uploads: list[str] = []

    def _dd_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/api/v2/import-scan/":
            seen_uploads.append(request.content.decode("utf-8", errors="ignore"))
            return httpx.Response(201, json={"test": 99, "engagement": 7})
        if request.method == "GET" and request.url.path == "/api/v2/findings/":
            return httpx.Response(
                200,
                json={
                    "next": None,
                    "results": [
                        {
                            "id": 501,
                            "title": "Server-Side Request Forgery",
                            "severity": "High",
                            "cwe": 918,
                            "cve": "CVE-2024-1234",
                            "file_path": "app/fetch.py",
                            "line": 27,
                            "description": "URL fetched from user payload",
                            "active": True,
                        }
                    ],
                },
            )
        return httpx.Response(404)

    dd = DefectDojoAdapter(
        DefectDojoAdapterConfig(
            base_url="https://dojo.example.org",
            engagement_id=7,
            token_env="DD_TOKEN",  # noqa: S106
        ),
        transport=httpx.MockTransport(_dd_handler),
        environ={"DD_TOKEN": "dd-token-val"},
    )
    push_res = dd.push_threats(
        engagement_id=7,
        threats=[
            ThreatExportItem(
                id=str(uuid.uuid4()),
                threat_key="tk:ssrf-1",
                title="SSRF via webhook URL",
                scenario="Unvalidated outbound URL",
                risk_level="high",
                state="proposed",
                weakness_class="CWE-918",
                evidence_refs=["app/fetch.py:27"],
            )
        ],
    )
    assert push_res.test_id == 99
    assert seen_uploads and "scan_type" in seen_uploads[0]

    pulled_dd = dd.pull_findings(engagement_id=7)
    assert len(pulled_dd) == 1
    assert pulled_dd[0].cwe == ["CWE-918"]
    assert pulled_dd[0].cve_ids == ["CVE-2024-1234"]
    assert pulled_dd[0].severity == "high"

    def _sq_handler(request: httpx.Request) -> httpx.Response:
        page = request.url.params.get("p", "1")
        if page == "1":
            return httpx.Response(
                200,
                json={
                    "paging": {"pageIndex": 1, "pageSize": 1, "total": 2},
                    "issues": [
                        {
                            "key": "SQ-1",
                            "rule": "python:S5131",
                            "severity": "BLOCKER",
                            "component": "payments-svc:app/render.py",
                            "line": 14,
                            "message": "Reflected XSS sink",
                            "tags": ["cwe", "owasp-a3"],
                            "cwe": ["79"],
                        }
                    ],
                },
            )
        return httpx.Response(
            200,
            json={
                "paging": {"pageIndex": 2, "pageSize": 1, "total": 2},
                "issues": [
                    {
                        "key": "SQ-2",
                        "rule": "python:S4423",
                        "severity": "MINOR",
                        "component": "payments-svc:app/tls.py",
                        "line": 9,
                        "message": "Weak TLS cipher suite (cwe-327)",
                        "tags": ["cwe-327"],
                    }
                ],
            },
        )

    sq = SonarQubeAdapter(
        SonarQubeAdapterConfig(
            base_url="https://sonar.example.org",
            project_key="payments-svc",
            token_env="SQ_TOKEN",  # noqa: S106
        ),
        transport=httpx.MockTransport(_sq_handler),
        environ={"SQ_TOKEN": "sq-token-val"},
    )
    sq_findings = sq.pull_issues(page_size=1)
    assert len(sq_findings) == 2
    assert sq_findings[0].file == "app/render.py"
    assert sq_findings[0].severity == "critical"
    assert "CWE-79" in sq_findings[0].cwe
    assert sq_findings[1].file == "app/tls.py"
    assert sq_findings[1].severity == "low"
    assert "CWE-327" in sq_findings[1].cwe

    # Error responses trigger ExternalServiceError with secrets redacted
    sq_err = SonarQubeAdapter(
        SonarQubeAdapterConfig(
            base_url="https://sonar.example.org",
            project_key="payments-svc",
            token_env="SQ_TOKEN",  # noqa: S106
        ),
        transport=httpx.MockTransport(
            lambda _r: httpx.Response(
                502, text="Upstream failure token=ghp_1234567890abcdef1234567890abcdef1234"
            )
        ),
        environ={"SQ_TOKEN": "sq-token-val"},
    )
    with pytest.raises(ExternalServiceError) as exc_info:
        sq_err.pull_issues()
    assert "ghp_1234" not in str(exc_info.value)
