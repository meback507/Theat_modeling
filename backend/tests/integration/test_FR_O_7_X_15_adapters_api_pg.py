"""Step 36 PG + API integration tests: optional Jira, DefectDojo & SonarQube adapters.

Requirements: FR-O-7, FR-X-15, AGENTS.md Rule 11.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import httpx
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from tests.integration.conftest import TenantPair

from tmp.api.app import create_app
from tmp.core.common.config import (
    AppSettings,
    AuthSettings,
    FeatureFlags,
    RateLimitSettings,
    load_settings,
)
from tmp.core.common.db import create_session_factory, tenant_session
from tmp.core.model.auth import hash_password
from tmp.core.model.enums import Layer, Role, Severity, ThreatState, VerificationState
from tmp.core.model.orm import ThreatORM
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.repositories import (
    ModelVersionRepository,
    ProjectRepository,
    RunRepository,
    ThreatRepository,
    UserRepository,
)


def _settings(postgres_url: str, tmp_dir: Path, *, vuln_context: bool = True) -> AppSettings:
    base = load_settings()
    return base.model_copy(
        update={
            "environment": "test",
            "database_url": postgres_url,
            "artifact_uri": (tmp_dir / "artifacts").as_uri(),
            "features": FeatureFlags(vuln_context=vuln_context),
            "auth": AuthSettings(
                cookie_secure=False,
                session_ttl_seconds=3600,
                secret_key=os.urandom(32).hex(),
            ),
            "rate_limits": RateLimitSettings(
                login_max_attempts=50,
                login_window_seconds=60,
                upload_max_requests=50,
            ),
        }
    )


def _login(client: TestClient, email: str, password: str) -> str:
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.cookies["tmp_csrf"]


def test_FR_O_7_X_15_adapters_settings_sync_and_vuln_pull_pg(
    migrated_engine_with_vuln: Engine,
    tenant_with_vuln: TenantPair,
    tmp_path: Path,
    monkeypatch: Any,
) -> None:
    """Adapters configure via env refs, sync Jira two-way, and pull Dojo/Sonar into VC."""
    monkeypatch.setenv("TEST_JIRA_EMAIL", "secbot@example.org")
    monkeypatch.setenv("TEST_JIRA_TOKEN", "jira-token-ok")
    monkeypatch.setenv("TEST_DD_TOKEN", "dd-token-ok")
    monkeypatch.setenv("TEST_SQ_TOKEN", "sq-token-ok")

    factory = create_session_factory(migrated_engine_with_vuln)
    db_url = migrated_engine_with_vuln.url.render_as_string(hide_password=False)

    with tenant_session(factory, tenant_with_vuln.tenant_a) as session:
        urepo = UserRepository(session)
        lead = urepo.create_user(
            email="admin-adp@alpha.example",
            name="Admin",
            password_hash=hash_password("pw-admin-123"),
            role=Role.ADMIN,
        )
        urepo.create_user(
            email="analyst-adp@alpha.example",
            name="Analyst",
            password_hash=hash_password("pw-analyst-123"),
            role=Role.ANALYST,
        )
        proj = ProjectRepository(session).create_project(
            kind="application",
            name="adapter-svc",
            created_by=lead.id,
        )
        run = RunRepository(session).create_run(
            project_id=proj.id,
            approach="code",
            config={},
            created_by=lead.id,
        )
        mrepo = ModelVersionRepository(session)
        ver = mrepo.create_version(project_id=proj.id, run_id=run.id, label="v1")
        node = mrepo.create_node(
            version_id=ver.id,
            stable_key="app.http_endpoint:POST /pay",
            type="entry_point",
            name="POST /pay",
            content_hash="h1",
            layer=Layer.APIS_INTEGRATIONS,
        )
        t1 = ThreatRepository(session).create_threat(
            project_id=proj.id,
            version_id=ver.id,
            threat_key="tk:adp-1",
            title="Missing ownership validation on payment",
            scenario="Caller supplies foreign order id.",
            layer=Layer.IDENTITY_ACCESS,
            weakness_class="CWE-639",
            attack_vector="idor",
            state=ThreatState.ACCEPTED,
            verification=VerificationState.VERIFIED,
            confidence=0.9,
            target_links=[("node", node.id)],
            evidence=[EvidenceInput(kind="file", ref="app/pay.py", range={"start_line": 12})],
        )
        t1.risk_level = Severity.HIGH
        t2 = ThreatRepository(session).create_threat(
            project_id=proj.id,
            version_id=ver.id,
            threat_key="tk:adp-2",
            title="Missing rate limit",
            scenario="Flood attacks exhaust worker pool.",
            layer=Layer.APIS_INTEGRATIONS,
            weakness_class="CWE-770",
            attack_vector="flood",
            state=ThreatState.PROPOSED,
            verification=VerificationState.PLAUSIBLE,
            confidence=0.8,
            target_links=[("node", node.id)],
            evidence=[EvidenceInput(kind="file", ref="app/pay.py", range={"start_line": 22})],
        )
        t2.risk_level = Severity.MEDIUM
        session.commit()
        proj_id, ver_id, t1_id, t2_id = proj.id, ver.id, t1.id, t2.id

    def _mock_transport(request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host == "jira.example.org":
            if request.method == "GET" and request.url.path == "/rest/api/3/issue/SEC-42":
                return httpx.Response(
                    200, json={"key": "SEC-42", "fields": {"status": {"name": "Done"}}}
                )
            if request.method == "POST" and request.url.path == "/rest/api/3/issue":
                return httpx.Response(201, json={"id": "200", "key": "SEC-43"})
        if host == "dojo.example.org":
            if request.method == "POST" and request.url.path == "/api/v2/import-scan/":
                return httpx.Response(201, json={"test": 17, "engagement": 5})
            if request.method == "GET" and request.url.path == "/api/v2/findings/":
                return httpx.Response(
                    200,
                    json={
                        "next": None,
                        "results": [
                            {
                                "id": 77,
                                "title": "Reflected XSS in checkout",
                                "severity": "High",
                                "cwe": 79,
                                "file_path": "app/pay.py",
                                "line": 30,
                                "description": "Unescaped query param",
                                "active": True,
                            }
                        ],
                    },
                )
        if host == "sonar.example.org" and request.url.path == "/api/issues/search":
            return httpx.Response(
                200,
                json={
                    "paging": {"pageIndex": 1, "pageSize": 50, "total": 1},
                    "issues": [
                        {
                            "key": "SQ-99",
                            "rule": "python:S3649",
                            "severity": "BLOCKER",
                            "component": "adapter-svc:app/pay.py",
                            "line": 14,
                            "message": "SQL query built from user input (cwe-89)",
                            "tags": ["cwe-89"],
                        }
                    ],
                },
            )
        return httpx.Response(404, json={"detail": "mock-not-found"})

    app = create_app(_settings(db_url, tmp_path, vuln_context=True))
    app.state.runtime.adapter_transport_override = httpx.MockTransport(_mock_transport)
    admin_c = TestClient(app)
    analyst_c = TestClient(app)
    admin_csrf = _login(admin_c, "admin-adp@alpha.example", "pw-admin-123")
    analyst_csrf = _login(analyst_c, "analyst-adp@alpha.example", "pw-analyst-123")

    # Standalone: without adapters enabled, core endpoints work normally
    assert admin_c.get("/api/v1/settings/adapters").status_code == 200
    assert analyst_c.get("/api/v1/settings/adapters").status_code == 403
    assert admin_c.get(f"/api/v1/projects/{proj_id}").status_code == 200

    # Inline secrets in token_env are rejected
    assert (
        admin_c.put(
            "/api/v1/settings/adapters",
            headers={"X-CSRF-Token": admin_csrf},
            json={
                "jira": {
                    "enabled": True,
                    "base_url": "https://jira.example.org",
                    "project_key": "SEC",
                    "email_env": "TEST_JIRA_EMAIL",
                    "token_env": "sk-inline-secret-value-1234",
                }
            },
        ).status_code
        == 422
    )

    # Save valid adapter config with env var refs
    r_cfg = admin_c.put(
        "/api/v1/settings/adapters",
        headers={"X-CSRF-Token": admin_csrf},
        json={
            "jira": {
                "enabled": True,
                "base_url": "https://jira.example.org",
                "project_key": "SEC",
                "email_env": "TEST_JIRA_EMAIL",
                "token_env": "TEST_JIRA_TOKEN",
            },
            "defectdojo": {
                "enabled": True,
                "base_url": "https://dojo.example.org",
                "engagement_id": 5,
                "token_env": "TEST_DD_TOKEN",
            },
            "sonarqube": {
                "enabled": True,
                "base_url": "https://sonar.example.org",
                "project_key": "adapter-svc",
                "token_env": "TEST_SQ_TOKEN",
            },
        },
    )
    assert r_cfg.status_code == 200, r_cfg.text
    cfg_body = r_cfg.json()
    assert cfg_body["jira"]["configured"] is True
    assert cfg_body["defectdojo"]["configured"] is True
    assert cfg_body["sonarqube"]["configured"] is True

    # Jira sync: t1 pulls Done->mitigated, t2 creates SEC-43
    r_jira = analyst_c.post(
        "/api/v1/adapters/jira/sync",
        headers={"X-CSRF-Token": analyst_csrf},
        json={
            "version_id": str(ver_id),
            "linked_keys": {str(t1_id): "SEC-42"},
            "push_missing": True,
            "apply_pull_updates": True,
        },
    )
    assert r_jira.status_code == 200, r_jira.text
    jira_body = r_jira.json()
    assert jira_body["created_keys"][str(t2_id)] == "SEC-43"
    assert jira_body["applied_state_updates"] == 1

    with tenant_session(factory, tenant_with_vuln.tenant_a) as session:
        t1_row = session.scalar(select(ThreatORM).where(ThreatORM.id == t1_id))
        assert t1_row is not None and t1_row.state == ThreatState.MITIGATED

    # DefectDojo push
    r_dd_push = analyst_c.post(
        "/api/v1/adapters/defectdojo/sync",
        headers={"X-CSRF-Token": analyst_csrf},
        json={"mode": "push", "version_id": str(ver_id)},
    )
    assert r_dd_push.status_code == 200, r_dd_push.text
    assert r_dd_push.json()["pushed_test_id"] == 17

    # Freeze VC snapshot & pull from SonarQube + DefectDojo into VC
    snap_id = analyst_c.post(
        "/api/v1/vuln/snapshots",
        headers={"X-CSRF-Token": analyst_csrf},
        json={
            "source": "platform_model",
            "project_id": str(proj_id),
            "model_version_id": str(ver_id),
        },
    ).json()["id"]

    r_sq = analyst_c.post(
        "/api/v1/adapters/sonarqube/pull",
        headers={"X-CSRF-Token": analyst_csrf},
        json={"snapshot_id": snap_id, "import_to_vuln": True},
    )
    assert r_sq.status_code == 200, r_sq.text
    sq_body = r_sq.json()
    assert len(sq_body["findings"]) == 1
    assert sq_body["vuln_import_id"] is not None
    assert sq_body["imported_findings_count"] == 1

    r_dd_pull = analyst_c.post(
        "/api/v1/adapters/defectdojo/sync",
        headers={"X-CSRF-Token": analyst_csrf},
        json={"mode": "pull", "snapshot_id": snap_id, "import_to_vuln": True},
    )
    assert r_dd_pull.status_code == 200, r_dd_pull.text
    assert r_dd_pull.json()["imported_findings_count"] == 1
