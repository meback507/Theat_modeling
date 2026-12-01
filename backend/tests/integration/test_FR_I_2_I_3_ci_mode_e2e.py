"""Step 25 TDD integration tests: CI Client token mode & `tmp diff --fail-on` exit codes.

Requirements: FR-I-2, FR-I-3, FR-A-3, FR-A-4, FR-A-6.
"""

from __future__ import annotations

import io
import json
import os
import zipfile
from pathlib import Path

import httpx
from fastapi.testclient import TestClient
from sqlalchemy import Engine
from tests.integration.conftest import TenantPair

from tmp.api.app import create_app
from tmp.cli.main import main as cli_main
from tmp.core.common.config import AppSettings, AuthSettings, RateLimitSettings, load_settings
from tmp.core.common.db import create_session_factory, tenant_session
from tmp.core.model.auth import hash_password
from tmp.core.model.auth_service import Principal, TokenService
from tmp.core.model.enums import (
    FactStatus,
    Layer,
    Role,
    Severity,
    SourceType,
    ThreatState,
    VerificationState,
)
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.repos_project import ProjectRepository
from tmp.core.model.repos_threat import ThreatRepository
from tmp.core.model.repositories import UserRepository
from tmp.core.model.service import ModelService


def _settings_for(postgres_url: str, tmp_dir: Path) -> AppSettings:
    base = load_settings()
    return base.model_copy(
        update={
            "environment": "test",
            "database_url": postgres_url,
            "artifact_uri": (tmp_dir / "artifacts").as_uri(),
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


class _SyncAppTransport(httpx.BaseTransport):
    """Bridges synchronous `httpx.Client` requests to FastAPI `TestClient`."""

    def __init__(self, app: object) -> None:
        self._tc = TestClient(app)  # type: ignore[arg-type]

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        raw_headers = [(k, v) for k, v in request.headers.items() if k.lower() != "content-length"]
        res = self._tc.request(
            method=request.method,
            url=str(request.url.raw_path.decode("ascii")),
            headers=raw_headers,
            content=request.read(),
        )
        return httpx.Response(
            status_code=res.status_code,
            headers=list(res.headers.items()),
            content=res.content,
        )


def _sample_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("main.py", "def ok():\n    return 1\n")
    return buf.getvalue()


def test_FR_I_2_I_3_ci_client_token_workflow_and_diff_exit_codes(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-I-2, FR-I-3: CI Client uploads inputs, starts runs, exports SARIF & gates on diff."""
    postgres_url = migrated_engine.url.render_as_string(hide_password=False)
    settings = _settings_for(postgres_url, tmp_path)
    factory = create_session_factory(migrated_engine)

    with tenant_session(factory, tenant.tenant_a) as session:
        ci_a = UserRepository(session).create_user(
            email="ci-bot-a@example.com",
            name="CI Bot A",
            password_hash=hash_password("CiBotPass!2026"),
            role=Role.CI_CLIENT,
        )
        proj = ProjectRepository(session).create_project(
            kind="application",
            name="CI Target App",
            scope={"approach": "code"},
            created_by=ci_a.id,
        )
        msvc = ModelService(session)
        trepo = ThreatRepository(session)
        ev = EvidenceInput(kind="file", ref="main.py", range={"start_line": 1, "end_line": 2})

        # v1 (baseline): 1 existing medium threat
        v1 = msvc.create_version(project_id=proj.id, label="v1-base")
        n1 = msvc.upsert_node(
            version_id=v1.id, node_type="component", identity="api", name="API", evidence=[ev]
        )
        f1 = msvc.upsert_fact(
            version_id=v1.id,
            subject_kind="node",
            subject_id=n1.id,
            key="rate_limit.present",
            value=False,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.9,
            status=FactStatus.CONFIRMED,
            evidence=[ev],
            searched=["decorators"],
            extractor="test",
        ).fact
        t1 = trepo.create_threat(
            project_id=proj.id,
            version_id=v1.id,
            threat_key="tk-rate-1",
            title="Missing rate limit",
            scenario="Unbounded requests allowed.",
            layer=Layer.APIS_INTEGRATIONS,
            state=ThreatState.ACCEPTED,
            verification=VerificationState.VERIFIED,
            confidence=0.9,
            evidence=[ev],
            target_links=[("node", n1.id)],
            fact_ids=[f1.id],
        )
        t1.risk_level = Severity.MEDIUM
        t1.residual_risk = Severity.MEDIUM

        # v2 (safe change): adds 1 new LOW threat + 1 new HIGH threat that is already MITIGATED
        v2 = msvc.create_version(project_id=proj.id, parent_id=v1.id, label="v2-safe")
        n2 = msvc.upsert_node(
            version_id=v2.id, node_type="component", identity="api", name="API", evidence=[ev]
        )
        t2_keep = trepo.create_threat(
            project_id=proj.id,
            version_id=v2.id,
            threat_key="tk-rate-1",
            title="Missing rate limit",
            scenario="Unbounded requests allowed.",
            layer=Layer.APIS_INTEGRATIONS,
            state=ThreatState.ACCEPTED,
            verification=VerificationState.VERIFIED,
            confidence=0.9,
            evidence=[ev],
            target_links=[("node", n2.id)],
        )
        t2_keep.risk_level = Severity.MEDIUM
        t2_keep.residual_risk = Severity.MEDIUM
        t2_low = trepo.create_threat(
            project_id=proj.id,
            version_id=v2.id,
            threat_key="tk-low-new",
            title="Minor informational header",
            scenario="Server banner exposed.",
            layer=Layer.OPERATIONS,
            state=ThreatState.PROPOSED,
            verification=VerificationState.PLAUSIBLE,
            confidence=0.8,
            evidence=[ev],
            target_links=[("node", n2.id)],
        )
        t2_low.risk_level = Severity.LOW
        t2_low.residual_risk = Severity.LOW
        t2_mit = trepo.create_threat(
            project_id=proj.id,
            version_id=v2.id,
            threat_key="tk-high-mit",
            title="Mitigated SQLi",
            scenario="Already parameterized.",
            layer=Layer.DESIGN_CODE,
            state=ThreatState.MITIGATED,
            verification=VerificationState.VERIFIED,
            confidence=0.9,
            evidence=[ev],
            target_links=[("node", n2.id)],
        )
        t2_mit.risk_level = Severity.HIGH
        t2_mit.residual_risk = Severity.LOW

        # v3 (blocking change): introduces a NEW unmitigated HIGH threat
        v3 = msvc.create_version(project_id=proj.id, parent_id=v1.id, label="v3-fail")
        n3 = msvc.upsert_node(
            version_id=v3.id, node_type="component", identity="api", name="API", evidence=[ev]
        )
        t3_block = trepo.create_threat(
            project_id=proj.id,
            version_id=v3.id,
            threat_key="tk-bola-new",
            title="New BOLA vulnerability on /orders",
            scenario="Object ID accepted without ownership check.",
            layer=Layer.IDENTITY_ACCESS,
            state=ThreatState.VERIFIED,
            verification=VerificationState.VERIFIED,
            confidence=0.9,
            evidence=[ev],
            target_links=[("node", n3.id)],
        )
        t3_block.risk_level = Severity.HIGH
        t3_block.residual_risk = Severity.HIGH

        proj_id = proj.id
        v1_id = v1.id
        v2_id = v2.id
        v3_id = v3.id
        ci_a_id = ci_a.id
        session.commit()

    with tenant_session(factory, tenant.tenant_b) as session:
        ci_b = UserRepository(session).create_user(
            email="ci-bot-b@example.com",
            name="CI Bot B",
            password_hash=hash_password("CiBotPass!2026"),
            role=Role.CI_CLIENT,
        )
        ci_b_id = ci_b.id
        session.commit()

    tok_svc = TokenService(factory)
    token_a = tok_svc.create_token(
        principal=Principal(
            user_id=ci_a_id,
            tenant_id=tenant.tenant_a,
            email="ci-bot-a@example.com",
            name="CI Bot A",
            role=Role.CI_CLIENT,
            auth_method="session",
        ),
        name="ci-runner-a",
        scopes=["read", "write"],
        expires_in_days=7,
    ).secret
    token_b = tok_svc.create_token(
        principal=Principal(
            user_id=ci_b_id,
            tenant_id=tenant.tenant_b,
            email="ci-bot-b@example.com",
            name="CI Bot B",
            role=Role.CI_CLIENT,
            auth_method="session",
        ),
        name="ci-runner-b",
        scopes=["read", "write"],
        expires_in_days=7,
    ).secret

    app = create_app(settings)
    transport = _SyncAppTransport(app)

    # 1. Verify CI_CLIENT role permissions against real HTTP API (allowed vs forbidden)
    with TestClient(app) as client:
        hdr_ci = {"Authorization": f"Bearer {token_a}"}
        assert (
            client.get(f"/api/v1/versions/{v1_id}/diff/{v3_id}", headers=hdr_ci).status_code == 200
        )
        # CI Client MUST NOT administer users/projects or approve gates
        assert client.get("/api/v1/users", headers=hdr_ci).status_code == 403
        assert (
            client.post(
                "/api/v1/projects",
                headers=hdr_ci,
                json={"kind": "application", "name": "Denied"},
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"/api/v1/versions/{v1_id}/gate/approve", headers=hdr_ci, json={"skip": True}
            ).status_code
            == 403
        )

    # 2. Remote CI CLI invocation via --server + --token (without local config file):
    # upload zip input + start run + export SARIF
    src_zip = tmp_path / "repo.zip"
    src_zip.write_bytes(_sample_zip())
    rc_inp = cli_main(
        [
            "--server",
            "http://ci-server.example",
            "--token",
            token_a,
            "input",
            "add",
            "--project",
            str(proj_id),
            "--zip",
            str(src_zip),
            "--approach",
            "code",
        ],
        transport=transport,
        stdout=io.StringIO(),
    )
    assert rc_inp == 0

    rc_run = cli_main(
        [
            "--server",
            "http://ci-server.example",
            "--token",
            token_a,
            "run",
            "start",
            "--project",
            str(proj_id),
            "--approach",
            "code",
        ],
        transport=transport,
        stdout=io.StringIO(),
    )
    assert rc_run == 0

    sarif_out = tmp_path / "results.sarif"
    rc_sarif = cli_main(
        [
            "--server",
            "http://ci-server.example",
            "--token",
            token_a,
            "export",
            "--version",
            str(v3_id),
            "--format",
            "sarif",
            "--out",
            str(sarif_out),
        ],
        transport=transport,
        stdout=io.StringIO(),
    )
    assert rc_sarif == 0
    assert json.loads(sarif_out.read_text(encoding="utf-8"))["version"] == "2.1.0"

    # 3. `tmp diff --fail-on high` PASSES (rc=0) on v1 -> v2 (low/mitigated only)
    pass_buf = io.StringIO()
    rc_pass = cli_main(
        [
            "--server",
            "http://ci-server.example",
            "--token",
            token_a,
            "diff",
            "--base",
            str(v1_id),
            "--head",
            str(v2_id),
            "--fail-on",
            "high",
        ],
        transport=transport,
        stdout=pass_buf,
    )
    assert rc_pass == 0
    assert json.loads(pass_buf.getvalue())["gate_status"] == "pass"

    # 4. `tmp diff --fail-on high` FAILS with exit code 2 on v1 -> v3 (new high threat!)
    fail_buf = io.StringIO()
    diff_report = tmp_path / "diff-gate.json"
    rc_fail = cli_main(
        [
            "--server",
            "http://ci-server.example",
            "--token",
            token_a,
            "diff",
            "--base",
            str(v1_id),
            "--head",
            str(v3_id),
            "--fail-on",
            "high",
            "--out",
            str(diff_report),
        ],
        transport=transport,
        stdout=fail_buf,
    )
    assert rc_fail == 2
    fail_doc = json.loads(fail_buf.getvalue())
    assert fail_doc["gate_status"] == "fail"
    assert fail_doc["blocking_threats"][0]["threat_key"] == "tk-bola-new"
    assert diff_report.is_file()

    # 5. Cross-tenant CI token fails cleanly (rc=1, HTTP 404)
    rc_rls = cli_main(
        [
            "--server",
            "http://ci-server.example",
            "--token",
            token_b,
            "diff",
            "--base",
            str(v1_id),
            "--head",
            str(v3_id),
            "--fail-on",
            "high",
        ],
        transport=transport,
        stdout=io.StringIO(),
        stderr=io.StringIO(),
    )
    assert rc_rls == 1
