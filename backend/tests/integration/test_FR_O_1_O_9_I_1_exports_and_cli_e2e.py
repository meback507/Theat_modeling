"""Step 20 integration tests: exports API, RLS, audit logs, and end-to-end `tmp` CLI.

Requirements: FR-O-1, FR-O-9, FR-I-1, FR-A-5, FR-A-6.
"""

from __future__ import annotations

import io
import json
import os
import uuid
import zipfile
from pathlib import Path

import httpx
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from tests.integration.conftest import TenantPair

from tmp.api.app import create_app
from tmp.cli.main import main as cli_main
from tmp.core.common.config import (
    AppSettings,
    AuthSettings,
    LLMSettings,
    RateLimitSettings,
    load_settings,
)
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
from tmp.core.model.orm import AuditLogORM
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.repos_project import ProjectRepository, RunRepository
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
            "llm": LLMSettings(
                redaction_required=True,
                log_mode="metadata_only",
                llm_confidence_cap=0.8,
                vision_confidence_cap=0.5,
                providers=[],
                job_classes={},
            ),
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
        zf.writestr("app.py", "def handler():\n    return {'ok': True}\n")
    return buf.getvalue()


def test_FR_O_1_O_9_I_1_cli_e2e_and_exports_api_with_rls_and_audit(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-O-1, FR-O-9, FR-I-1: CLI workflows and export download work end-to-end against server."""
    postgres_url = str(migrated_engine.url.render_as_string(hide_password=False))
    settings = _settings_for(postgres_url, tmp_path)
    factory = create_session_factory(migrated_engine)

    with tenant_session(factory, tenant.tenant_a) as session:
        user_a = UserRepository(session).create_user(
            email=f"cli-{uuid.uuid4().hex[:6]}@alpha.example",
            name="CLIUser",
            password_hash=hash_password("pw-cli-1234"),
            role=Role.ANALYST,
        )
        # Seed a completed model version & run so CLI export can exercise rich data cleanly
        proj_seed = ProjectRepository(session).create_project(
            kind="application",
            name="ExportTargetProj",
            scope={"approach": "code"},
            created_by=user_a.id,
        )
        run_seed = RunRepository(session).create_run(
            project_id=proj_seed.id,
            approach="code",
            config={"unconfirmed_model": True},
            created_by=user_a.id,
        )
        msvc = ModelService(session)
        ver_seed = msvc.create_version(project_id=proj_seed.id, run_id=run_seed.id, label="exp-v1")
        ver_seed.completeness = {"assessed_layers": 3, "total_evidence": 5, "layers": {}}
        run_seed.result_version_id = ver_seed.id

        node = msvc.upsert_node(
            version_id=ver_seed.id,
            node_type="app.http_endpoint",
            identity="GET /export-check",
            name="GET /export-check",
            layer=Layer.APIS_INTEGRATIONS,
            evidence=[
                EvidenceInput(kind="file", ref="app.py", range={"start_line": 1, "end_line": 2})
            ],
        )
        fact = msvc.upsert_fact(
            version_id=ver_seed.id,
            subject_kind="node",
            subject_id=node.id,
            key="authz.object_level_check",
            value=False,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.80,
            status=FactStatus.CONFIRMED,
            evidence=[
                EvidenceInput(kind="file", ref="app.py", range={"start_line": 1, "end_line": 2})
            ],
            searched=["app.py"],
        ).fact
        t = ThreatRepository(session).create_threat(
            project_id=proj_seed.id,
            version_id=ver_seed.id,
            threat_key="t-exp-1",
            title="Exposed object lookup",
            scenario="Direct ID lookup without authz.",
            layer=Layer.APIS_INTEGRATIONS,
            state=ThreatState.ACCEPTED,
            verification=VerificationState.VERIFIED,
            confidence=0.80,
            target_links=[("node", node.id)],
            fact_ids=[fact.id],
            controls=[("MIT-AUTHZ-OBJ", "absent", fact.id)],
            tags=[("CWE", "CWE-639")],
            evidence=[
                EvidenceInput(kind="file", ref="app.py", range={"start_line": 1, "end_line": 2})
            ],
            unconfirmed_model=True,
        )
        t.risk_score = 16.0
        t.risk_level = Severity.HIGH
        t.residual_risk = Severity.HIGH
        session.commit()
        user_a_id = user_a.id
        ver_id = ver_seed.id
        run_id = run_seed.id

    with tenant_session(factory, tenant.tenant_b) as session:
        user_b = UserRepository(session).create_user(
            email=f"clib-{uuid.uuid4().hex[:6]}@beta.example",
            name="BetaUser",
            password_hash=hash_password("pw-beta-1234"),
            role=Role.ANALYST,
        )
        session.commit()
        user_b_id = user_b.id

    token_svc = TokenService(factory)
    raw_token_a = token_svc.create_token(
        principal=Principal(
            user_id=user_a_id,
            tenant_id=tenant.tenant_a,
            email="cli-a@alpha.example",
            name="CLIUser",
            role=Role.ANALYST,
            auth_method="session",
        ),
        name="cli-a",
        scopes=["read", "write"],
        expires_in_days=7,
    ).secret
    raw_token_b = token_svc.create_token(
        principal=Principal(
            user_id=user_b_id,
            tenant_id=tenant.tenant_b,
            email="cli-b@beta.example",
            name="BetaUser",
            role=Role.ANALYST,
            auth_method="session",
        ),
        name="cli-b",
        scopes=["read", "write"],
        expires_in_days=7,
    ).secret

    app = create_app(settings)
    transport = _SyncAppTransport(app)
    cli_cfg = tmp_path / "cli_creds.json"
    out_buf = io.StringIO()

    # 1. `tmp login`
    rc_login = cli_main(
        [
            "--config",
            str(cli_cfg),
            "login",
            "--server",
            "http://testserver",
            "--token",
            raw_token_a,
        ],
        transport=transport,
        stdout=out_buf,
    )
    assert rc_login == 0
    assert cli_cfg.is_file()

    # 2. `tmp project create --file project.yaml`
    proj_yaml = tmp_path / "project.yaml"
    proj_yaml.write_text(
        "kind: application\nname: CLI Created App\nscope:\n  approach: code\n",
        encoding="utf-8",
    )
    proj_out = io.StringIO()
    rc_proj = cli_main(
        ["--config", str(cli_cfg), "project", "create", "--file", str(proj_yaml)],
        transport=transport,
        stdout=proj_out,
    )
    assert rc_proj == 0
    created_proj = json.loads(proj_out.getvalue())
    cli_proj_id = created_proj["id"]

    # 3. `tmp input add` (multipart ZIP)
    zip_file = tmp_path / "src.zip"
    zip_file.write_bytes(_sample_zip())
    inp_out = io.StringIO()
    rc_inp = cli_main(
        [
            "--config",
            str(cli_cfg),
            "input",
            "add",
            "--project",
            cli_proj_id,
            "--zip",
            str(zip_file),
            "--approach",
            "code",
        ],
        transport=transport,
        stdout=inp_out,
    )
    assert rc_inp == 0
    assert json.loads(inp_out.getvalue())["kind"] == "zip"

    # 4. `tmp run start` & `tmp run wait` (mark seeded awaiting_gate run cleanly to test poll exit)
    run_out = io.StringIO()
    rc_run = cli_main(
        ["--config", str(cli_cfg), "run", "start", "--project", cli_proj_id, "--approach", "code"],
        transport=transport,
        stdout=run_out,
    )
    assert rc_run == 0
    started_run_id = json.loads(run_out.getvalue())["run_id"]
    wait_out = io.StringIO()
    with tenant_session(factory, tenant.tenant_a) as session:
        # Mark run COMPLETED to test `run wait` terminal exit cleanly
        from tmp.core.model.enums import RunStatus
        from tmp.core.model.orm import RunORM

        r_row = session.scalar(select(RunORM).where(RunORM.id == uuid.UUID(started_run_id)))
        assert r_row is not None
        r_row.status = RunStatus.COMPLETED
        session.commit()
    rc_wait = cli_main(
        [
            "--config",
            str(cli_cfg),
            "run",
            "wait",
            "--run",
            started_run_id,
            "--poll-interval",
            "0.05",
            "--timeout",
            "5",
        ],
        transport=transport,
        stdout=wait_out,
    )
    assert rc_wait == 0
    assert json.loads(wait_out.getvalue())["status"] == "completed"

    # 5. `tmp export --version <vid> --format csv|json|md --out <file>`
    for fmt in ("csv", "json", "md"):
        exp_file = tmp_path / f"register.{fmt}"
        exp_out = io.StringIO()
        rc_exp = cli_main(
            [
                "--config",
                str(cli_cfg),
                "export",
                "--version",
                str(ver_id),
                "--format",
                fmt,
                "--out",
                str(exp_file),
            ],
            transport=transport,
            stdout=exp_out,
        )
        assert rc_exp == 0
        assert exp_file.is_file()
        content = exp_file.read_text(encoding="utf-8")
        assert str(ver_id) in content
        assert str(run_id) in content
        assert "UNCONFIRMED" in content.upper()
        assert "t-exp-1" in content

    # 6. Direct HTTP idempotency + RLS isolation + audit check
    tc = TestClient(app)
    hdr_a = {"Authorization": f"Bearer {raw_token_a}"}
    r1 = tc.post(
        f"/api/v1/versions/{ver_id}/exports",
        headers={**hdr_a, "Idempotency-Key": "idem-exp-1"},
        json={"format": "json"},
    )
    assert r1.status_code == 202
    r2 = tc.post(
        f"/api/v1/versions/{ver_id}/exports",
        headers={**hdr_a, "Idempotency-Key": "idem-exp-1"},
        json={"format": "json"},
    )
    assert r2.status_code == 202
    assert r2.json()["job_id"] == r1.json()["job_id"]

    eid = r1.json()["job_id"]
    assert (
        tc.get(
            f"/api/v1/exports/{eid}",
            headers={"Authorization": f"Bearer {raw_token_b}"},
        ).status_code
        == 404
    )
    assert (
        tc.get(
            f"/api/v1/exports/{eid}/download",
            headers={"Authorization": f"Bearer {raw_token_b}"},
        ).status_code
        == 404
    )

    with tenant_session(factory, tenant.tenant_a) as session:
        actions = {row.action for row in session.scalars(select(AuditLogORM)).all()}
        assert "export.created" in actions
        assert "export.downloaded" in actions

    # 7. CLI also supports repo registration + error exit code 1 cleanly without traceback
    err_buf = io.StringIO()
    assert (
        cli_main(
            ["--config", str(cli_cfg), "login", "--server", "http://testserver", "--token", "bad"],
            transport=transport,
            stdout=io.StringIO(),
            stderr=err_buf,
        )
        == 1
    )
    assert "HTTP 401" in err_buf.getvalue()

    repo_out = io.StringIO()
    rc_repo = cli_main(
        [
            "--config",
            str(cli_cfg),
            "input",
            "add",
            "--project",
            cli_proj_id,
            "--repo",
            "https://github.com/example-org/sample-app",
            "--ref",
            "main",
            "--approach",
            "code",
        ],
        transport=transport,
        stdout=repo_out,
    )
    assert rc_repo == 0
    assert json.loads(repo_out.getvalue())["kind"] == "repo"
