"""Step 34 PostgreSQL integration tests: AI/LLM analysis, PASTA endpoint & Attack Tree API.

Requirements: FR-T-9, FR-T-11, FR-T-12, FR-A-6.
"""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import Engine
from tests.integration.conftest import TenantPair

from tmp.api.app import create_app
from tmp.core.common.config import AppSettings, AuthSettings, load_settings
from tmp.core.common.db import create_session_factory, tenant_session
from tmp.core.common.storage import FilesystemArtifactStore
from tmp.core.model.auth import hash_password
from tmp.core.model.enums import Role, ThreatState, VerificationState
from tmp.core.model.gate_service import GateService
from tmp.core.model.project_service import ProjectService
from tmp.core.model.repos_project import RunRepository
from tmp.core.model.repositories import UserRepository
from tmp.core.model.run_service import RunService
from tmp.engine.candidates import generate_candidates_for_run
from tmp.engine.merge import merge_threat_candidates, persist_merged_threats
from tmp.ingestion.code.stage import (
    execute_acquire_stage,
    execute_adapters_stage,
    execute_assemble_stage,
    execute_inventory_stage,
    execute_security_facts_stage,
)


def _zip_ai_app() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "requirements.txt",
            "fastapi==0.115.0\nopenai==1.50.0\nlangchain==0.3.0\n",
        )
        zf.writestr(
            "app/agent.py",
            (
                "from fastapi import FastAPI\n"
                "from openai import OpenAI\n"
                "from langchain.agents import AgentExecutor\n"
                "\n"
                "app = FastAPI()\n"
                "client = OpenAI()\n"
                "\n"
                "@app.post('/ask')\n"
                "def ask(prompt_text: str):\n"
                "    return client.responses.create(model='gpt-4o', input=f'User: {prompt_text}')\n"
            ),
        )
    return buf.getvalue()


def test_FR_T_9_T_11_T_12_ai_pasta_and_attack_tree_api_pg(
    migrated_engine: Engine,
    postgres_url: str,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-T-9/11/12: AI components fire OWASP-LLM/ATLAS; PASTA & Attack Tree APIs enforce RLS."""
    settings: AppSettings = load_settings().model_copy(
        update={
            "environment": "test",
            "database_url": postgres_url,
            "artifact_uri": (tmp_path / "artifacts").as_uri(),
            "auth": AuthSettings(cookie_secure=False, secret_key="step34-test-key"),  # noqa: S106
        }
    )
    factory = create_session_factory(migrated_engine)
    store = FilesystemArtifactStore(artifact_uri=settings.artifact_uri)

    with tenant_session(factory, tenant.tenant_a) as session:
        u_a = UserRepository(session).create_user(
            email="lead34@a.test",
            name="Lead A",
            password_hash=hash_password("Pass34!123"),
            role=Role.SECURITY_LEAD,
        )
        session.commit()
        user_a_id = u_a.id
    with tenant_session(factory, tenant.tenant_b) as session:
        UserRepository(session).create_user(
            email="lead34@b.test",
            name="Lead B",
            password_hash=hash_password("PassB34!123"),
            role=Role.SECURITY_LEAD,
        )
        session.commit()

    proj_svc = ProjectService(settings=settings, session_factory=factory, artifact_store=store)
    run_svc = RunService(settings=settings, session_factory=factory)
    gate_svc = GateService(settings=settings, session_factory=factory)

    proj = proj_svc.create_project(
        tenant_id=tenant.tenant_a,
        created_by=user_a_id,
        creator_role=Role.SECURITY_LEAD,
        kind="application",
        name="ai-assistant",
        purpose="LLM assistant PASTA threat model",
        methodology="pasta",
        taxonomies=["owasp_llm", "atlas", "stride"],
    )
    proj_svc.register_file_input(
        tenant_id=tenant.tenant_a,
        project_id=proj.id,
        kind="zip",
        approach="code",
        filename="ai_app.zip",
        content_type="application/zip",
        content=_zip_ai_app(),
        created_by=user_a_id,
    )
    started = run_svc.start_run(
        tenant_id=tenant.tenant_a,
        project_id=proj.id,
        approach="code",
        actor_user_id=user_a_id,
    )
    execute_acquire_stage(
        session_factory=factory,
        artifact_store=store,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=started.id,
        input_hash="h1",
    )
    execute_inventory_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=started.id,
        input_hash="h2",
    )
    execute_adapters_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=started.id,
        input_hash="h3",
    )
    execute_security_facts_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=started.id,
        input_hash="h4",
    )
    asm = execute_assemble_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=started.id,
        input_hash="h5",
    )
    assert asm.result_version_id is not None
    ver_id = asm.result_version_id
    gate_svc.approve_gate(
        tenant_id=tenant.tenant_a,
        version_id=ver_id,
        skip=True,
        actor_user_id=user_a_id,
    )

    with tenant_session(factory, tenant.tenant_a) as session:
        run_row = RunRepository(session).get_run(started.id)
        assert run_row is not None
        cands = generate_candidates_for_run(
            session=session,
            run_id=started.id,
            version_id=ver_id,
        )
        ai_cands = [c for c in cands.candidates if c.rule_id.startswith("AI-")]
        assert ai_cands, "Expected deterministic AI-* threat candidates"
        assert any(t.scheme == "OWASP-LLM" for c in ai_cands for t in c.tags)
        assert any(t.scheme == "ATLAS" for c in ai_cands for t in c.tags)

        merged = merge_threat_candidates(
            ai_cands,
            methodology="pasta",
            selected_taxonomies=["owasp_llm", "atlas"],
        )
        persist_merged_threats(
            session=session,
            project_id=proj.id,
            version_id=ver_id,
            merged_threats=merged,
        )
        session.commit()

    app = create_app(settings)
    with TestClient(app) as client_a, TestClient(app) as client_b:
        r_login_a = client_a.post(
            "/api/v1/auth/login", json={"email": "lead34@a.test", "password": "Pass34!123"}
        )
        assert r_login_a.status_code == 200
        r_login_b = client_b.post(
            "/api/v1/auth/login", json={"email": "lead34@b.test", "password": "PassB34!123"}
        )
        assert r_login_b.status_code == 200

        # PASTA workflow endpoint
        r_pasta = client_a.get(f"/api/v1/versions/{ver_id}/pasta")
        assert r_pasta.status_code == 200, r_pasta.text
        pasta_body = r_pasta.json()
        assert pasta_body["methodology"] == "pasta"
        assert len(pasta_body["stages"]) == 7

        # Threats list + Attack Tree endpoint
        r_threats = client_a.get(f"/api/v1/versions/{ver_id}/threats")
        assert r_threats.status_code == 200
        items = r_threats.json()["items"]
        assert items
        tid = items[0]["id"]

        r_tree = client_a.get(f"/api/v1/threats/{tid}/attack-tree")
        assert r_tree.status_code == 200, r_tree.text
        tree_body = r_tree.json()
        assert tree_body["root"]["kind"] == "goal"
        assert "graph TD" in tree_body["mermaid_diagram"]

        # Cross-tenant isolation enforced
        assert client_b.get(f"/api/v1/versions/{ver_id}/pasta").status_code == 404
        assert client_b.get(f"/api/v1/threats/{tid}/attack-tree").status_code == 404

    _ = ThreatState, VerificationState
