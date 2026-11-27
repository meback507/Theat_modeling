"""Step 8 integration tests: wire safe acquisition stage into RunService + ArtifactStore.

Requirements: FR-C-1, FR-C-2, FR-C-4, NFR-6, FR-P-3.
"""

from __future__ import annotations

import io
import os
import uuid
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import Engine
from tests.integration.conftest import TenantPair

from tmp.api.app import create_app
from tmp.core.common.config import (
    AppSettings,
    AuthSettings,
    BudgetSettings,
    IngestLimits,
    RateLimitSettings,
    load_settings,
)
from tmp.core.common.db import create_session_factory, tenant_session
from tmp.core.common.storage import FilesystemArtifactStore
from tmp.core.model.auth import hash_password
from tmp.core.model.enums import Role, RunStatus
from tmp.core.model.repositories import UserRepository
from tmp.core.model.run_service import StageExecutionOutcome
from tmp.ingestion.code.stage import execute_acquire_stage
from tmp.workers.dispatcher import InProcessStageDispatcher


def _make_zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _test_settings(postgres_url: str, tmp_dir: Path) -> AppSettings:
    base = load_settings()
    return base.model_copy(
        update={
            "environment": "test",
            "database_url": postgres_url,
            "artifact_uri": (tmp_dir / "artifacts").as_uri(),
            "budgets": BudgetSettings(run_token_budget=200000, run_cost_budget_usd=5.0),
            "ingest_limits": IngestLimits(
                max_size_mb=1,
                max_files=50,
                max_depth=5,
                timeout_seconds=30,
                max_binary_blob_bytes=128,
                max_zip_compression_ratio=20,
                workspace_root=str(tmp_dir / "workspaces"),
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


def _seed_analyst(engine: Engine, tenant_id: uuid.UUID, email: str, password: str) -> uuid.UUID:
    factory = create_session_factory(engine)
    with tenant_session(factory, tenant_id) as session:
        user = UserRepository(session).create_user(
            email=email,
            name="analyst",
            password_hash=hash_password(password),
            role=Role.ANALYST,
        )
        session.commit()
        return user.id


def test_FR_C_1_C_2_C_4_acquire_stage_succeeds_on_valid_zip_and_rejects_traversal_zip(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-C-1, FR-C-2, FR-C-4: Safe zip acquisition stage vs rejected malicious zip input."""
    _seed_analyst(migrated_engine, tenant.tenant_a, "ana@alpha.example", "pw-ana-1234")
    db_url = migrated_engine.url.render_as_string(hide_password=False)
    settings = _test_settings(db_url, tmp_path)
    app = create_app(settings)
    app.state.runtime.run_service.set_dispatcher(InProcessStageDispatcher(auto_run=False))

    client = TestClient(app)
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "ana@alpha.example", "password": "pw-ana-1234"},
    )
    assert login.status_code == 200
    csrf = login.cookies["tmp_csrf"]

    proj = client.post(
        "/api/v1/projects",
        headers={"X-CSRF-Token": csrf},
        json={"kind": "application", "name": "orders-api", "approach": "code"},
    ).json()
    proj_id = proj["id"]

    # 1. Valid ZIP upload -> acquire stage succeeds with file count and commit pin digest
    good_zip = _make_zip_bytes(
        {
            "app/main.py": b"from fastapi import FastAPI\napp = FastAPI()\n",
            "pyproject.toml": b"[project]\nname = 'orders'\n",
        }
    )
    upload_ok = client.post(
        f"/api/v1/projects/{proj_id}/inputs",
        headers={"X-CSRF-Token": csrf},
        data={"kind": "zip", "approach": "code"},
        files={"file": ("orders.zip", good_zip, "application/zip")},
    )
    assert upload_ok.status_code == 201
    good_input_id = upload_ok.json()["id"]

    run_resp = client.post(
        f"/api/v1/projects/{proj_id}/runs",
        headers={"X-CSRF-Token": csrf},
        json={"approach": "code", "input_ids": [good_input_id]},
    )
    assert run_resp.status_code == 202
    run_id = uuid.UUID(run_resp.json()["run_id"])

    factory = create_session_factory(migrated_engine)
    store = FilesystemArtifactStore(artifact_uri=settings.artifact_uri)

    res = app.state.runtime.run_service.execute_stage(
        tenant_id=tenant.tenant_a,
        run_id=run_id,
        stage="acquire",
        handler=lambda _st, ih: execute_acquire_stage(
            session_factory=factory,
            artifact_store=store,
            settings=settings,
            tenant_id=tenant.tenant_a,
            run_id=run_id,
            input_hash=ih,
        ),
    )
    assert res.status == "completed"
    assert res.counts["files"] == 2
    assert any(w.startswith("pinned_commit:sha256:") for w in res.warnings)

    # 2. Path-traversal ZIP uploaded as input -> acquire stage rejects and marks run FAILED
    evil_zip = _make_zip_bytes({"../../evil.txt": b"escape"})
    upload_bad = client.post(
        f"/api/v1/projects/{proj_id}/inputs",
        headers={"X-CSRF-Token": csrf},
        data={"kind": "zip", "approach": "code"},
        files={"file": ("evil.zip", evil_zip, "application/zip")},
    )
    assert upload_bad.status_code == 201
    bad_input_id = upload_bad.json()["id"]

    bad_run = client.post(
        f"/api/v1/projects/{proj_id}/runs",
        headers={"X-CSRF-Token": csrf},
        json={"approach": "code", "input_ids": [bad_input_id]},
    ).json()
    bad_run_id = uuid.UUID(bad_run["run_id"])

    bad_stage = app.state.runtime.run_service.execute_stage(
        tenant_id=tenant.tenant_a,
        run_id=bad_run_id,
        stage="acquire",
        handler=lambda _st, ih: execute_acquire_stage(
            session_factory=factory,
            artifact_store=store,
            settings=settings,
            tenant_id=tenant.tenant_a,
            run_id=bad_run_id,
            input_hash=ih,
        ),
    )
    assert bad_stage.status == "failed"
    run_detail = client.get(f"/api/v1/runs/{bad_run_id}").json()
    assert run_detail["status"] == RunStatus.FAILED.value

    # 3. Repo input with unallowlisted host fails cleanly during acquire stage
    repo_inp = client.post(
        f"/api/v1/projects/{proj_id}/inputs",
        headers={"X-CSRF-Token": csrf},
        json={"kind": "repo", "url": "https://example.com/acme/orders.git", "ref": "main"},
    )
    assert repo_inp.status_code == 201
    repo_run = client.post(
        f"/api/v1/projects/{proj_id}/runs",
        headers={"X-CSRF-Token": csrf},
        json={"approach": "code", "input_ids": [repo_inp.json()["id"]]},
    ).json()
    repo_run_id = uuid.UUID(repo_run["run_id"])
    repo_stage_res = execute_acquire_stage(
        session_factory=factory,
        artifact_store=store,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=repo_run_id,
        input_hash="h-repo",
    )
    assert repo_stage_res.outcome == StageExecutionOutcome.FAILED
    assert repo_stage_res.error_code == "validation_failed"

    # 4. Run started with non-code input (e.g. openapi alongside code) -> missing_code_input
    doc_inp = client.post(
        f"/api/v1/projects/{proj_id}/inputs",
        headers={"X-CSRF-Token": csrf},
        data={"kind": "openapi", "approach": "code"},
        files={
            "file": (
                "openapi.yaml",
                b"openapi: 3.0.3\ninfo:\n  title: x\n  version: '1'\npaths: {}\n",
            )
        },
    )
    assert doc_inp.status_code == 201
    doc_run = client.post(
        f"/api/v1/projects/{proj_id}/runs",
        headers={"X-CSRF-Token": csrf},
        json={"approach": "artifact", "input_ids": [good_input_id]},
    )
    assert doc_run.status_code == 422
    no_code_run_id = uuid.uuid4()
    with tenant_session(factory, tenant.tenant_a) as session:
        from tmp.core.model.orm import RunORM

        session.add(
            RunORM(
                id=no_code_run_id,
                tenant_id=tenant.tenant_a,
                project_id=uuid.UUID(proj_id),
                approach="code",
                status=RunStatus.QUEUED,
                config={},
            )
        )
        session.commit()
    missing_res = execute_acquire_stage(
        session_factory=factory,
        artifact_store=store,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=no_code_run_id,
        input_hash="h-none",
    )
    assert missing_res.outcome == StageExecutionOutcome.FAILED
    assert missing_res.error_code == "missing_code_input"
