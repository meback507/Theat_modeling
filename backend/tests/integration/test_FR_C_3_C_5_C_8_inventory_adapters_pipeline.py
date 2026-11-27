"""Step 9 integration tests: persist inventory + Python adapter model into PostgreSQL.

Requirements: FR-C-3, FR-C-5, FR-C-8, FR-M-1, FR-M-2, FR-M-5, NFR-6.
"""

from __future__ import annotations

import io
import os
import subprocess
import uuid
import zipfile
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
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
from tmp.core.model.entities import Edge, Fact, Node, ProvenanceEnvelope, ProvenanceSource
from tmp.core.model.enums import Role
from tmp.core.model.orm import (
    EdgeORM,
    EvidenceORM,
    FactORM,
    ModelVersionORM,
    NodeORM,
    RunORM,
)
from tmp.core.model.provenance import EvidenceInput, EvidenceKind
from tmp.core.model.repositories import UserRepository
from tmp.core.model.validator import validate_model_consistency
from tmp.ingestion.code.stage import (
    execute_acquire_stage,
    execute_adapters_stage,
    execute_inventory_stage,
)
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
                max_size_mb=2,
                max_files=100,
                max_depth=6,
                timeout_seconds=30,
                max_binary_blob_bytes=1024,
                max_zip_compression_ratio=50,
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


def test_FR_C_3_C_5_C_8_acquire_inventory_adapters_persist_valid_canonical_graph(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FR-C-3, FR-C-5, FR-C-8, FR-M-5: Persist valid canonical graph with evidence."""
    factory = create_session_factory(migrated_engine)
    with tenant_session(factory, tenant.tenant_a) as session:
        UserRepository(session).create_user(
            email="ana@alpha.example",
            name="analyst",
            password_hash=hash_password("pw-ana-1234"),
            role=Role.ANALYST,
        )
        session.commit()

    db_url = migrated_engine.url.render_as_string(hide_password=False)
    settings = _test_settings(db_url, tmp_path)
    app = create_app(settings)
    app.state.runtime.run_service.set_dispatcher(InProcessStageDispatcher(auto_run=False))

    client = TestClient(app)
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "ana@alpha.example", "password": "pw-ana-1234"},
    )
    csrf = login.cookies["tmp_csrf"]

    proj = client.post(
        "/api/v1/projects",
        headers={"X-CSRF-Token": csrf},
        json={"kind": "application", "name": "billing-api", "approach": "code"},
    ).json()
    proj_id = proj["id"]

    repo_zip = _make_zip_bytes(
        {
            "requirements.txt": b"fastapi==0.115.0\nsqlalchemy==2.0.36\nhttpx==0.28.1\n",
            "app/main.py": (
                b"from fastapi import Depends, FastAPI\n"
                b"from sqlalchemy import create_engine\n"
                b"import httpx\n"
                b"engine = create_engine('postgresql+psycopg://db/billing')\n"
                b"app = FastAPI()\n"
                b"def current_user():\n"
                b"    return {'id': 'u1'}\n"
                b"@app.get('/health')\n"
                b"def health():\n"
                b"    return {'status': 'ok'}\n"
                b"@app.post('/invoices')\n"
                b"def create_invoice(user=Depends(current_user)):\n"
                b"    httpx.post('https://tax.example.com/calc')\n"
                b"    return {'created': True}\n"
            ),
        }
    )
    upload = client.post(
        f"/api/v1/projects/{proj_id}/inputs",
        headers={"X-CSRF-Token": csrf},
        data={"kind": "zip", "approach": "code"},
        files={"file": ("billing.zip", repo_zip, "application/zip")},
    )
    assert upload.status_code == 201

    run_resp = client.post(
        f"/api/v1/projects/{proj_id}/runs",
        headers={"X-CSRF-Token": csrf},
        json={"approach": "code", "input_ids": [upload.json()["id"]]},
    )
    assert run_resp.status_code == 202
    run_id = uuid.UUID(run_resp.json()["run_id"])

    # Assert zero subprocess calls run during inventory & adapter stages
    def forbid_subproc(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("Subprocess execution forbidden during static code analysis")

    monkeypatch.setattr(subprocess, "run", forbid_subproc)
    monkeypatch.setattr(subprocess, "Popen", forbid_subproc)

    store = FilesystemArtifactStore(artifact_uri=settings.artifact_uri)
    run_svc = app.state.runtime.run_service
    acq_dto = run_svc.execute_stage(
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
    assert acq_dto.status == "completed"

    inv_dto = run_svc.execute_stage(
        tenant_id=tenant.tenant_a,
        run_id=run_id,
        stage="inventory",
        handler=lambda _st, ih: execute_inventory_stage(
            session_factory=factory,
            settings=settings,
            tenant_id=tenant.tenant_a,
            run_id=run_id,
            input_hash=ih,
        ),
    )
    assert inv_dto.status == "completed"
    assert inv_dto.counts["dependencies"] == 3

    adp_dto = run_svc.execute_stage(
        tenant_id=tenant.tenant_a,
        run_id=run_id,
        stage="adapters",
        handler=lambda _st, ih: execute_adapters_stage(
            session_factory=factory,
            settings=settings,
            tenant_id=tenant.tenant_a,
            run_id=run_id,
            input_hash=ih,
        ),
    )
    assert adp_dto.status == "completed"
    assert adp_dto.counts["entry_points"] == 2

    cov_resp = client.get(f"/api/v1/runs/{run_id}/coverage-report").json()
    assert cov_resp["adapter_pct"] == 100.0
    assert cov_resp["total_entry_points"] == 2

    # Inspect persisted canonical graph & validate zero structural violations (FR-M-5)
    with tenant_session(factory, tenant.tenant_a) as session:
        run_row = session.scalar(select(RunORM).where(RunORM.id == run_id))
        assert run_row is not None and run_row.result_version_id is not None
        ver = session.scalar(
            select(ModelVersionORM).where(ModelVersionORM.id == run_row.result_version_id)
        )
        assert ver is not None

        node_orms = list(session.scalars(select(NodeORM).where(NodeORM.version_id == ver.id)).all())
        edge_orms = list(session.scalars(select(EdgeORM).where(EdgeORM.version_id == ver.id)).all())
        fact_orms = list(session.scalars(select(FactORM).where(FactORM.version_id == ver.id)).all())
        ev_rows = list(
            session.scalars(
                select(EvidenceORM).where(
                    EvidenceORM.owner_kind == "fact",
                    EvidenceORM.owner_id.in_([f.id for f in fact_orms]),
                )
            ).all()
        )
        ev_by_fact: dict[uuid.UUID, list[EvidenceInput]] = {}
        for row in ev_rows:
            kind_lit: EvidenceKind = row.kind  # type: ignore[assignment]
            ev_by_fact.setdefault(row.owner_id, []).append(
                EvidenceInput(
                    kind=kind_lit,
                    ref=row.ref,
                    range=row.range,
                    input_id=row.input_id,
                    content_hash=row.content_hash,
                    excerpt_redacted=row.excerpt_redacted,
                )
            )

        domain_nodes = [
            Node(
                id=n.id,
                version_id=n.version_id,
                stable_key=n.stable_key,
                type=n.type,
                name=n.name,
                parent_node_id=n.parent_node_id,
                attrs=dict(n.attrs),
                content_hash=n.content_hash,
                layer=n.layer,
            )
            for n in node_orms
        ]
        domain_edges = [
            Edge(
                id=e.id,
                version_id=e.version_id,
                stable_key=e.stable_key,
                type=e.type,
                src_node_id=e.src_node_id,
                dst_node_id=e.dst_node_id,
                attrs=dict(e.attrs),
                content_hash=e.content_hash,
            )
            for e in edge_orms
        ]
        domain_facts = [
            Fact(
                id=f.id,
                version_id=f.version_id,
                subject_kind=f.subject_kind,  # type: ignore[arg-type]
                subject_id=f.subject_id,
                key=f.key,
                value=f.value,
                layer=f.layer,
                locked=f.locked,
                provenance=ProvenanceEnvelope(
                    source=ProvenanceSource(
                        type=f.source_type,
                        extractor=f.extractor,
                        extractor_version=f.extractor_version,
                    ),
                    evidence=ev_by_fact.get(f.id, []),
                    confidence=float(f.confidence),
                    status=f.status,
                    searched=f.searched,
                ),
            )
            for f in fact_orms
        ]

        report = validate_model_consistency(
            nodes=domain_nodes, edges=domain_edges, facts=domain_facts
        )
        assert report.valid is True, f"Violations: {report.violations}"

    # Verify missing workspace produces clean FAILED stage outcome
    empty_run_id = uuid.uuid4()
    missing_inv = execute_inventory_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=empty_run_id,
        input_hash="h-missing",
    )
    missing_adp = execute_adapters_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=empty_run_id,
        input_hash="h-missing",
    )
    assert missing_inv.error_code == "missing_workspace"
    assert missing_adp.error_code == "missing_workspace"
