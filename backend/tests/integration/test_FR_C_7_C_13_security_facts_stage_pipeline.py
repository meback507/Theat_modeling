"""Step 11 integration tests: security_facts pipeline stage and PostgreSQL secret redaction.

Requirements: FR-C-7, FR-C-13, FR-M-2, FR-M-5.
"""

from __future__ import annotations

import io
import os
import uuid
import zipfile
from pathlib import Path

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
from tmp.core.model.orm import EdgeORM, EvidenceORM, FactORM, NodeORM, RunORM
from tmp.core.model.provenance import EvidenceInput, EvidenceKind
from tmp.core.model.repositories import UserRepository
from tmp.core.model.validator import validate_model_consistency
from tmp.ingestion.code.stage import (
    execute_acquire_stage,
    execute_adapters_stage,
    execute_inventory_stage,
    execute_security_facts_stage,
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


def test_FR_C_7_C_13_security_facts_stage_persists_sinks_and_redacts_secrets(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-C-7, FR-C-13: security_facts emits sink/authz facts and redacts secrets in DB."""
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
    store = FilesystemArtifactStore(artifact_uri=settings.artifact_uri)

    client = TestClient(app)
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "ana@alpha.example", "password": "pw-ana-1234"},
    )
    csrf = login.cookies["tmp_csrf"]
    proj_id = client.post(
        "/api/v1/projects",
        headers={"X-CSRF-Token": csrf},
        json={"kind": "application", "name": "secfacts-svc", "approach": "code"},
    ).json()["id"]

    dyn_secret = "ghp_" + "9zYxWvUtSrQpOnMlKjIhGfEdCbA12345"
    main_py_source = (
        'GH_PAT = "__PAT__"\n'
        "from fastapi import Depends, FastAPI\n"
        "app = FastAPI()\n"
        "def auth():\n"
        "    return {'id': 'u1'}\n"
        "def assert_owner(owner_id: str):\n"
        "    return True\n"
        "@app.get('/orders/{order_id}')\n"
        "def get_order(order_id: str, user=Depends(auth)):\n"
        "    assert_owner(order_id)\n"
        "    cursor.execute(f'SELECT * FROM orders WHERE id={order_id}')\n"
        "    return {'id': order_id}\n"
    ).replace("__PAT__", dyn_secret)
    repo_zip = _make_zip_bytes(
        {
            "requirements.txt": b"fastapi==0.115.0\nsqlalchemy==2.0.36\n",
            "app/main.py": main_py_source.encode(),
        }
    )

    up = client.post(
        f"/api/v1/projects/{proj_id}/inputs",
        headers={"X-CSRF-Token": csrf},
        data={"kind": "zip", "approach": "code"},
        files={"file": ("secfacts.zip", repo_zip, "application/zip")},
    )
    assert up.status_code == 201
    run_id = uuid.UUID(
        client.post(
            f"/api/v1/projects/{proj_id}/runs",
            headers={"X-CSRF-Token": csrf},
            json={"approach": "code", "input_ids": [up.json()["id"]]},
        ).json()["run_id"]
    )

    run_svc = app.state.runtime.run_service
    assert (
        run_svc.execute_stage(
            tenant_id=tenant.tenant_a,
            run_id=run_id,
            stage="acquire",
            handler=lambda _s, ih: execute_acquire_stage(
                session_factory=factory,
                artifact_store=store,
                settings=settings,
                tenant_id=tenant.tenant_a,
                run_id=run_id,
                input_hash=ih,
            ),
        ).status
        == "completed"
    )
    assert (
        run_svc.execute_stage(
            tenant_id=tenant.tenant_a,
            run_id=run_id,
            stage="inventory",
            handler=lambda _s, ih: execute_inventory_stage(
                session_factory=factory,
                settings=settings,
                tenant_id=tenant.tenant_a,
                run_id=run_id,
                input_hash=ih,
            ),
        ).status
        == "completed"
    )
    assert (
        run_svc.execute_stage(
            tenant_id=tenant.tenant_a,
            run_id=run_id,
            stage="adapters",
            handler=lambda _s, ih: execute_adapters_stage(
                session_factory=factory,
                settings=settings,
                tenant_id=tenant.tenant_a,
                run_id=run_id,
                input_hash=ih,
            ),
        ).status
        == "completed"
    )
    sec_stage = run_svc.execute_stage(
        tenant_id=tenant.tenant_a,
        run_id=run_id,
        stage="security_facts",
        handler=lambda _s, ih: execute_security_facts_stage(
            session_factory=factory,
            settings=settings,
            tenant_id=tenant.tenant_a,
            run_id=run_id,
            input_hash=ih,
        ),
    )
    assert sec_stage.status == "completed"
    assert sec_stage.counts["secrets_detected"] >= 1
    assert sec_stage.counts["facts"] >= 1
    assert dyn_secret not in " ".join(sec_stage.warnings)

    with tenant_session(factory, tenant.tenant_a) as session:
        run_row = session.scalar(select(RunORM).where(RunORM.id == run_id))
        assert run_row is not None and run_row.result_version_id is not None
        ver_id = run_row.result_version_id

        node_orms = list(session.scalars(select(NodeORM).where(NodeORM.version_id == ver_id)).all())
        edge_orms = list(session.scalars(select(EdgeORM).where(EdgeORM.version_id == ver_id)).all())
        fact_orms = list(session.scalars(select(FactORM).where(FactORM.version_id == ver_id)).all())
        ev_rows = list(
            session.scalars(
                select(EvidenceORM).where(
                    EvidenceORM.owner_kind == "fact",
                    EvidenceORM.owner_id.in_([f.id for f in fact_orms]),
                )
            ).all()
        )

        # Ensure raw secret value NEVER appears in DB facts or evidence excerpts
        for f in fact_orms:
            assert dyn_secret not in str(f.value)
        for ev in ev_rows:
            assert dyn_secret not in (ev.excerpt_redacted or "")

        keys = {f.key for f in fact_orms}
        assert "input.reaches_sink" in keys
        assert "secrets.hardcoded" in keys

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
        report = validate_model_consistency(
            nodes=[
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
            ],
            edges=[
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
            ],
            facts=[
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
            ],
        )
        assert report.valid is True, f"Violations: {report.violations}"
