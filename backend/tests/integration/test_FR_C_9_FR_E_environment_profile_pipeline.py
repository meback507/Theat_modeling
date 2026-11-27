"""Step 12 integration tests: deployment_artifacts stage, env profile API, and gap questions.

Requirements: FR-C-9, FR-E-1, FR-E-2, FR-E-3, FR-P-6, FR-M-2, FR-M-5.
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
    execute_deployment_artifacts_stage,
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


def test_FR_C_9_FR_E_deployment_stage_populates_profile_api_and_gap_questions(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-C-9, FR-E-1..FR-E-3, FR-P-6: Stage creates env_item nodes, profile, and answers."""
    factory = create_session_factory(migrated_engine)
    with tenant_session(factory, tenant.tenant_a) as session:
        UserRepository(session).create_user(
            email="devsec@alpha.example",
            name="analyst",
            password_hash=hash_password("pw-devsec-123"),
            role=Role.ANALYST,
        )
        session.commit()
    with tenant_session(factory, tenant.tenant_b) as session:
        UserRepository(session).create_user(
            email="other@beta.example",
            name="beta",
            password_hash=hash_password("pw-beta-123"),
            role=Role.ANALYST,
        )
        session.commit()

    db_url = migrated_engine.url.render_as_string(hide_password=False)
    settings = _test_settings(db_url, tmp_path)
    app = create_app(settings)
    app.state.runtime.run_service.set_dispatcher(InProcessStageDispatcher(auto_run=False))
    store = FilesystemArtifactStore(artifact_uri=settings.artifact_uri)

    client_a = TestClient(app)
    login_a = client_a.post(
        "/api/v1/auth/login",
        json={"email": "devsec@alpha.example", "password": "pw-devsec-123"},
    )
    csrf_a = login_a.cookies["tmp_csrf"]

    client_b = TestClient(app)
    client_b.post(
        "/api/v1/auth/login",
        json={"email": "other@beta.example", "password": "pw-beta-123"},
    )

    proj_id = client_a.post(
        "/api/v1/projects",
        headers={"X-CSRF-Token": csrf_a},
        json={"kind": "application", "name": "env-profile-svc", "approach": "code"},
    ).json()["id"]

    env_secret = "ComposeEnv" + "LeakGuardToken55!"
    repo_zip = _make_zip_bytes(
        {
            "requirements.txt": b"fastapi==0.115.0\n",
            "app/main.py": (
                b"from fastapi import Depends, FastAPI\n"
                b"app = FastAPI()\n"
                b"def get_user():\n"
                b"    return {'id': 'u1'}\n"
                b"@app.get('/healthz')\n"
                b"def healthz(user=Depends(get_user)):\n"
                b"    return {'ok': True}\n"
            ),
            "Dockerfile": (
                "FROM python:3.12-slim\n"
                "USER appuser\n"
                f'ENV APP_API_SECRET="{env_secret}"\n'
                "EXPOSE 8000\n"
            ).encode(),
            "infra/main.tf": (
                b'resource "aws_eks_cluster" "svc" {\n'
                b'  name = "env-profile-eks"\n'
                b"}\n"
                b'resource "aws_lb" "ingress" {\n'
                b'  name               = "env-alb"\n'
                b"  internal           = false\n"
                b'  load_balancer_type = "application"\n'
                b"}\n"
                b'resource "aws_secretsmanager_secret" "api" {\n'
                b'  name = "env-api-secret"\n'
                b"}\n"
            ),
            ".github/workflows/deploy.yml": (
                b"name: Deploy\n"
                b"on:\n"
                b"  push:\n"
                b"    branches: [main]\n"
                b"jobs:\n"
                b"  deploy:\n"
                b"    environment: production\n"
                b"    steps:\n"
                b"      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n"
            ),
        }
    )

    up = client_a.post(
        f"/api/v1/projects/{proj_id}/inputs",
        headers={"X-CSRF-Token": csrf_a},
        data={"kind": "zip", "approach": "code"},
        files={"file": ("env_repo.zip", repo_zip, "application/zip")},
    )
    assert up.status_code == 201
    run_id = uuid.UUID(
        client_a.post(
            f"/api/v1/projects/{proj_id}/runs",
            headers={"X-CSRF-Token": csrf_a},
            json={"approach": "code", "input_ids": [up.json()["id"]]},
        ).json()["run_id"]
    )

    run_svc = app.state.runtime.run_service
    for stage_name, fn in (
        (
            "acquire",
            lambda _s, ih: execute_acquire_stage(
                session_factory=factory,
                artifact_store=store,
                settings=settings,
                tenant_id=tenant.tenant_a,
                run_id=run_id,
                input_hash=ih,
            ),
        ),
        (
            "inventory",
            lambda _s, ih: execute_inventory_stage(
                session_factory=factory,
                settings=settings,
                tenant_id=tenant.tenant_a,
                run_id=run_id,
                input_hash=ih,
            ),
        ),
        (
            "adapters",
            lambda _s, ih: execute_adapters_stage(
                session_factory=factory,
                settings=settings,
                tenant_id=tenant.tenant_a,
                run_id=run_id,
                input_hash=ih,
            ),
        ),
        (
            "security_facts",
            lambda _s, ih: execute_security_facts_stage(
                session_factory=factory,
                settings=settings,
                tenant_id=tenant.tenant_a,
                run_id=run_id,
                input_hash=ih,
            ),
        ),
    ):
        assert (
            run_svc.execute_stage(
                tenant_id=tenant.tenant_a,
                run_id=run_id,
                stage=stage_name,
                handler=fn,
            ).status
            == "completed"
        )

    dep_stage = run_svc.execute_stage(
        tenant_id=tenant.tenant_a,
        run_id=run_id,
        stage="deployment_artifacts",
        handler=lambda _s, ih: execute_deployment_artifacts_stage(
            session_factory=factory,
            settings=settings,
            tenant_id=tenant.tenant_a,
            run_id=run_id,
            input_hash=ih,
        ),
    )
    assert dep_stage.status == "completed"
    assert dep_stage.counts["env_items"] >= 2
    assert dep_stage.counts["profile_fields_total"] == 9
    assert dep_stage.counts["profile_fields_populated"] >= 5
    assert dep_stage.counts["gap_questions_created"] >= 1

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

        # No raw secret value leaks into node attrs, facts, or evidence excerpts
        for node in node_orms:
            assert env_secret not in str(node.attrs)
        for fact in fact_orms:
            assert env_secret not in str(fact.value)
        for ev in ev_rows:
            assert env_secret not in (ev.excerpt_redacted or "")

        assert any(n.type == "env_item" for n in node_orms)
        assert {"deploy.hosting", "deploy.ingress_path", "secrets.store"} <= {
            f.key for f in fact_orms
        }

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

    # Verify OpenAPI schema includes GET /api/v1/versions/{version_id}/environment
    openapi = client_a.get("/openapi.json").json()
    assert "/api/v1/versions/{version_id}/environment" in openapi["paths"]

    # Tenant isolation on environment endpoint
    assert client_b.get(f"/api/v1/versions/{ver_id}/environment").status_code == 404

    env_resp = client_a.get(f"/api/v1/versions/{ver_id}/environment")
    assert env_resp.status_code == 200
    env_body = env_resp.json()
    assert env_body["standalone"] is True
    assert env_body["total_fields"] == 9
    assert env_secret not in env_resp.text

    fields_map = {f["field_key"]: f for f in env_body["fields"]}
    assert fields_map["hosting_platform"]["value"] == "k8s"
    assert fields_map["hosting_platform"]["source_type"] == "deterministic"
    assert len(fields_map["hosting_platform"]["evidence"]) >= 1
    assert fields_map["backup_and_recovery"]["status"] == "missing"

    # Missing fields generated open gap questions; answering one updates the profile
    q_list = client_a.get(f"/api/v1/projects/{proj_id}/questions?status=open").json()["items"]
    backup_q = next(q for q in q_list if q["maps_to_fact_key"] == "ops.backup.tested")
    ans = client_a.post(
        f"/api/v1/projects/{proj_id}/questions/{backup_q['id']}/answer",
        headers={"X-CSRF-Token": csrf_a},
        json={"answer": True},
    )
    assert ans.status_code == 200

    env_after = client_a.get(f"/api/v1/versions/{ver_id}/environment").json()
    fields_after = {f["field_key"]: f for f in env_after["fields"]}
    assert fields_after["backup_and_recovery"]["value"] is True
    assert fields_after["backup_and_recovery"]["source_type"] == "human"
    assert fields_after["backup_and_recovery"]["status"] == "confirmed"
    assert fields_after["backup_and_recovery"]["evidence"][0]["kind"] == "answer"
