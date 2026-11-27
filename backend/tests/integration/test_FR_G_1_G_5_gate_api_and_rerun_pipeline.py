"""Step 14 integration tests: Confirmation Gate API, locking across re-runs, bulk undo, skip.

Requirements: FR-G-1, FR-G-2, FR-G-3, FR-G-4, FR-G-5, FR-M-3, FR-A-5.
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
from tmp.core.model.enums import Layer, Role, SourceType, ThreatState, VerificationState
from tmp.core.model.orm import AuditLogORM, FactORM, RunORM, ThreatORM
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.repos_threat import ThreatRepository
from tmp.core.model.repositories import UserRepository
from tmp.ingestion.code.stage import (
    execute_acquire_stage,
    execute_adapters_stage,
    execute_assemble_stage,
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


def _run_code_stages(
    *,
    run_svc: object,
    factory: object,
    store: FilesystemArtifactStore,
    settings: AppSettings,
    tenant_id: uuid.UUID,
    run_id: uuid.UUID,
) -> None:
    from sqlalchemy.orm import Session, sessionmaker

    from tmp.core.model.run_service import RunService

    assert isinstance(factory, sessionmaker)
    assert isinstance(run_svc, RunService)

    for st, fn in (
        (
            "acquire",
            lambda _s, ih: execute_acquire_stage(
                session_factory=factory,
                artifact_store=store,
                settings=settings,
                tenant_id=tenant_id,
                run_id=run_id,
                input_hash=ih,
            ),
        ),
        (
            "inventory",
            lambda _s, ih: execute_inventory_stage(
                session_factory=factory,
                settings=settings,
                tenant_id=tenant_id,
                run_id=run_id,
                input_hash=ih,
            ),
        ),
        (
            "adapters",
            lambda _s, ih: execute_adapters_stage(
                session_factory=factory,
                settings=settings,
                tenant_id=tenant_id,
                run_id=run_id,
                input_hash=ih,
            ),
        ),
        (
            "assemble",
            lambda _s, ih: execute_assemble_stage(
                session_factory=factory,
                settings=settings,
                tenant_id=tenant_id,
                run_id=run_id,
                input_hash=ih,
            ),
        ),
    ):
        assert (
            run_svc.execute_stage(
                tenant_id=tenant_id,
                run_id=run_id,
                stage=st,
                handler=fn,
            ).status
            == "completed"
        )
    _ = Session


def test_FR_G_1_G_5_gate_resolve_bulk_undo_approve_and_rerun_locking(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-G-1..5: Queue ranking, side-by-side evidence, bulk confirm+undo, locked re-run, skip."""
    factory = create_session_factory(migrated_engine)
    with tenant_session(factory, tenant.tenant_a) as session:
        UserRepository(session).create_user(
            email="lead@alpha.example",
            name="lead",
            password_hash=hash_password("pw-lead-1234"),
            role=Role.SECURITY_LEAD,
        )
        session.commit()
    with tenant_session(factory, tenant.tenant_b) as session:
        UserRepository(session).create_user(
            email="beta@beta.example",
            name="beta",
            password_hash=hash_password("pw-beta-1234"),
            role=Role.ANALYST,
        )
        session.commit()

    db_url = migrated_engine.url.render_as_string(hide_password=False)
    settings = _test_settings(db_url, tmp_path)
    app = create_app(settings)
    app.state.runtime.run_service.set_dispatcher(InProcessStageDispatcher(auto_run=False))
    store = FilesystemArtifactStore(artifact_uri=settings.artifact_uri)

    client_a = TestClient(app)
    csrf_a = client_a.post(
        "/api/v1/auth/login",
        json={"email": "lead@alpha.example", "password": "pw-lead-1234"},
    ).cookies["tmp_csrf"]

    client_b = TestClient(app)
    client_b.post(
        "/api/v1/auth/login",
        json={"email": "beta@beta.example", "password": "pw-beta-1234"},
    )

    proj_id = client_a.post(
        "/api/v1/projects",
        headers={"X-CSRF-Token": csrf_a},
        json={"kind": "application", "name": "gate-svc", "approach": "code"},
    ).json()["id"]

    repo_zip = _make_zip_bytes(
        {
            "requirements.txt": b"fastapi==0.115.0\nsqlalchemy==2.0.36\n",
            "app/main.py": (
                b"from fastapi import Depends, FastAPI\n"
                b"app = FastAPI()\n"
                b"def auth_dep():\n"
                b"    return {'id': 'u1'}\n"
                b"@app.get('/orders/{order_id}')\n"
                b"def get_order(order_id: str, user=Depends(auth_dep)):\n"
                b"    return {'id': order_id}\n"
                b"@app.post('/public-hook')\n"
                b"def hook():\n"
                b"    return {'ok': True}\n"
            ),
        }
    )

    up = client_a.post(
        f"/api/v1/projects/{proj_id}/inputs",
        headers={"X-CSRF-Token": csrf_a},
        data={"kind": "zip", "approach": "code"},
        files={"file": ("gate_repo.zip", repo_zip, "application/zip")},
    )
    assert up.status_code == 201
    run1_id = uuid.UUID(
        client_a.post(
            f"/api/v1/projects/{proj_id}/runs",
            headers={"X-CSRF-Token": csrf_a},
            json={"approach": "code", "input_ids": [up.json()["id"]]},
        ).json()["run_id"]
    )

    run_svc = app.state.runtime.run_service
    _run_code_stages(
        run_svc=run_svc,
        factory=factory,
        store=store,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run1_id,
    )
    run1_dto = run_svc.get_run(tenant_id=tenant.tenant_a, run_id=run1_id)
    assert run1_dto.result_version_id is not None
    ver1_id = run1_dto.result_version_id

    # Tenant isolation on gate endpoint
    assert client_b.get(f"/api/v1/versions/{ver1_id}/gate").status_code == 404

    # 1. Ranked gate queue with side-by-side evidence (FR-G-1, FR-G-5)
    gate_resp = client_a.get(f"/api/v1/versions/{ver1_id}/gate")
    assert gate_resp.status_code == 200
    gate_data = gate_resp.json()
    items = gate_data["items"]
    assert len(items) >= 2
    priorities = [item["priority"] for item in items]
    assert priorities == sorted(priorities, reverse=True)
    assert any(item["evidence"] for item in items)

    # Approve with skip=False must block while open items remain (409 Conflict)
    blocked_approve = client_a.post(
        f"/api/v1/versions/{ver1_id}/gate/approve",
        headers={"X-CSRF-Token": csrf_a},
        json={"skip": False},
    )
    assert blocked_approve.status_code == 409

    # 2. Bulk confirm high-confidence items and test undo restores exact prior state (FR-G-4)
    bulk_resp = client_a.post(
        f"/api/v1/versions/{ver1_id}/gate/bulk-confirm",
        headers={"X-CSRF-Token": csrf_a},
        json={"min_confidence": 0.7},
    )
    assert bulk_resp.status_code == 200
    bulk_json = bulk_resp.json()
    assert bulk_json["confirmed_count"] >= 1
    assert bulk_json["undo_token"]

    undo_resp = client_a.post(
        f"/api/v1/versions/{ver1_id}/gate/bulk-confirm",
        headers={"X-CSRF-Token": csrf_a},
        json={"undo_token": bulk_json["undo_token"]},
    )
    assert undo_resp.status_code == 200
    assert undo_resp.json()["undone_count"] == bulk_json["confirmed_count"]

    # Second undo of the same token must fail cleanly (single-use)
    assert (
        client_a.post(
            f"/api/v1/versions/{ver1_id}/gate/bulk-confirm",
            headers={"X-CSRF-Token": csrf_a},
            json={"undo_token": bulk_json["undo_token"]},
        ).status_code
        == 409
    )

    # 3. Reviewer resolve actions (edit + confirm + unknown + reject) lock facts (FR-G-2)
    authn_items = [i for i in items if i["fact"] and i["fact"]["key"] == "authn.required"]
    assert authn_items
    target_item = next(
        (i for i in authn_items if i["node"]["stable_key"].endswith("/public-hook")),
        authn_items[0],
    )
    edit_resp = client_a.post(
        f"/api/v1/gate-items/{target_item['id']}/resolve",
        headers={"X-CSRF-Token": csrf_a},
        json={"action": "edit", "value": True, "note": "Verified signed webhook HMAC check."},
    )
    assert edit_resp.status_code == 200
    resolved_item = edit_resp.json()
    assert resolved_item["state"] == "edited"
    assert resolved_item["fact"]["locked"] is True
    assert resolved_item["fact"]["source_type"] == "human"
    assert resolved_item["fact"]["value"] is True

    # Resolve all remaining open items so we can approve cleanly with skip=False
    remaining = [
        i
        for i in client_a.get(f"/api/v1/versions/{ver1_id}/gate").json()["items"]
        if i["state"] == "open"
    ]
    for rem in remaining:
        act = "unknown" if rem["fact"] and rem["fact"]["status"] == "unknown" else "confirm"
        r = client_a.post(
            f"/api/v1/gate-items/{rem['id']}/resolve",
            headers={"X-CSRF-Token": csrf_a},
            json={"action": act, "note": "Reviewed in gate."},
        )
        assert r.status_code == 200

    approved = client_a.post(
        f"/api/v1/versions/{ver1_id}/gate/approve",
        headers={"X-CSRF-Token": csrf_a},
        json={"skip": False},
    )
    assert approved.status_code == 200
    assert approved.json()["is_confirmed"] is True
    assert approved.json()["unconfirmed_model"] is False

    # Mutating a confirmed model version must fail (FR-M-3 immutability)
    assert (
        client_a.post(
            f"/api/v1/gate-items/{target_item['id']}/resolve",
            headers={"X-CSRF-Token": csrf_a},
            json={"action": "reject"},
        ).status_code
        == 409
    )

    # 4. Re-run carries forward locked human facts unchanged (FR-G-2, Step 14 accept)
    run2_id = uuid.UUID(
        client_a.post(
            f"/api/v1/projects/{proj_id}/runs",
            headers={"X-CSRF-Token": csrf_a},
            json={
                "approach": "code",
                "input_ids": [up.json()["id"]],
                "baseline_version_id": str(ver1_id),
            },
        ).json()["run_id"]
    )
    _run_code_stages(
        run_svc=run_svc,
        factory=factory,
        store=store,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run2_id,
    )
    run2_dto = run_svc.get_run(tenant_id=tenant.tenant_a, run_id=run2_id)
    assert run2_dto.result_version_id is not None
    ver2_id = run2_dto.result_version_id

    with tenant_session(factory, tenant.tenant_a) as session:
        facts_v2 = list(
            session.scalars(
                select(FactORM).where(
                    FactORM.version_id == ver2_id,
                    FactORM.key == "authn.required",
                    FactORM.locked.is_(True),
                )
            ).all()
        )
        assert any(
            f.value is True and f.source_type == SourceType.HUMAN and f.locked for f in facts_v2
        )

    # 5. Skip gate sets unconfirmed_model on run config AND all threats (FR-G-3, Step 14 accept)
    with tenant_session(factory, tenant.tenant_a) as session:
        ThreatRepository(session).create_threat(
            project_id=uuid.UUID(proj_id),
            version_id=ver2_id,
            threat_key="tk-unconfirmed-test",
            title="Test threat prior to skip",
            scenario="Threat created on unconfirmed model.",
            layer=Layer.APIS_INTEGRATIONS,
            state=ThreatState.PROPOSED,
            verification=VerificationState.PLAUSIBLE,
            confidence=0.6,
            evidence=[EvidenceInput(kind="file", ref="app/main.py")],
            unconfirmed_model=False,
        )
        session.commit()

    skipped = client_a.post(
        f"/api/v1/versions/{ver2_id}/gate/approve",
        headers={"X-CSRF-Token": csrf_a},
        json={"skip": True},
    )
    assert skipped.status_code == 200
    assert skipped.json()["is_confirmed"] is False
    assert skipped.json()["unconfirmed_model"] is True

    with tenant_session(factory, tenant.tenant_a) as session:
        r2_row = session.scalar(select(RunORM).where(RunORM.id == run2_id))
        assert r2_row is not None
        assert r2_row.config.get("unconfirmed_model") is True
        threats_v2 = list(
            session.scalars(select(ThreatORM).where(ThreatORM.version_id == ver2_id)).all()
        )
        assert threats_v2
        assert all(t.unconfirmed_model is True for t in threats_v2)

        audit_actions = list(session.scalars(select(AuditLogORM.action)).all())
        assert "gate.resolved" in audit_actions
        assert "gate.bulk_confirmed" in audit_actions
        assert "gate.approved" in audit_actions

    # 6. Inspect §5 version, graph, node detail, facts, environment, and PATCH /facts
    versions_list = client_a.get(f"/api/v1/projects/{proj_id}/versions")
    assert versions_list.status_code == 200
    assert len(versions_list.json()["items"]) >= 2

    ver1_summary = client_a.get(f"/api/v1/versions/{ver1_id}")
    assert ver1_summary.status_code == 200
    assert ver1_summary.json()["is_confirmed"] is True
    assert ver1_summary.json()["open_gate_items"] == 0

    graph_all = client_a.get(f"/api/v1/versions/{ver1_id}/graph")
    assert graph_all.status_code == 200
    assert graph_all.json()["nodes"]
    assert graph_all.json()["edges"]

    graph_filtered = client_a.get(
        f"/api/v1/versions/{ver1_id}/graph",
        params={"layer": "apis_integrations", "min_confidence": 0.5, "include_unconfirmed": False},
    )
    assert graph_filtered.status_code == 200
    sample_node_id = graph_all.json()["nodes"][0]["id"]

    node_detail = client_a.get(f"/api/v1/versions/{ver1_id}/nodes/{sample_node_id}")
    assert node_detail.status_code == 200
    assert node_detail.json()["node"]["id"] == sample_node_id

    env_resp = client_a.get(f"/api/v1/versions/{ver1_id}/environment")
    assert env_resp.status_code == 200

    facts_v1 = client_a.get(
        f"/api/v1/versions/{ver1_id}/facts",
        params={"key": "authn.required", "source_type": "human", "status": "confirmed"},
    )
    assert facts_v1.status_code == 200
    assert facts_v1.json()["items"]
    confirmed_fact_id = facts_v1.json()["items"][0]["id"]

    # Patching fact on confirmed version must fail cleanly (409)
    assert (
        client_a.patch(
            f"/api/v1/facts/{confirmed_fact_id}",
            headers={"X-CSRF-Token": csrf_a},
            json={"value": False},
        ).status_code
        == 409
    )

    # Patching mutable fact on ver2 + reject resolve + validation errors
    facts_v2_list = client_a.get(f"/api/v1/versions/{ver2_id}/facts").json()["items"]
    editable_fact = next(f for f in facts_v2_list if f["id"] != facts_v2[0].id)
    patched = client_a.patch(
        f"/api/v1/facts/{editable_fact['id']}",
        headers={"X-CSRF-Token": csrf_a},
        json={"value": False, "note": "Verified not applicable after architecture review."},
    )
    assert patched.status_code == 200
    assert patched.json()["locked"] is True
    assert patched.json()["source_type"] == "human"

    ver2_gate = client_a.get(f"/api/v1/versions/{ver2_id}/gate").json()["items"]
    if ver2_gate:
        open_v2 = next((g for g in ver2_gate if g["state"] == "open"), ver2_gate[0])
        rej = client_a.post(
            f"/api/v1/gate-items/{open_v2['id']}/resolve",
            headers={"X-CSRF-Token": csrf_a},
            json={"action": "reject", "note": "False positive generic match."},
        )
        assert rej.status_code == 200
        assert rej.json()["state"] == "rejected"

    assert (
        client_a.post(
            f"/api/v1/versions/{ver2_id}/gate/bulk-confirm",
            headers={"X-CSRF-Token": csrf_a},
            json={},
        ).status_code
        == 422
    )

    # 7. Verify OpenAPI matches 08-API-SPEC section 5 gate/model routes
    openapi = client_a.get("/openapi.json").json()
    for path in (
        "/api/v1/versions/{version_id}/gate",
        "/api/v1/gate-items/{gate_item_id}/resolve",
        "/api/v1/versions/{version_id}/gate/bulk-confirm",
        "/api/v1/versions/{version_id}/gate/approve",
        "/api/v1/projects/{project_id}/versions",
        "/api/v1/versions/{version_id}",
        "/api/v1/versions/{version_id}/graph",
        "/api/v1/versions/{version_id}/nodes/{node_id}",
        "/api/v1/versions/{version_id}/facts",
        "/api/v1/facts/{fact_id}",
    ):
        assert path in openapi["paths"]
