"""PostgreSQL RLS integration tests for Step 44 Hybrid drift alerts & Linked Estate refs.

Requirements: FR-D-8, FR-R-7, FR-E-4, FR-A-6.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from tests.integration.conftest import TenantPair

from tmp.api.app import create_app
from tmp.core.common.config import AppSettings, AuthSettings, FeatureFlags, load_settings
from tmp.core.common.db import create_session_factory, tenant_session
from tmp.core.model.auth import hash_password
from tmp.core.model.enums import ConfidenceBand, FactStatus, Layer, Role, RunStatus, SourceType
from tmp.core.model.orm import (
    EvidenceORM,
    FactORM,
    ModelVersionORM,
    NodeORM,
    NotificationORM,
    ProjectORM,
    RunORM,
    UserORM,
)
from tmp.estate.catalog import OPAQUE_APP_DISCLAIMER
from tmp.verification.stage import execute_verifying_stage


def _make_clients(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
    *,
    estate_enabled: bool = True,
) -> tuple[TestClient, dict[str, str], TestClient, dict[str, str], AppSettings]:
    pg_url = str(migrated_engine.url.render_as_string(hide_password=False))
    base = load_settings()
    settings = base.model_copy(
        update={
            "database_url": pg_url,
            "artifact_uri": (tmp_path / "artifacts").as_uri(),
            "features": FeatureFlags(estate=estate_enabled),
            "auth": AuthSettings(cookie_secure=False, session_ttl_seconds=3600),
        }
    )
    app = create_app(settings)
    ca = TestClient(app)
    cb = TestClient(app)
    ra = ca.post(
        "/api/v1/auth/login",
        json={"email": "step44-a@example.com", "password": "Step44Pass123!"},
    )
    rb = cb.post(
        "/api/v1/auth/login",
        json={"email": "step44-b@example.com", "password": "Step44Pass123!"},
    )
    return (
        ca,
        {"X-CSRF-Token": ra.cookies["tmp_csrf"]},
        cb,
        {"X-CSRF-Token": rb.cookies["tmp_csrf"]},
        settings,
    )


def test_FR_D_8_R_7_E_4_hybrid_drift_notifications_and_estate_links_pg(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    sf = create_session_factory(migrated_engine)
    pw = "Step44Pass123!"
    uid_a = uuid.uuid4()
    for tid, email, uid in (
        (tenant.tenant_a, "step44-a@example.com", uid_a),
        (tenant.tenant_b, "step44-b@example.com", uuid.uuid4()),
    ):
        with tenant_session(sf, tid) as s:
            s.add(
                UserORM(
                    id=uid,
                    tenant_id=tid,
                    email=email,
                    name="Step44 Lead",
                    role=Role.ADMIN,
                    password_hash=hash_password(pw),
                )
            )
            s.commit()

    ca, hdr_a, cb, _hdr_b, settings = _make_clients(migrated_engine, tenant, tmp_path)

    # 1. Seed a hybrid application project + version with code vs design drift & run verifying
    with tenant_session(sf, tenant.tenant_a) as s:
        app_proj = ProjectORM(
            id=uuid.uuid4(),
            tenant_id=tenant.tenant_a,
            kind="application",
            name="Hybrid Checkout Service",
            exposure="internet",
            created_by=uid_a,
        )
        s.add(app_proj)
        s.flush()

        run = RunORM(
            id=uuid.uuid4(),
            tenant_id=tenant.tenant_a,
            project_id=app_proj.id,
            approach="hybrid",
            status=RunStatus.VERIFYING,
            created_by=uid_a,
        )
        s.add(run)
        s.flush()

        ver = ModelVersionORM(
            id=uuid.uuid4(),
            tenant_id=tenant.tenant_a,
            project_id=app_proj.id,
            run_id=run.id,
            label="hybrid-v1",
            is_confirmed=False,
        )
        s.add(ver)
        s.flush()
        run.result_version_id = ver.id

        code_node = NodeORM(
            id=uuid.uuid4(),
            tenant_id=tenant.tenant_a,
            version_id=ver.id,
            stable_key="entry_point:get:/api/checkout",
            type="entry_point",
            name="GET /api/checkout",
            attrs={"origin": "code"},
            content_hash="h1",
            layer=Layer.DESIGN_CODE,
        )
        design_node = NodeORM(
            id=uuid.uuid4(),
            tenant_id=tenant.tenant_a,
            version_id=ver.id,
            stable_key="component:get_api_checkout",
            type="component",
            name="GET /api/checkout",
            attrs={"origin": "design"},
            content_hash="h2",
            layer=Layer.DESIGN_CODE,
        )
        undoc_node = NodeORM(
            id=uuid.uuid4(),
            tenant_id=tenant.tenant_a,
            version_id=ver.id,
            stable_key="entry_point:post:/api/debug/dump",
            type="entry_point",
            name="POST /api/debug/dump",
            attrs={"origin": "code"},
            content_hash="h3",
            layer=Layer.DESIGN_CODE,
        )
        s.add_all([code_node, design_node, undoc_node])
        s.flush()

        s.add_all(
            [
                EvidenceORM(
                    id=uuid.uuid4(),
                    tenant_id=tenant.tenant_a,
                    owner_kind="node",
                    owner_id=code_node.id,
                    kind="file",
                    ref="app/routes.py",
                ),
                EvidenceORM(
                    id=uuid.uuid4(),
                    tenant_id=tenant.tenant_a,
                    owner_kind="node",
                    owner_id=design_node.id,
                    kind="diagram",
                    ref="arch.drawio",
                ),
                EvidenceORM(
                    id=uuid.uuid4(),
                    tenant_id=tenant.tenant_a,
                    owner_kind="node",
                    owner_id=undoc_node.id,
                    kind="file",
                    ref="app/debug.py",
                ),
            ]
        )

        f_code = FactORM(
            id=uuid.uuid4(),
            tenant_id=tenant.tenant_a,
            version_id=ver.id,
            subject_kind="node",
            subject_id=code_node.id,
            key="authn.required",
            value=False,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.9,
            band=ConfidenceBand.HIGH,
            status=FactStatus.PROPOSED,
            searched=["app/routes.py"],
            layer=Layer.IDENTITY_ACCESS,
            extractor="fastapi",
            extractor_version="1.0",
        )
        f_design = FactORM(
            id=uuid.uuid4(),
            tenant_id=tenant.tenant_a,
            version_id=ver.id,
            subject_kind="node",
            subject_id=design_node.id,
            key="authn.required",
            value=True,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.9,
            band=ConfidenceBand.HIGH,
            status=FactStatus.PROPOSED,
            layer=Layer.IDENTITY_ACCESS,
            extractor="drawio",
            extractor_version="1.0",
        )
        s.add_all([f_code, f_design])
        s.flush()
        s.add_all(
            [
                EvidenceORM(
                    id=uuid.uuid4(),
                    tenant_id=tenant.tenant_a,
                    owner_kind="fact",
                    owner_id=f_code.id,
                    kind="file",
                    ref="app/routes.py",
                ),
                EvidenceORM(
                    id=uuid.uuid4(),
                    tenant_id=tenant.tenant_a,
                    owner_kind="fact",
                    owner_id=f_design.id,
                    kind="diagram",
                    ref="arch.drawio",
                ),
            ]
        )
        s.commit()
        app_proj_id = app_proj.id
        ver_id = ver.id
        run_id = run.id

    stage_res = execute_verifying_stage(
        session_factory=sf,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run_id,
        input_hash="hybrid-stage-hash",
    )
    assert stage_res.counts["hybrid_drift_count"] >= 2

    # Drift alert persisted in notifications & visible via API
    with tenant_session(sf, tenant.tenant_a) as s:
        notif = s.scalar(
            select(NotificationORM)
            .where(NotificationORM.event_type == "design_vs_code.drift")
            .order_by(NotificationORM.id.desc())
        )
        assert notif is not None
        assert notif.project_id == app_proj_id

    drift_resp = ca.get(f"/api/v1/versions/{ver_id}/hybrid-drift")
    assert drift_resp.status_code == 200, drift_resp.text
    drift_data = drift_resp.json()
    assert drift_data["drift_count"] >= 2
    assert any(f["category"] == "fact_value_drift" for f in drift_data["findings"])
    assert cb.get(f"/api/v1/versions/{ver_id}/hybrid-drift").status_code == 404

    # 2. Linked IT Estate reference (FR-E-4) inheriting estate attack paths read-only
    est_resp = ca.post(
        "/api/v1/estate/projects",
        headers=hdr_a,
        json={
            "name": "Corp Linked Estate",
            "scope": {
                "sites": ["dc-1"],
                "networks": ["10.0.0.0/16"],
                "accounts": ["prod-aws"],
                "environment_type": "hybrid",
                "crown_jewels": [
                    {
                        "asset_key": "server:core-db",
                        "name": "Core DB",
                        "criticality": "critical",
                        "data_classes": ["pci"],
                    }
                ],
            },
        },
    )
    assert est_resp.status_code == 201, est_resp.text
    estate_id = est_resp.json()["id"]

    ca.post(
        f"/api/v1/estate/projects/{estate_id}/sources",
        headers=hdr_a,
        data={"source_kind": "firewall", "origin": "design"},
        files={
            "file": (
                "fw.csv",
                b"src_zone,dst_zone,protocol,port,action\nfirewall:inet,application_asset:checkout-app,tcp,443,allow\n",
                "text/csv",
            )
        },
    )
    ca.post(
        f"/api/v1/estate/projects/{estate_id}/sources",
        headers=hdr_a,
        data={"source_kind": "flow_log", "origin": "observed"},
        files={
            "file": (
                "flow.csv",
                b"src,dst,protocol,port,bytes,action\napplication_asset:checkout-app,server:core-db,tcp,5432,50000,ACCEPT\n",
                "text/csv",
            )
        },
    )
    ca.post(
        f"/api/v1/estate/projects/{estate_id}/sources",
        headers=hdr_a,
        data={"source_kind": "cmdb", "origin": "observed"},
        files={
            "file": (
                "cmdb.csv",
                (
                    b"asset_id,asset_type,name,criticality,crown_jewel,data_classes,subnet\n"
                    b"core-db,server,Core DB,critical,true,pci,subnet:db\n"
                    b"checkout-app,application_asset,Checkout App,high,false,pci,subnet:app\n"
                ),
                "text/csv",
            )
        },
    )
    run_est = ca.post(
        f"/api/v1/estate/projects/{estate_id}/runs",
        headers=hdr_a,
        json={"label": "link-baseline"},
    )
    assert run_est.status_code == 201, run_est.text
    before_nodes = run_est.json()["nodes_count"]

    link_resp = ca.put(
        f"/api/v1/estate/projects/{estate_id}/app-links/{app_proj_id}",
        headers=hdr_a,
        json={"estate_node_key": "application_asset:checkout-app"},
    )
    assert link_resp.status_code == 200, link_resp.text
    link_body = link_resp.json()
    assert link_body["linked"] is True
    assert link_body["estate_node_key"] == "application_asset:checkout-app"
    assert link_body["inherited_path_count"] >= 1
    assert link_body["opaque_app_notice"] == OPAQUE_APP_DISCLAIMER

    # Estate graph remains strictly unmutated; cross-tenant read denied
    graph_after = ca.get(f"/api/v1/estate/projects/{estate_id}/graph").json()
    assert len(graph_after["nodes"]) == before_nodes
    assert ca.get(f"/api/v1/estate/app-links/{app_proj_id}").status_code == 200
    assert cb.get(f"/api/v1/estate/app-links/{app_proj_id}").status_code == 404

    del_resp = ca.delete(f"/api/v1/estate/app-links/{app_proj_id}", headers=hdr_a)
    assert del_resp.status_code == 200
    assert ca.get(f"/api/v1/estate/app-links/{app_proj_id}").json()["linked"] is False

    # Disabled estate flag returns 404 on app-links
    ca_off, _, _, _, _ = _make_clients(
        migrated_engine, tenant, tmp_path / "off", estate_enabled=False
    )
    assert ca_off.get(f"/api/v1/estate/app-links/{app_proj_id}").status_code == 404
    _ = json.dumps({"ok": True})
