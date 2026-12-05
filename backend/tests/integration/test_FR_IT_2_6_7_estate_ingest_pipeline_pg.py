"""Step 39 TDD PG integration tests: Estate source upload, ingest pipeline & RLS persistence.

Requirements: FR-IT-2, FR-IT-6, FR-IT-7, FR-A-6, NFR-14.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from tests.integration.conftest import TenantPair

from tmp.api.app import create_app
from tmp.core.common.config import AuthSettings, FeatureFlags, load_settings
from tmp.core.common.db import create_session_factory, tenant_session
from tmp.core.model.auth import hash_password
from tmp.core.model.enums import Role
from tmp.core.model.orm import EdgeORM, FactORM, NodeORM, UserORM
from tmp.estate.catalog import OPAQUE_APP_DISCLAIMER


def _setup_clients(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> tuple[TestClient, dict[str, str], TestClient, dict[str, str]]:
    pg_url = str(migrated_engine.url.render_as_string(hide_password=False))
    base = load_settings()
    settings = base.model_copy(
        update={
            "database_url": pg_url,
            "artifact_uri": (tmp_path / "artifacts").as_uri(),
            "features": FeatureFlags(estate=True),
            "auth": AuthSettings(cookie_secure=False, session_ttl_seconds=3600),
        }
    )
    sf = create_session_factory(migrated_engine)
    for tid, email in (
        (tenant.tenant_a, "estate-ing-a@example.com"),
        (tenant.tenant_b, "estate-ing-b@example.com"),
    ):
        with tenant_session(sf, tid) as s:
            s.add(
                UserORM(
                    id=uuid.uuid4(),
                    tenant_id=tid,
                    email=email,
                    name="Estate Architect",
                    role=Role.ADMIN,
                    password_hash=hash_password("EstatePass123!"),
                )
            )
            s.commit()

    app = create_app(settings)
    client_a = TestClient(app)
    client_b = TestClient(app)
    r_a = client_a.post(
        "/api/v1/auth/login",
        json={"email": "estate-ing-a@example.com", "password": "EstatePass123!"},
    )
    r_b = client_b.post(
        "/api/v1/auth/login",
        json={"email": "estate-ing-b@example.com", "password": "EstatePass123!"},
    )
    return (
        client_a,
        {"X-CSRF-Token": r_a.cookies["tmp_csrf"]},
        client_b,
        {"X-CSRF-Token": r_b.cookies["tmp_csrf"]},
    )


def test_FR_IT_2_6_7_estate_source_upload_run_pipeline_and_rls_pg(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """Upload firewall/AD/CMDB/snapshot/flow sources, run ingestion, verify PG graph & RLS."""
    client_a, hdr_a, client_b, hdr_b = _setup_clients(migrated_engine, tenant, tmp_path)

    proj_resp = client_a.post(
        "/api/v1/estate/projects",
        headers=hdr_a,
        json={
            "name": "corp-estate",
            "scope": {
                "sites": ["hq"],
                "networks": ["10.0.0.0/16"],
                "accounts": ["aws:123456789012"],
                "environment_type": "hybrid",
                "crown_jewels": [
                    {
                        "asset_key": "server:backup-vault",
                        "name": "Backup Vault",
                        "criticality": "critical",
                        "data_classes": ["financial"],
                    }
                ],
                "data_classes": ["financial", "pii"],
            },
        },
    )
    assert proj_resp.status_code == 201
    estate_id = proj_resp.json()["id"]

    # Register multiple estate sources via multipart upload
    fw_bytes = json.dumps(
        {
            "rules": [
                {
                    "id": "deny-ssh",
                    "action": "deny",
                    "src": "subnet:dmz",
                    "dst": "subnet:core",
                    "port": 22,
                    "protocol": "ssh",
                },
                {
                    "id": "allow-vpn",
                    "action": "allow",
                    "src": "firewall:vpn-gw",
                    "dst": "server:jumpbox",
                    "port": 443,
                    "protocol": "https",
                },
            ]
        }
    ).encode("utf-8")
    flow_bytes = b"src,dst,port,protocol,action,bytes\nsubnet:dmz,subnet:core,22,ssh,ACCEPT,51200\n"
    cmdb_bytes = (
        b"asset_id,asset_type,name,subnet,criticality,data_classes,crown_jewel\n"
        b"erp-app,application,ERP Web App,core,high,financial,false\n"
        b"backup-vault,server,Backup Vault,core,critical,financial,true\n"
    )
    ad_bytes = json.dumps(
        {
            "accounts": [{"id": "svc-backup", "name": "Backup Service Acct", "tier": "tier0"}],
            "trusts": [
                {
                    "src": "server:jumpbox",
                    "dst": "privileged_account:svc-backup",
                    "edge_type": "permission_trust",
                },
                {
                    "src": "privileged_account:svc-backup",
                    "dst": "server:backup-vault",
                    "edge_type": "admin_access",
                },
            ],
        }
    ).encode("utf-8")

    for src_kind, fname, raw, origin in (
        ("firewall", "fw.json", fw_bytes, "design"),
        ("flow_log", "flows.csv", flow_bytes, "observed"),
        ("cmdb", "cmdb.csv", cmdb_bytes, "observed"),
        ("ad_entra", "ad.json", ad_bytes, "observed"),
    ):
        up = client_a.post(
            f"/api/v1/estate/projects/{estate_id}/sources",
            headers=hdr_a,
            data={"source_kind": src_kind, "origin": origin},
            files={"file": (fname, raw, "application/octet-stream")},
        )
        assert up.status_code == 201, up.text
        assert up.json()["source_kind"] == src_kind

    sources = client_a.get(f"/api/v1/estate/projects/{estate_id}/sources", headers=hdr_a)
    assert sources.status_code == 200
    assert len(sources.json()["items"]) == 4

    # Tenant B cannot read Tenant A sources or trigger runs
    assert (
        client_b.get(f"/api/v1/estate/projects/{estate_id}/sources", headers=hdr_b).status_code
        == 404
    )

    run_resp = client_a.post(f"/api/v1/estate/projects/{estate_id}/runs", headers=hdr_a)
    assert run_resp.status_code == 201, run_resp.text
    run_body = run_resp.json()
    assert run_body["sources_processed"] == 4
    assert run_body["nodes_count"] >= 5
    assert run_body["edges_count"] >= 3
    assert run_body["opaque_app_count"] == 1
    assert run_body["opaque_app_notice"] == OPAQUE_APP_DISCLAIMER
    assert len(run_body["conflicts"]) == 1
    assert run_body["conflicts"][0]["fact_key"] == "network.ssh_exposed"

    version_id = uuid.UUID(run_body["version_id"])
    sf = create_session_factory(migrated_engine)
    with tenant_session(sf, tenant.tenant_a) as s:
        nodes = list(s.scalars(select(NodeORM).where(NodeORM.version_id == version_id)).all())
        edges = list(s.scalars(select(EdgeORM).where(EdgeORM.version_id == version_id)).all())
        facts = list(s.scalars(select(FactORM).where(FactORM.version_id == version_id)).all())
        assert any(
            n.stable_key == "application_asset:erp-app" and n.attrs.get("opaque") for n in nodes
        )
        assert any(e.type == "admin_access" for e in edges)
        assert any(f.key == "authn.mfa_enforced" and f.status.value == "unknown" for f in facts)
        # Design & observed facts both persisted
        origins = {
            f.value.get("origin")
            for f in facts
            if isinstance(f.value, dict) and "origin" in f.value
        }
        assert {"design", "observed"} <= origins
