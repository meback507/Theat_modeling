"""Step 40 TDD PG integration tests: SQL recursive-CTE attack paths, /paths, /graph & /threats.

Requirements: FR-IT-4, FR-IT-6, FR-IT-8, FR-A-6, NFR-14.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import Engine
from tests.integration.conftest import TenantPair

from tmp.api.app import create_app
from tmp.core.common.config import AuthSettings, FeatureFlags, load_settings
from tmp.core.common.db import create_session_factory, tenant_session
from tmp.core.model.auth import hash_password
from tmp.core.model.enums import Role
from tmp.core.model.orm import UserORM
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
        (tenant.tenant_a, "paths-a@example.com"),
        (tenant.tenant_b, "paths-b@example.com"),
    ):
        with tenant_session(sf, tid) as s:
            s.add(
                UserORM(
                    id=uuid.uuid4(),
                    tenant_id=tid,
                    email=email,
                    name="Estate Lead",
                    role=Role.ADMIN,
                    password_hash=hash_password("PathsPass123!"),
                )
            )
            s.commit()

    app = create_app(settings)
    ca = TestClient(app)
    cb = TestClient(app)
    ra = ca.post(
        "/api/v1/auth/login", json={"email": "paths-a@example.com", "password": "PathsPass123!"}
    )
    rb = cb.post(
        "/api/v1/auth/login", json={"email": "paths-b@example.com", "password": "PathsPass123!"}
    )
    return (
        ca,
        {"X-CSRF-Token": ra.cookies["tmp_csrf"]},
        cb,
        {"X-CSRF-Token": rb.cookies["tmp_csrf"]},
    )


def test_FR_IT_4_8_estate_recursive_cte_paths_graph_threats_and_rls_pg(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """Verify SQL recursive-CTE traversal, ranking, /paths, /graph, /threats, and tenant RLS."""
    ca, hdr_a, cb, hdr_b = _setup_clients(migrated_engine, tenant, tmp_path)

    proj = ca.post(
        "/api/v1/estate/projects",
        headers=hdr_a,
        json={
            "name": "global-estate",
            "scope": {
                "sites": ["hq-dc"],
                "networks": ["10.1.0.0/16"],
                "accounts": ["aws:prod-core"],
                "environment_type": "hybrid",
                "crown_jewels": [
                    {
                        "asset_key": "server:backup-server",
                        "name": "Immutable Backup Server",
                        "criticality": "critical",
                        "data_classes": ["financial", "pii"],
                    }
                ],
                "data_classes": ["financial", "pii"],
            },
        },
    )
    assert proj.status_code == 201
    estate_id = proj.json()["id"]

    # Register VPN -> jumpbox -> svc account -> domain controller -> backup server + opaque app
    fw_bytes = json.dumps(
        {
            "rules": [
                {
                    "id": "allow-vpn-jump",
                    "action": "allow",
                    "src": "firewall:vpn-gateway",
                    "dst": "server:jumpbox",
                    "port": 22,
                    "protocol": "ssh",
                },
                {
                    "id": "allow-jump-app",
                    "action": "allow",
                    "src": "server:jumpbox",
                    "dst": "application_asset:erp-portal",
                    "port": 443,
                    "protocol": "https",
                },
            ]
        }
    ).encode("utf-8")
    ad_bytes = json.dumps(
        {
            "accounts": [{"id": "svc-account", "name": "Backup Service Account", "tier": "tier0"}],
            "trusts": [
                {
                    "src": "server:jumpbox",
                    "dst": "privileged_account:svc-account",
                    "edge_type": "permission_trust",
                },
                {
                    "src": "privileged_account:svc-account",
                    "dst": "server:domain-controller",
                    "edge_type": "admin_access",
                    "protocol": "Kerberos",
                },
                {
                    "src": "server:domain-controller",
                    "dst": "server:backup-server",
                    "edge_type": "admin_access",
                    "protocol": "SMB",
                },
            ],
        }
    ).encode("utf-8")
    cmdb_bytes = (
        b"asset_id,asset_type,name,subnet,criticality,data_classes,crown_jewel\n"
        b"erp-portal,application,ERP Portal,corp-net,high,financial,false\n"
        b"domain-controller,server,Domain Controller,corp-net,high,credentials,false\n"
        b"backup-server,server,Immutable Backup Server,backup-net,critical,financial|pii,true\n"
    )

    for skind, fname, raw in (
        ("firewall", "fw.json", fw_bytes),
        ("ad_entra", "ad.json", ad_bytes),
        ("cmdb", "cmdb.csv", cmdb_bytes),
    ):
        r = ca.post(
            f"/api/v1/estate/projects/{estate_id}/sources",
            headers=hdr_a,
            data={"source_kind": skind},
            files={"file": (fname, raw, "application/octet-stream")},
        )
        assert r.status_code == 201, r.text

    run_resp = ca.post(f"/api/v1/estate/projects/{estate_id}/runs", headers=hdr_a)
    assert run_resp.status_code == 201, run_resp.text

    # Primary output: ranked attack paths (/api/v1/estate/projects/{id}/paths)
    paths_resp = ca.get(f"/api/v1/estate/projects/{estate_id}/paths", headers=hdr_a)
    assert paths_resp.status_code == 200, paths_resp.text
    pbody = paths_resp.json()
    assert pbody["engine"] == "postgresql_recursive_cte"
    assert pbody["opaque_app_notice"] == OPAQUE_APP_DISCLAIMER
    assert pbody["total"] >= 1
    top = pbody["items"][0]
    assert top["rank"] == 1
    assert top["path_keys"] == [
        "firewall:vpn-gateway",
        "server:jumpbox",
        "privileged_account:svc-account",
        "server:domain-controller",
        "server:backup-server",
    ]
    assert top["hop_count"] == 4
    assert top["attack_techniques"]
    assert all(h["evidence_refs"] for h in top["hops"])

    # Mirror endpoints: /graph and /threats
    graph_resp = ca.get(f"/api/v1/estate/projects/{estate_id}/graph", headers=hdr_a)
    assert graph_resp.status_code == 200
    gbody = graph_resp.json()
    assert gbody["opaque_app_notice"] == OPAQUE_APP_DISCLAIMER
    assert any(
        n["stable_key"] == "application_asset:erp-portal" and n["attrs"]["opaque"] is True
        for n in gbody["nodes"]
    )
    assert len(gbody["edges"]) >= 4

    threats_resp = ca.get(f"/api/v1/estate/projects/{estate_id}/threats", headers=hdr_a)
    assert threats_resp.status_code == 200
    tbody = threats_resp.json()
    assert tbody["opaque_app_notice"] == OPAQUE_APP_DISCLAIMER
    assert tbody["items"]
    assert tbody["items"][0]["primary_output_kind"] == "attack_path"
    assert tbody["items"][0]["path_keys"] == top["path_keys"]

    # Tenant B is isolated by PostgreSQL RLS across all new endpoints
    assert cb.get(f"/api/v1/estate/projects/{estate_id}/paths", headers=hdr_b).status_code == 404
    assert cb.get(f"/api/v1/estate/projects/{estate_id}/graph", headers=hdr_b).status_code == 404
    assert cb.get(f"/api/v1/estate/projects/{estate_id}/threats", headers=hdr_b).status_code == 404
