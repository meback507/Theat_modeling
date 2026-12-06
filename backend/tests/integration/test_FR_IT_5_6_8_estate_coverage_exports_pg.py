"""PostgreSQL integration tests for Step 41 estate ATT&CK coverage map & exports.

Requirements: FR-IT-5, FR-IT-6, FR-IT-8.
"""

from __future__ import annotations

import csv
import hashlib
import io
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


def _build_client(
    *,
    pg_url: str,
    artifact_dir: Path,
    estate_enabled: bool,
    email: str,
    password: str,
) -> tuple[TestClient, str]:
    base = load_settings()
    settings = base.model_copy(
        update={
            "database_url": pg_url,
            "artifact_uri": artifact_dir.as_uri(),
            "features": FeatureFlags(estate=estate_enabled),
            "auth": AuthSettings(cookie_secure=False, session_ttl_seconds=3600),
        }
    )
    app = create_app(settings)
    client = TestClient(app)
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    csrf = resp.cookies.get("tmp_csrf")
    assert csrf
    return client, csrf


def test_fr_it_5_6_8_coverage_map_exports_feature_flag_and_rls_pg(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    pg_url = str(migrated_engine.url.render_as_string(hide_password=False))
    sf = create_session_factory(migrated_engine)
    pw = "Step41Pass123!"
    for tid, email in (
        (tenant.tenant_a, "step41-a@example.com"),
        (tenant.tenant_b, "step41-b@example.com"),
    ):
        with tenant_session(sf, tid) as s:
            s.add(
                UserORM(
                    id=uuid.uuid4(),
                    tenant_id=tid,
                    email=email,
                    name="Estate Lead",
                    role=Role.SECURITY_LEAD,
                    password_hash=hash_password(pw),
                )
            )
            s.commit()

    c_off, csrf_off = _build_client(
        pg_url=pg_url,
        artifact_dir=tmp_path / "artifacts-off",
        estate_enabled=False,
        email="step41-a@example.com",
        password=pw,
    )
    c1, csrf1 = _build_client(
        pg_url=pg_url,
        artifact_dir=tmp_path / "artifacts-on",
        estate_enabled=True,
        email="step41-a@example.com",
        password=pw,
    )
    c2, csrf2 = _build_client(
        pg_url=pg_url,
        artifact_dir=tmp_path / "artifacts-on",
        estate_enabled=True,
        email="step41-b@example.com",
        password=pw,
    )

    proj_resp = c1.post(
        "/api/v1/estate/projects",
        headers={"X-CSRF-Token": csrf1},
        json={
            "name": "Step 41 Enterprise Estate",
            "scope": {
                "sites": ["dc-east"],
                "networks": ["10.50.0.0/16"],
                "accounts": ["prod-cloud"],
                "environment_type": "hybrid",
                "crown_jewels": [
                    {
                        "asset_key": "server:core-ledger",
                        "name": "Core Ledger DB",
                        "data_classes": ["pci", "pii"],
                        "criticality": "critical",
                    }
                ],
                "opaque_application_assets": ["application_asset:portal-web"],
            },
        },
    )
    assert proj_resp.status_code == 201, proj_resp.text
    project_id = proj_resp.json()["id"]

    # Register multi-source inputs yielding attack paths, verified controls, gaps, and unknowns
    fw_csv = (
        b"src_zone,dst_zone,protocol,port,action\n"
        b"firewall:inet-fw,server:bastion,tcp,22,allow\n"
        b"firewall:inet-fw,application_asset:portal-web,tcp,443,allow\n"
    )
    r1 = c1.post(
        f"/api/v1/estate/projects/{project_id}/sources",
        headers={"X-CSRF-Token": csrf1},
        data={"source_kind": "firewall", "origin": "design"},
        files={"file": ("edge-fw.csv", fw_csv, "text/csv")},
    )
    assert r1.status_code == 201, r1.text

    ad_json = json.dumps(
        {
            "idp": {"id": "entra-main", "name": "Entra ID"},
            "accounts": [
                {"id": "tier0-admin", "name": "Tier0 Admin", "tier": "tier0", "mfa": False},
                {"id": "svc-deploy", "name": "Deploy Svc", "tier": "tier1"},
            ],
            "trusts": [
                {
                    "src": "server:bastion",
                    "dst": "privileged_account:tier0-admin",
                    "edge_type": "admin_access",
                    "protocol": "kerberos",
                },
                {
                    "src": "privileged_account:tier0-admin",
                    "dst": "server:core-ledger",
                    "edge_type": "reachability",
                    "protocol": "tcp",
                    "port": 5432,
                },
            ],
        }
    ).encode("utf-8")
    r2 = c1.post(
        f"/api/v1/estate/projects/{project_id}/sources",
        headers={"X-CSRF-Token": csrf1},
        data={"source_kind": "ad_entra", "origin": "observed"},
        files={"file": ("ad-entra.json", ad_json, "application/json")},
    )
    assert r2.status_code == 201, r2.text

    cmdb_csv = (
        b"asset_id,asset_type,name,criticality,crown_jewel,data_classes,subnet\n"
        b"core-ledger,server,Core Ledger DB,critical,true,pci|pii,subnet:db-tier\n"
        b"portal-web,application_asset,Customer Portal,high,false,pii,subnet:app-tier\n"
    )
    r3 = c1.post(
        f"/api/v1/estate/projects/{project_id}/sources",
        headers={"X-CSRF-Token": csrf1},
        data={"source_kind": "cmdb", "origin": "observed"},
        files={"file": ("cmdb.csv", cmdb_csv, "text/csv")},
    )
    assert r3.status_code == 201, r3.text

    run_resp = c1.post(
        f"/api/v1/estate/projects/{project_id}/runs",
        headers={"X-CSRF-Token": csrf1},
        json={"label": "step41-run"},
    )
    assert run_resp.status_code == 201, run_resp.text

    # Feature flag disabled -> 404 across all Step 41 endpoints
    assert c_off.get(f"/api/v1/estate/projects/{project_id}/coverage-map").status_code == 404
    assert (
        c_off.post(
            f"/api/v1/estate/projects/{project_id}/exports",
            headers={"X-CSRF-Token": csrf_off},
            json={"format": "json"},
        ).status_code
        == 404
    )

    # Coverage map endpoint returns categorized ATT&CK vs control gaps + unknowns
    cov_resp = c1.get(f"/api/v1/estate/projects/{project_id}/coverage-map")
    assert cov_resp.status_code == 200, cov_resp.text
    cov_data = cov_resp.json()
    assert cov_data["opaque_app_notice"] == OPAQUE_APP_DISCLAIMER
    assert cov_data["total_techniques"] > 0
    assert (
        cov_data["covered_count"]
        + cov_data["partial_count"]
        + cov_data["gap_count"]
        + cov_data["unknown_count"]
    ) == cov_data["total_techniques"]
    assert cov_data["gap_count"] + cov_data["partial_count"] >= 1
    assert any(
        item["technique_id"] == "T1078.002"
        and item["status"] in {"gap", "partial"}
        and any("authn.mfa_enforced" in g for g in item["controls_gaps"])
        for item in cov_data["items"]
    )

    # Cross-tenant isolation on coverage-map and exports
    assert c2.get(f"/api/v1/estate/projects/{project_id}/coverage-map").status_code == 404
    assert (
        c2.post(
            f"/api/v1/estate/projects/{project_id}/exports",
            headers={"X-CSRF-Token": csrf2},
            json={"format": "md"},
        ).status_code
        == 404
    )

    # Exports in MD, JSON, and CSV all include opaque disclaimer and rank paths first
    for fmt in ("md", "json", "csv"):
        exp_resp = c1.post(
            f"/api/v1/estate/projects/{project_id}/exports",
            headers={"X-CSRF-Token": csrf1},
            json={"format": fmt},
        )
        assert exp_resp.status_code == 201, exp_resp.text
        exp_body = exp_resp.json()
        assert exp_body["format"] == fmt
        assert exp_body["opaque_app_notice"] == OPAQUE_APP_DISCLAIMER
        assert OPAQUE_APP_DISCLAIMER in exp_body["content"]

        dl_resp = c1.get(exp_body["download_url"])
        assert dl_resp.status_code == 200, dl_resp.text
        assert hashlib.sha256(dl_resp.content).hexdigest() == exp_body["sha256"]
        assert dl_resp.text == exp_body["content"]

        # Cross-tenant download denied with 404
        assert c2.get(exp_body["download_url"]).status_code == 404

        if fmt == "json":
            parsed = json.loads(exp_body["content"])
            assert parsed["primary_output_kind"] == "attack_path"
            assert parsed["ranked_attack_paths"][0]["rank"] == 1
        elif fmt == "md":
            assert exp_body["content"].index("Ranked Attack Paths") < exp_body["content"].index(
                "ATT&CK Control Coverage"
            )
        elif fmt == "csv":
            csv_rows = list(csv.DictReader(io.StringIO(exp_body["content"])))
            assert len(csv_rows) >= 1
            assert csv_rows[0]["rank"] == "1"
