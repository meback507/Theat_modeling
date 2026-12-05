"""Step 38 TDD PG integration tests: /api/v1/estate feature gating, scope validation, catalog & RLS.

Requirements: FR-IT-1, FR-IT-3, FR-IT-6, FR-IT-7, FR-A-6, NFR-14.
"""

from __future__ import annotations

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
from tmp.core.model.orm import AuditLogORM, UserORM
from tmp.estate.catalog import OPAQUE_APP_DISCLAIMER


def _build_app(
    *,
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
    estate_enabled: bool,
) -> object:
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
    sf = create_session_factory(migrated_engine)
    for tid, email in (
        (tenant.tenant_a, "estate-a@example.com"),
        (tenant.tenant_b, "estate-b@example.com"),
    ):
        with tenant_session(sf, tid) as s:
            s.add(
                UserORM(
                    id=uuid.uuid4(),
                    tenant_id=tid,
                    email=email,
                    name="Estate Lead",
                    role=Role.ADMIN,
                    password_hash=hash_password("EstatePass123!"),
                )
            )
            s.commit()

    return create_app(settings)


def _login(client: TestClient, email: str) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "EstatePass123!"},
    )
    assert resp.status_code == 200, resp.text
    csrf = resp.cookies["tmp_csrf"]
    return {"X-CSRF-Token": csrf}


def test_FR_IT_estate_feature_flag_disabled_returns_404(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """When features.estate=False, all /api/v1/estate endpoints return 404."""
    app = _build_app(
        migrated_engine=migrated_engine,
        tenant=tenant,
        tmp_path=tmp_path,
        estate_enabled=False,
    )
    client = TestClient(app)  # type: ignore[arg-type]
    headers = _login(client, "estate-a@example.com")
    assert client.get("/api/v1/estate/catalog", headers=headers).status_code == 404
    assert client.get("/api/v1/estate/projects", headers=headers).status_code == 404
    assert (
        client.post(
            "/api/v1/estate/projects",
            headers=headers,
            json={
                "name": "hq-network",
                "scope": {
                    "sites": ["hq"],
                    "environment_type": "on_prem",
                    "crown_jewels": [{"asset_key": "server:dc-01", "name": "DC-01"}],
                },
            },
        ).status_code
        == 404
    )


def test_FR_IT_1_3_6_7_estate_project_lifecycle_catalog_and_rls_isolation(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-IT-1/3/6/7: Estate projects with PG RLS isolation, catalog & opaque-app notice."""
    app = _build_app(
        migrated_engine=migrated_engine,
        tenant=tenant,
        tmp_path=tmp_path,
        estate_enabled=True,
    )
    client = TestClient(app)  # type: ignore[arg-type]
    client_b = TestClient(app)  # type: ignore[arg-type]
    headers_a = _login(client, "estate-a@example.com")
    headers_b = _login(client_b, "estate-b@example.com")

    # Catalog exposes IT estate node/edge types, provenance origins & opaque app notice
    cat = client.get("/api/v1/estate/catalog", headers=headers_a)
    assert cat.status_code == 200
    cat_body = cat.json()
    assert "server" in cat_body["node_types"]
    assert "application_asset" in cat_body["node_types"]
    assert cat_body["edge_types"] == [
        "reachability",
        "permission_trust",
        "admin_access",
        "data_flow",
    ]
    assert cat_body["provenance_origins"] == ["design", "observed"]
    assert cat_body["opaque_app_notice"] == OPAQUE_APP_DISCLAIMER

    # Create a regular application project -> must NOT appear under /estate/projects
    app_proj = client.post(
        "/api/v1/projects",
        headers=headers_a,
        json={
            "kind": "application",
            "name": "billing-api",
            "approach": "code",
            "scope": {"repo_url": "https://git.example/billing"},
        },
    )
    assert app_proj.status_code == 201
    app_proj_id = app_proj.json()["id"]

    # Missing crown jewels must return 422
    bad = client.post(
        "/api/v1/estate/projects",
        headers=headers_a,
        json={
            "name": "bad-estate",
            "scope": {
                "sites": ["hq"],
                "networks": [],
                "accounts": [],
                "environment_type": "hybrid",
                "crown_jewels": [],
            },
        },
    )
    assert bad.status_code == 422

    # Create valid IT estate project
    created = client.post(
        "/api/v1/estate/projects",
        headers=headers_a,
        json={
            "name": "hq-network",
            "purpose": "Corporate IT and cloud backbone",
            "scope": {
                "sites": ["hq-campus"],
                "networks": ["10.0.0.0/16"],
                "accounts": ["aws:123456789012"],
                "environment_type": "hybrid",
                "crown_jewels": [
                    {
                        "asset_key": "server:backup-vault",
                        "name": "Immutable Backup Server",
                        "criticality": "critical",
                        "data_classes": ["financial", "pii"],
                    }
                ],
                "data_classes": ["financial", "pii"],
            },
        },
    )
    assert created.status_code == 201
    body = created.json()
    assert body["kind"] == "estate"
    assert body["name"] == "hq-network"
    assert body["estate_scope"]["environment_type"] == "hybrid"
    assert body["opaque_app_notice"] == OPAQUE_APP_DISCLAIMER
    estate_id = body["id"]

    # /api/v1/estate/projects filters strictly kind='estate' and obeys PG RLS
    listed_a = client.get("/api/v1/estate/projects", headers=headers_a)
    assert listed_a.status_code == 200
    ids_a = [item["id"] for item in listed_a.json()["items"]]
    assert ids_a == [estate_id]
    assert app_proj_id not in ids_a

    # Single estate project GET returns exact record
    fetched = client.get(f"/api/v1/estate/projects/{estate_id}", headers=headers_a)
    assert fetched.status_code == 200
    assert fetched.json()["id"] == estate_id

    # Tenant B cannot see Tenant A estate project (RLS)
    listed_b = client_b.get("/api/v1/estate/projects", headers=headers_b)
    assert listed_b.status_code == 200
    assert listed_b.json()["items"] == []
    assert (
        client_b.get(f"/api/v1/estate/projects/{estate_id}", headers=headers_b).status_code == 404
    )

    # Application project ID queried via /estate/projects/{id} returns 404
    assert (
        client.get(f"/api/v1/estate/projects/{app_proj_id}", headers=headers_a).status_code == 404
    )

    # Audit log records estate.project.created
    sf = create_session_factory(migrated_engine)
    with tenant_session(sf, tenant.tenant_a) as s:
        actions = list(s.scalars(select(AuditLogORM.action)).all())
        assert "estate.project.created" in actions
