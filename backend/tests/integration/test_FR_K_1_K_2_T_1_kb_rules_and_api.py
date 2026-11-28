"""Step 15 integration tests: DB KB seed import, rule engine, runs.config hash, KB/rules API.

Requirements: FR-K-1, FR-K-2, FR-K-4, FR-T-1.
"""

from __future__ import annotations

import os
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from tests.integration.conftest import TenantPair

from tmp.api.app import create_app
from tmp.core.common.config import (
    AppSettings,
    AuthSettings,
    RateLimitSettings,
    load_settings,
)
from tmp.core.common.db import create_session_factory, system_session, tenant_session
from tmp.core.kb.importer import import_builtin_kb
from tmp.core.kb.orm import KBItemORM, KBMappingORM, KBSourceORM, RulePackORM
from tmp.core.model.auth import hash_password
from tmp.core.model.enums import FactStatus, Layer, Role, SourceType
from tmp.core.model.orm import RunORM
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.repositories import UserRepository
from tmp.core.model.service import ModelService
from tmp.engine.candidates import generate_candidates_for_run

REPO_ROOT = Path(__file__).resolve().parents[3]


def _test_settings(postgres_url: str, tmp_dir: Path) -> AppSettings:
    base = load_settings()
    return base.model_copy(
        update={
            "environment": "test",
            "database_url": postgres_url,
            "artifact_uri": (tmp_dir / "artifacts").as_uri(),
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


def test_FR_K_1_K_2_T_1_kb_import_rule_pack_hash_and_api_endpoints(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-K-1..4, FR-T-1: Seed KB + rules, run DB candidate gen + GRAPH CTEs, verify runs.config."""
    factory = create_session_factory(migrated_engine)
    db_url = migrated_engine.url.render_as_string(hide_password=False)
    settings = _test_settings(db_url, tmp_path)

    with system_session(factory) as sys_sess:
        # Global Knowledge Base catalog import requires privileged catalog maintenance session
        first_summary = import_builtin_kb(session=sys_sess, kb_dir=REPO_ROOT / "backend" / "kb")
        second_summary = import_builtin_kb(session=sys_sess, kb_dir=REPO_ROOT / "backend" / "kb")
        assert first_summary.sources_upserted >= 14
        assert second_summary.sources_upserted == first_summary.sources_upserted
        assert sys_sess.scalars(select(KBSourceORM)).all()
        assert sys_sess.scalars(select(KBItemORM)).all()
        assert sys_sess.scalars(select(KBMappingORM)).all()
        sys_sess.commit()

    with tenant_session(factory, tenant.tenant_a) as session:
        UserRepository(session).create_user(
            email="kb-analyst@alpha.example",
            name="KB Analyst",
            password_hash=hash_password("pw-kb-1234"),
            role=Role.ANALYST,
        )
        session.commit()

    app = create_app(settings)
    client = TestClient(app)
    csrf = client.post(
        "/api/v1/auth/login",
        json={"email": "kb-analyst@alpha.example", "password": "pw-kb-1234"},
    ).cookies["tmp_csrf"]

    # Create project + model version + run with GraphQuery path (internet -> ep -> db)
    proj_id = client.post(
        "/api/v1/projects",
        headers={"X-CSRF-Token": csrf},
        json={"kind": "application", "name": "kb-rule-svc", "approach": "code"},
    ).json()["id"]

    with tenant_session(factory, tenant.tenant_a) as session:
        from uuid import UUID

        from tmp.core.model.repos_project import RunRepository

        pid = UUID(proj_id)
        run = RunRepository(session).create_run(project_id=pid, approach="code", config={})
        svc = ModelService(session)
        version = svc.create_version(project_id=pid, run_id=run.id, label="pre-rule-test")
        run.result_version_id = version.id

        internet = svc.upsert_node(
            version_id=version.id,
            node_type="trust_boundary",
            identity="internet",
            name="Internet",
            layer=Layer.DEPLOYMENT_ENV,
            evidence=[EvidenceInput(kind="file", ref="deploy/ingress.yaml")],
        )
        app_zone = svc.upsert_node(
            version_id=version.id,
            node_type="trust_boundary",
            identity="app-zone",
            name="Application Zone",
            layer=Layer.DEPLOYMENT_ENV,
            evidence=[EvidenceInput(kind="file", ref="app/main.py")],
        )
        ep = svc.upsert_node(
            version_id=version.id,
            node_type="app.http_endpoint",
            identity="GET /orders/{order_id}",
            name="GET /orders/{order_id}",
            parent_node_id=app_zone.id,
            layer=Layer.APIS_INTEGRATIONS,
            evidence=[EvidenceInput(kind="file", ref="app/main.py", range={"start_line": 10})],
        )
        ds = svc.upsert_node(
            version_id=version.id,
            node_type="datastore",
            identity="orders_db",
            name="orders_db",
            parent_node_id=app_zone.id,
            layer=Layer.DATA,
            evidence=[EvidenceInput(kind="file", ref="models/order.py")],
        )
        svc.upsert_edge(
            version_id=version.id,
            edge_type="data_flow",
            src_node_id=internet.id,
            dst_node_id=ep.id,
            evidence=[EvidenceInput(kind="file", ref="app/main.py")],
        )
        flow_db = svc.upsert_edge(
            version_id=version.id,
            edge_type="data_flow",
            src_node_id=ep.id,
            dst_node_id=ds.id,
            evidence=[EvidenceInput(kind="file", ref="app/main.py")],
        )

        # Facts to trigger API-BOLA-001 (unknown authz), STR-S-001 (unknown authn), GRAPH-001
        svc.upsert_fact(
            version_id=version.id,
            subject_kind="node",
            subject_id=ep.id,
            key="deploy.exposure",
            value="internet",
            source_type=SourceType.DETERMINISTIC,
            confidence=0.9,
            status=FactStatus.CONFIRMED,
            evidence=[EvidenceInput(kind="file", ref="deploy/ingress.yaml")],
        )
        svc.upsert_fact(
            version_id=version.id,
            subject_kind="node",
            subject_id=ep.id,
            key="input.object_id_param",
            value=True,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.85,
            status=FactStatus.CONFIRMED,
            evidence=[EvidenceInput(kind="file", ref="app/main.py")],
        )
        svc.upsert_fact(
            version_id=version.id,
            subject_kind="node",
            subject_id=ep.id,
            key="authn.required",
            value={"unknown": True},
            source_type=SourceType.DETERMINISTIC,
            confidence=0.35,
            status=FactStatus.UNKNOWN,
            evidence=[],
            searched=["Depends(...)"],
        )
        svc.upsert_fact(
            version_id=version.id,
            subject_kind="node",
            subject_id=ds.id,
            key="data.classes",
            value=["pii"],
            source_type=SourceType.DETERMINISTIC,
            confidence=0.95,
            status=FactStatus.CONFIRMED,
            evidence=[EvidenceInput(kind="file", ref="models/order.py")],
        )
        svc.upsert_fact(
            version_id=version.id,
            subject_kind="edge",
            subject_id=flow_db.id,
            key="transport.encrypted",
            value={"unknown": True},
            source_type=SourceType.DETERMINISTIC,
            confidence=0.5,
            status=FactStatus.UNKNOWN,
            evidence=[],
            searched=["tls_config"],
        )

        gen_res = generate_candidates_for_run(
            session=session,
            run_id=run.id,
            version_id=version.id,
            rules_dir=REPO_ROOT / "backend" / "rules",
        )
        assert gen_res.candidates
        emitted_rule_ids = {c.rule_id for c in gen_res.candidates}
        assert "API-BOLA-001" in emitted_rule_ids
        assert "STR-S-001" in emitted_rule_ids
        assert "GRAPH-001" in emitted_rule_ids
        assert all(c.tags and c.mitigation_refs for c in gen_res.candidates)
        session.commit()

        run_row = session.scalar(select(RunORM).where(RunORM.id == run.id))
        assert run_row is not None
        assert run_row.config.get("rule_pack_hash") == gen_res.manifest.combined_hash
        assert run_row.config.get("rule_packs")
        assert session.scalars(select(RulePackORM)).all()

    # Check Section 8 KB & rule pack API endpoints + OpenAPI
    sources_resp = client.get("/api/v1/kb/sources")
    assert sources_resp.status_code == 200
    assert any(s["id"] == "mitigations" for s in sources_resp.json()["items"])

    items_resp = client.get("/api/v1/kb/items", params={"source": "mitigations", "q": "AUTHZ"})
    assert items_resp.status_code == 200
    assert any(it["code"] == "MIT-AUTHZ-OBJ" for it in items_resp.json()["items"])

    packs_resp = client.get("/api/v1/rules/packs")
    assert packs_resp.status_code == 200
    assert any(p["id"] == "owasp_api" for p in packs_resp.json()["items"])

    openapi = client.get("/openapi.json").json()
    for path in ("/api/v1/kb/sources", "/api/v1/kb/items", "/api/v1/rules/packs"):
        assert path in openapi["paths"]

    anon = TestClient(app)
    assert anon.get("/api/v1/kb/sources").status_code == 401
