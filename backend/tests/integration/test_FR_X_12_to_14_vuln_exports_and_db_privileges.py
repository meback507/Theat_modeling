"""Step 30 PostgreSQL integration tests: VEX/report exports & DB privilege isolation.

Requirements: FR-X-12, FR-X-13, FR-X-14, FR-A-6.
"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from psycopg.errors import InsufficientPrivilege
from sqlalchemy import Engine, make_url, select, text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.orm import sessionmaker
from tests.integration.conftest import TenantPair
from tests.unit.test_FR_X_1_to_3_I_4_vuln_importers import (
    _sarif_semgrep_bytes,
    _trivy_json_bytes,
)

from tmp.api.app import create_app
from tmp.core.common.config import (
    AppSettings,
    AuthSettings,
    FeatureFlags,
    RateLimitSettings,
    load_settings,
)
from tmp.core.common.db import create_db_engine, create_session_factory, tenant_session
from tmp.core.common.storage import FilesystemArtifactStore
from tmp.core.model.auth import hash_password
from tmp.core.model.enums import (
    FactStatus,
    Layer,
    Role,
    RunStatus,
    SourceType,
    ThreatState,
    VerificationState,
)
from tmp.core.model.orm import FactORM, NodeORM, ThreatORM
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.repos_model import ModelVersionRepository
from tmp.core.model.repos_project import ProjectRepository, RunRepository
from tmp.core.model.repos_threat import ThreatRepository
from tmp.core.model.repositories import UserRepository
from tmp.vuln.exports import validate_cyclonedx_vex_document, validate_openvex_document
from tmp.vuln.service import VulnService

CANONICAL_READONLY_TABLES = (
    "tenants",
    "projects",
    "model_versions",
    "nodes",
    "edges",
    "facts",
    "evidence",
    "threats",
    "threat_targets",
    "controls_applied",
)
VULN_RW_TABLES = (
    "vuln_snapshots",
    "vuln_imports",
    "vuln_findings",
    "vuln_groups",
    "vuln_assessments",
    "vuln_decisions",
    "vuln_control_effectiveness",
    "vuln_exploit_intel",
)


def _settings_for(postgres_url: str, tmp_path: Path) -> AppSettings:
    base = load_settings()
    return base.model_copy(
        update={
            "environment": "test",
            "database_url": postgres_url,
            "artifact_uri": (tmp_path / "artifacts").as_uri(),
            "features": FeatureFlags(vuln_context=True),
            "auth": AuthSettings(
                cookie_secure=False,
                secret_key="step30-test-key",  # noqa: S106
            ),
            "rate_limits": RateLimitSettings(
                login_max_attempts=100, login_window_seconds=60, upload_max_requests=100
            ),
        }
    )


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    res = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    return {"X-CSRF-Token": res.cookies["tmp_csrf"]}


def test_FR_X_12_to_14_vuln_exports_and_postgresql_privilege_isolation(
    postgres_url: str,
    migrated_engine_with_vuln: Engine,
    tenant_with_vuln: TenantPair,
    tmp_path: Path,
) -> None:
    """Verify all 7 exports + VEX schemas + FR-X-14 under read-only-model PostgreSQL role."""
    factory = create_session_factory(migrated_engine_with_vuln)
    with tenant_session(factory, tenant_with_vuln.tenant_a) as sess:
        urepo = UserRepository(sess)
        lead = urepo.create_user(
            email="lead30@v.test",
            name="Lead",
            password_hash=hash_password("Lead30!123"),
            role=Role.SECURITY_LEAD,
        )
        proj = ProjectRepository(sess).create_project(
            kind="application",
            name="billing-platform",
            created_by=lead.id,
        )
        run = RunRepository(sess).create_run(
            project_id=proj.id,
            approach="code",
            status=RunStatus.COMPLETED,
            config={},
            created_by=lead.id,
        )
        mrepo = ModelVersionRepository(sess)
        ver = mrepo.create_version(project_id=proj.id, run_id=run.id, label="v1")
        n_orders = mrepo.create_node(
            version_id=ver.id,
            stable_key="component:orders-service",
            type="component",
            name="Orders Service",
            content_hash="h-orders-30",
            layer=Layer.DESIGN_CODE,
            attrs={"files": ["src/orders/OrderRepo.java", "pom.xml"]},
        )
        fact_log4j = mrepo.create_fact(
            version_id=ver.id,
            subject_kind="node",
            subject_id=n_orders.id,
            key="runtime.packages",
            value=["log4j-core@2.14.1"],
            source_type=SourceType.DETERMINISTIC,
            confidence=0.95,
            status=FactStatus.CONFIRMED,
            evidence=[EvidenceInput(kind="file", ref="pom.xml", range={"start_line": 12})],
        )
        ThreatRepository(sess).create_threat(
            project_id=proj.id,
            version_id=ver.id,
            threat_key="component:orders-service|CWE-89|network",
            title="SQL injection in OrderRepo",
            scenario="Concatenated SQL query",
            layer=Layer.DESIGN_CODE,
            state=ThreatState.PROPOSED,
            verification=VerificationState.VERIFIED,
            confidence=0.9,
            weakness_class="CWE-89",
            evidence=[
                EvidenceInput(
                    kind="file", ref="src/orders/OrderRepo.java", range={"start_line": 88}
                )
            ],
            target_links=[("node", n_orders.id)],
        )
        # Modeled threat with no matching scanner finding -> reported in feedback export
        ThreatRepository(sess).create_threat(
            project_id=proj.id,
            version_id=ver.id,
            threat_key="component:orders-service|CWE-287|network",
            title="Missing step-up auth on refund",
            scenario="No MFA check on admin route",
            layer=Layer.IDENTITY_ACCESS,
            state=ThreatState.ACCEPTED,
            verification=VerificationState.PLAUSIBLE,
            confidence=0.8,
            weakness_class="CWE-287",
            evidence=[EvidenceInput(kind="file", ref="src/orders/OrderRepo.java")],
            target_links=[("node", n_orders.id)],
        )
        sess.commit()
        proj_id = proj.id
        ver_id = ver.id
        lead_id = lead.id
        fact_log4j_id = fact_log4j.id
        orig_node_count = len(sess.scalars(select(NodeORM)).all())
        orig_fact_count = len(sess.scalars(select(FactORM)).all())
        orig_threat_count = len(sess.scalars(select(ThreatORM)).all())

    with tenant_session(factory, tenant_with_vuln.tenant_b) as sess_b:
        UserRepository(sess_b).create_user(
            email="leadb30@v.test",
            name="Lead B",
            password_hash=hash_password("LeadB30!12"),
            role=Role.SECURITY_LEAD,
        )
        sess_b.commit()

    # Create a dedicated DB role having SELECT ONLY on core model tables + RW on vuln_* tables
    with migrated_engine_with_vuln.connect() as conn:
        conn.execute(
            text(
                """
                DO $$
                BEGIN
                    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tmp_vuln_isolated') THEN
                        CREATE ROLE tmp_vuln_isolated LOGIN PASSWORD 'vuln_iso_pass'
                        NOSUPERUSER NOCREATEDB NOCREATEROLE;
                    END IF;
                END
                $$;
                """
            )
        )
        conn.execute(text("GRANT USAGE ON SCHEMA public TO tmp_vuln_isolated"))
        for tbl in CANONICAL_READONLY_TABLES:
            conn.execute(text(f"GRANT SELECT ON TABLE {tbl} TO tmp_vuln_isolated"))
        for tbl in VULN_RW_TABLES:
            conn.execute(
                text(f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {tbl} TO tmp_vuln_isolated")
            )
        conn.commit()

    iso_url = make_url(postgres_url).set(
        username="tmp_vuln_isolated",
        password="vuln_iso_pass",  # noqa: S106
    )
    iso_engine = create_db_engine(iso_url.render_as_string(hide_password=False))
    iso_factory = sessionmaker(bind=iso_engine, autoflush=False, expire_on_commit=False)

    cfg = _settings_for(postgres_url, tmp_path)
    iso_service = VulnService(
        session_factory=iso_factory,
        artifact_store=FilesystemArtifactStore(artifact_uri=(tmp_path / "iso_artifacts").as_uri()),
        settings=cfg,
        rls_role=None,
    )

    try:
        # 1. Execute full Vuln Context lifecycle strictly under restricted DB role (FR-X-14)
        snap = iso_service.freeze_snapshot(
            tenant_id=tenant_with_vuln.tenant_a,
            source="platform_model",
            project_id=proj_id,
            model_version_id=ver_id,
        )
        iso_service.upload_exploit_intel(
            tenant_id=tenant_with_vuln.tenant_a,
            kind="kev",
            content=json.dumps({"vulnerabilities": [{"cveID": "CVE-2021-44228"}]}).encode("utf-8"),
            filename="kev.json",
        )
        iso_service.import_findings(
            tenant_id=tenant_with_vuln.tenant_a,
            snapshot_id=snap.id,
            files=[
                ("semgrep.sarif", _sarif_semgrep_bytes()),
                ("trivy.json", _trivy_json_bytes()),
            ],
            imported_by=lead_id,
        )
        iso_service.put_snapshot_controls(
            tenant_id=tenant_with_vuln.tenant_a,
            snapshot_id=snap.id,
            controls=[
                {
                    "control_key": "C-LOG4J-CONFIG",
                    "attack_class": "*",
                    "effectiveness": "blocks",
                    "verified": True,
                    "evidence": {"fact_id": str(fact_log4j_id), "ref": "pom.xml:12"},
                }
            ],
        )
        assessed = iso_service.assess_snapshot(
            tenant_id=tenant_with_vuln.tenant_a,
            snapshot_id=snap.id,
            use_llm_explanation=False,
        )
        assert assessed.total >= 2
        all_groups = iso_service.list_groups(
            tenant_id=tenant_with_vuln.tenant_a, snapshot_id=snap.id
        )
        log4j_grp = next(g for g in all_groups.items if "log4j" in g.root_cause_key)
        log4j_assess = next(a for a in assessed.items if a.group_id == log4j_grp.id)

        tomorrow = dt.date.today() + dt.timedelta(days=30)
        prop = iso_service.create_decision(
            tenant_id=tenant_with_vuln.tenant_a,
            assessment_id=log4j_assess.id,
            action="downgrade_proposed",
            target_tier="deprioritized",
            reason="Verified JVM mitigation blocks Log4j lookup",
            evidence_ids=[str(fact_log4j_id)],
            expires_at=tomorrow,
            actor_id=lead_id,
        )
        iso_service.sign_off_decision(
            tenant_id=tenant_with_vuln.tenant_a,
            decision_id=prop.id,
            approve=True,
            note="Verified mitigation",
            actor_id=lead_id,
            actor_role=Role.SECURITY_LEAD,
        )

        # Direct write to canonical table by tmp_vuln_isolated MUST fail with InsufficientPrivilege
        with pytest.raises(ProgrammingError) as exc_info:
            with tenant_session(iso_factory, tenant_with_vuln.tenant_a) as ro_sess:
                ro_sess.execute(
                    text("UPDATE nodes SET name = 'Tampered' WHERE version_id = :vid"),
                    {"vid": ver_id},
                )
                ro_sess.commit()
        assert isinstance(exc_info.value.orig, InsufficientPrivilege)
    finally:
        iso_engine.dispose()

    # Canonical tables are untouched
    with tenant_session(factory, tenant_with_vuln.tenant_a) as sess:
        assert len(sess.scalars(select(NodeORM)).all()) == orig_node_count
        assert len(sess.scalars(select(FactORM)).all()) == orig_fact_count
        assert len(sess.scalars(select(ThreatORM)).all()) == orig_threat_count

    # 2. HTTP API POST /api/v1/vuln/exports across all 7 formats + RLS isolation
    app = create_app(cfg)
    with TestClient(app) as client_a, TestClient(app) as client_b:
        hdrs_a = _login(client_a, "lead30@v.test", "Lead30!123")
        hdrs_b = _login(client_b, "leadb30@v.test", "LeadB30!12")

        for fmt in ("csv", "json", "sarif", "vex_openvex", "vex_cyclonedx", "report", "feedback"):
            res = client_a.post(
                "/api/v1/vuln/exports",
                headers=hdrs_a,
                json={"format": fmt, "snapshot_id": str(snap.id)},
            )
            assert res.status_code == 200, f"{fmt}: {res.text}"
            assert "attachment;" in res.headers["content-disposition"]
            assert res.headers.get("x-content-sha256")
            if fmt == "vex_openvex":
                doc = res.json()
                validate_openvex_document(doc)
                assert any(s["status"] == "not_affected" for s in doc["statements"])
            elif fmt == "vex_cyclonedx":
                doc = res.json()
                validate_cyclonedx_vex_document(doc)
                assert any(v["analysis"]["state"] == "not_affected" for v in doc["vulnerabilities"])
            elif fmt == "sarif":
                sdoc = res.json()
                assert sdoc["runs"][0]["results"][0]["properties"]["tmp"]["tier"] in {
                    "act_now",
                    "fix_soon",
                    "track",
                    "deprioritized",
                }
            elif fmt == "feedback":
                fdoc = res.json()
                uncovered = [t["threat_key"] for t in fdoc["threats_with_no_scanner_coverage"]]
                assert "component:orders-service|CWE-287|network" in uncovered
                assert "component:orders-service|CWE-89|network" not in uncovered
                assert len(fdoc["confirmed_exploits"]) >= 1
            elif fmt == "report":
                assert "Management Report" in res.text
            elif fmt == "csv":
                assert "original_severity" in res.text

        # Tenant B cannot export Tenant A's snapshot
        assert (
            client_b.post(
                "/api/v1/vuln/exports",
                headers=hdrs_b,
                json={"format": "json", "snapshot_id": str(snap.id)},
            ).status_code
            == 404
        )
