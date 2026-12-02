"""Step 28 PostgreSQL integration tests: immutable snapshots, mapping, manual remap & RLS.

Requirements: FR-X-4, FR-X-5, FR-X-6, FR-X-7, FR-A-6.
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from tests.integration.conftest import TenantPair
from tests.unit.test_FR_X_1_to_3_I_4_vuln_importers import (
    _sarif_semgrep_bytes,
    _trivy_json_bytes,
    _zap_json_bytes,
)

from tmp.api.app import create_app
from tmp.core.common.config import (
    AppSettings,
    AuthSettings,
    FeatureFlags,
    LLMJobClassConfig,
    LLMSettings,
    RateLimitSettings,
    load_settings,
)
from tmp.core.common.db import create_session_factory, tenant_session
from tmp.core.llm.providers import ProviderRequest, ProviderResponse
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
from tmp.core.model.orm import FactORM, NodeORM
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.repos_model import ModelVersionRepository
from tmp.core.model.repos_project import ProjectRepository, RunRepository
from tmp.core.model.repos_threat import ThreatRepository
from tmp.core.model.repositories import UserRepository


class _ScriptedMapProvider:
    def __init__(self, payloads: list[dict[str, Any]]) -> None:
        self._payloads = list(payloads)
        self.calls: list[ProviderRequest] = []

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.calls.append(request)
        payload = (
            self._payloads.pop(0)
            if self._payloads
            else {"node_stable_key": None, "confidence": 0.0, "rationale": "none"}
        )
        return ProviderResponse(content=json.dumps(payload), tokens_in=60, tokens_out=25)


def _settings_for(postgres_url: str, tmp_path: Path) -> AppSettings:
    base = load_settings()
    jc = LLMJobClassConfig(provider="primary", model="eval-model", max_tokens=1000, temperature=0.0)
    return base.model_copy(
        update={
            "environment": "test",
            "database_url": postgres_url,
            "artifact_uri": (tmp_path / "artifacts").as_uri(),
            "features": FeatureFlags(vuln_context=True),
            "llm": LLMSettings(
                redaction_required=True,
                log_mode="metadata_only",
                llm_confidence_cap=0.8,
                providers=[
                    {"name": "primary", "kind": "openai_compatible", "api_base": "http://x"}
                ],
                job_classes={"extraction": jc},
            ),
            "auth": AuthSettings(
                cookie_secure=False,
                secret_key="step28-test-key",  # noqa: S106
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


def test_FR_X_4_to_7_snapshots_immutability_mapping_and_manual_remap_e2e(
    postgres_url: str,
    migrated_engine_with_vuln: Engine,
    tenant_with_vuln: TenantPair,
    tmp_path: Path,
) -> None:
    """Frozen snapshot stays immutable after model edits; mapping & unmapped visibility work."""
    factory = create_session_factory(migrated_engine_with_vuln)
    with tenant_session(factory, tenant_with_vuln.tenant_a) as sess:
        urepo = UserRepository(sess)
        lead = urepo.create_user(
            email="lead28@v.test",
            name="Lead",
            password_hash=hash_password("Pass28!123"),
            role=Role.SECURITY_LEAD,
        )
        urepo.create_user(
            email="viewer28@v.test",
            name="Viewer",
            password_hash=hash_password("View28!123"),
            role=Role.VIEWER,
        )
        proj = ProjectRepository(sess).create_project(
            kind="application",
            name="checkout-app",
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
        ver = mrepo.create_version(project_id=proj.id, run_id=run.id, label="v1-checkout")

        n_zone = mrepo.create_node(
            version_id=ver.id,
            stable_key="trust_boundary:internal-vpc",
            type="trust_boundary",
            name="Internal VPC",
            content_hash="h-vpc",
            layer=Layer.DEPLOYMENT_ENV,
        )
        n_asset = mrepo.create_node(
            version_id=ver.id,
            stable_key="data_asset:customer-orders",
            type="data_asset",
            name="Customer Orders PII",
            content_hash="h-asset",
            layer=Layer.DATA,
        )
        n_orders = mrepo.create_node(
            version_id=ver.id,
            stable_key="component:orders-service",
            type="component",
            name="Orders Service",
            parent_node_id=n_zone.id,
            content_hash="h-orders",
            layer=Layer.DESIGN_CODE,
            attrs={"files": ["src/orders/OrderRepo.java", "pom.xml"]},
        )
        fact_orders = mrepo.create_fact(
            version_id=ver.id,
            subject_kind="node",
            subject_id=n_orders.id,
            key="runtime.packages",
            value=["log4j-core@2.14.1", "jackson-databind@2.13.3"],
            source_type=SourceType.DETERMINISTIC,
            confidence=0.95,
            status=FactStatus.CONFIRMED,
            evidence=[
                EvidenceInput(
                    kind="file", ref="src/orders/OrderRepo.java", range={"start_line": 88}
                ),
                EvidenceInput(kind="file", ref="pom.xml", range={"start_line": 12}),
            ],
        )
        n_search = mrepo.create_node(
            version_id=ver.id,
            stable_key="app.http_endpoint:GET /search",
            type="app.http_endpoint",
            name="GET /search",
            content_hash="h-search",
            layer=Layer.APIS_INTEGRATIONS,
            attrs={"method": "GET", "path": "/search"},
        )
        edge_search_orders = mrepo.create_edge(
            version_id=ver.id,
            stable_key="data_flow:search-to-orders",
            type="data_flow",
            src_node_id=n_search.id,
            dst_node_id=n_orders.id,
            content_hash="h-edge-1",
            attrs={"label": "Search -> Orders"},
        )
        mrepo.create_fact(
            version_id=ver.id,
            subject_kind="edge",
            subject_id=edge_search_orders.id,
            key="protocol",
            value="https",
            source_type=SourceType.DETERMINISTIC,
            confidence=0.95,
            status=FactStatus.CONFIRMED,
            evidence=[EvidenceInput(kind="file", ref="src/search/client.py")],
        )
        n_billing = mrepo.create_node(
            version_id=ver.id,
            stable_key="component:billing-service",
            type="component",
            name="Billing Service",
            content_hash="h-billing",
            layer=Layer.DESIGN_CODE,
            attrs={"packages": ["jackson-databind"]},
        )
        n_s3 = mrepo.create_node(
            version_id=ver.id,
            stable_key="env_item:aws_s3_bucket.uploads",
            type="env_item",
            name="uploads-bucket",
            content_hash="h-s3",
            layer=Layer.DEPLOYMENT_ENV,
            attrs={"resource": "aws_s3_bucket.uploads", "file": "infra/main.tf"},
        )
        ThreatRepository(sess).create_threat(
            project_id=proj.id,
            version_id=ver.id,
            threat_key="component:orders-service|CWE-89|network",
            title="SQL injection in OrderRepo",
            scenario="Concatenated query",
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
            controls=[("C-SQLI-PARAM", "verified", fact_orders.id)],
        )
        _ = n_asset
        sess.commit()
        proj_id = proj.id
        ver_id = ver.id
        orders_id = n_orders.id
        search_id = n_search.id
        billing_id = n_billing.id
        s3_id = n_s3.id

    with tenant_session(factory, tenant_with_vuln.tenant_b) as sess_b:
        UserRepository(sess_b).create_user(
            email="leadb28@v.test",
            name="Lead B",
            password_hash=hash_password("PassB28!123"),
            role=Role.SECURITY_LEAD,
        )
        sess_b.commit()

    cfg = _settings_for(postgres_url, tmp_path)
    app = create_app(cfg)

    with TestClient(app) as client_a, TestClient(app) as client_b, TestClient(app) as client_v:
        hdrs_a = _login(client_a, "lead28@v.test", "Pass28!123")
        hdrs_b = _login(client_b, "leadb28@v.test", "PassB28!123")
        hdrs_v = _login(client_v, "viewer28@v.test", "View28!123")

        # 1. Freeze platform_model snapshot
        r_snap1 = client_a.post(
            "/api/v1/vuln/snapshots",
            headers=hdrs_a,
            json={
                "source": "platform_model",
                "project_id": str(proj_id),
                "model_version_id": str(ver_id),
            },
        )
        assert r_snap1.status_code == 201, r_snap1.text
        snap1 = r_snap1.json()
        snap1_id = snap1["id"]
        orig_hash = snap1["content_hash"]

        # Mutate canonical model tables AFTER freezing snapshot (rename node & delete fact)
        with tenant_session(factory, tenant_with_vuln.tenant_a) as sess:
            row = sess.scalar(select(NodeORM).where(NodeORM.id == orders_id))
            assert row is not None
            row.name = "Renamed Deleted Service"
            for f_row in sess.scalars(select(FactORM).where(FactORM.version_id == ver_id)).all():
                sess.delete(f_row)
            sess.commit()

        # Verify frozen snapshot remains completely untouched
        r_snaps_after = client_a.get("/api/v1/vuln/snapshots")
        assert r_snaps_after.status_code == 200
        fetched_snap1 = next(s for s in r_snaps_after.json()["items"] if s["id"] == snap1_id)
        assert fetched_snap1["content_hash"] == orig_hash
        assert fetched_snap1["node_count"] == 6

        # 2. Import OTM snapshot and none snapshot
        otm_yaml = (
            b"otmVersion: '0.2.0'\nproject:\n  id: ext\n  name: External OTM\n"
            b"components:\n  - id: ext-api\n    name: Ext API\n    type: component\n"
        )
        r_snap2 = client_a.post(
            "/api/v1/vuln/snapshots",
            headers=hdrs_a,
            data={"source": "otm_import"},
            files={"file": ("external.otm.yaml", otm_yaml, "application/x-yaml")},
        )
        assert r_snap2.status_code == 201, r_snap2.text
        assert r_snap2.json()["source"] == "otm_import"

        r_snap3 = client_a.post(
            "/api/v1/vuln/snapshots",
            headers=hdrs_a,
            json={"source": "none"},
        )
        assert r_snap3.status_code == 201, r_snap3.text
        assert r_snap3.json()["source"] == "none"

        # 3. Upload scanner files + unmatched & ambiguous finding into snap1
        ambig_trivy = json.dumps(
            {
                "SchemaVersion": 2,
                "Results": [
                    {
                        "Target": "pom.xml",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2022-42003",
                                "PkgName": "jackson-databind",
                                "InstalledVersion": "2.13.3",
                                "Severity": "HIGH",
                                "CweIDs": ["CWE-502"],
                                "Title": "Jackson nested array DoS",
                            }
                        ],
                    }
                ],
            }
        ).encode("utf-8")
        unmatched_sarif = json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "Bandit"}},
                        "results": [
                            {
                                "ruleId": "B307",
                                "level": "warning",
                                "message": {"text": "Use of eval() in standalone script"},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "misc/orphan_cli.py"},
                                            "region": {"startLine": 19},
                                        }
                                    }
                                ],
                            }
                        ],
                    }
                ],
            }
        ).encode("utf-8")

        app.state.runtime.llm_provider_override = _ScriptedMapProvider(
            [
                {
                    "node_stable_key": "component:billing-service",
                    "confidence": 0.9,
                    "rationale": "Billing service processes nested Jackson JSON objects.",
                }
            ]
        )

        r_imp = client_a.post(
            "/api/v1/vuln/imports",
            headers=hdrs_a,
            data={"snapshot_id": snap1_id},
            files=[
                ("files", ("semgrep.sarif", _sarif_semgrep_bytes(), "application/json")),
                ("files", ("trivy.json", _trivy_json_bytes(), "application/json")),
                ("files", ("zap.json", _zap_json_bytes(), "application/json")),
                ("files", ("ambig.json", ambig_trivy, "application/json")),
                ("files", ("orphan.sarif", unmatched_sarif, "application/json")),
            ],
        )
        assert r_imp.status_code == 202, r_imp.text

        # Verify all groups remain visible (mapped AND unmapped!)
        r_groups = client_a.get("/api/v1/vuln/findings", params={"snapshot_id": snap1_id})
        assert r_groups.status_code == 200
        groups = r_groups.json()["items"]
        by_rc = {g["root_cause_key"]: g for g in groups}

        sqli_grp = next(g for rc, g in by_rc.items() if "orderrepo.java" in rc)
        assert sqli_grp["mapped_node_id"] == str(orders_id)
        assert sqli_grp["mapping_status"] == "auto_mapped"

        xss_grp = next(g for rc, g in by_rc.items() if "/search" in rc)
        assert xss_grp["mapped_node_id"] == str(search_id)
        assert xss_grp["mapping_status"] == "auto_mapped"

        s3_grp = next(g for rc, g in by_rc.items() if "aws_s3_bucket.uploads" in rc)
        assert s3_grp["mapped_node_id"] == str(s3_id)

        ambig_grp = next(g for rc, g in by_rc.items() if "cve-2022-42003" in rc)
        assert ambig_grp["mapped_node_id"] == str(billing_id)
        assert ambig_grp["mapping_status"] == "llm_mapped"
        assert ambig_grp["mapping_confidence"] <= 0.80

        orphan_grp = next(g for rc, g in by_rc.items() if "orphan_cli.py" in rc)
        assert orphan_grp["mapped_node_id"] is None
        assert orphan_grp["mapping_status"] == "unmapped"

        r_unmapped = client_a.get(
            "/api/v1/vuln/findings", params={"snapshot_id": snap1_id, "mapped": "false"}
        )
        assert r_unmapped.status_code == 200
        assert any(g["id"] == orphan_grp["id"] for g in r_unmapped.json()["items"])

        # 4. Manual remap (Viewer forbidden 403, invalid key 422, Lead succeeds 200)
        assert (
            client_v.post(
                f"/api/v1/vuln/findings/{orphan_grp['id']}/mapping",
                headers=hdrs_v,
                json={"node_stable_key": "component:orders-service"},
            ).status_code
            == 403
        )
        assert (
            client_a.post(
                f"/api/v1/vuln/findings/{orphan_grp['id']}/mapping",
                headers=hdrs_a,
                json={"node_stable_key": "component:missing"},
            ).status_code
            == 422
        )
        r_remap = client_a.post(
            f"/api/v1/vuln/findings/{orphan_grp['id']}/mapping",
            headers=hdrs_a,
            json={"node_stable_key": "component:orders-service"},
        )
        assert r_remap.status_code == 200, r_remap.text
        remapped = r_remap.json()
        assert remapped["mapping_status"] == "manual"
        assert remapped["mapped_node_id"] == str(orders_id)
        assert remapped["mapping_confidence"] == 1.0

        # Cross-tenant isolation on snapshots & remaps
        assert client_b.get("/api/v1/vuln/snapshots", headers=hdrs_b).json()["total"] == 0
        assert (
            client_b.post(
                f"/api/v1/vuln/findings/{orphan_grp['id']}/mapping",
                headers=hdrs_b,
                json={"node_stable_key": "component:orders-service"},
            ).status_code
            == 404
        )
        _ = uuid.UUID(snap1_id)
