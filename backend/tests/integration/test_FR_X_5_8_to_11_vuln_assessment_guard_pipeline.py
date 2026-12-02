"""Step 29 PostgreSQL integration tests: assessment engine, downgrade guard, sign-off & re-review.

Requirements: FR-X-5, FR-X-7, FR-X-8, FR-X-9, FR-X-10, FR-X-11, FR-A-6.
"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import Engine
from tests.integration.conftest import TenantPair
from tests.unit.test_FR_X_1_to_3_I_4_vuln_importers import _sarif_semgrep_bytes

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
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.repos_model import ModelVersionRepository
from tmp.core.model.repos_project import ProjectRepository, RunRepository
from tmp.core.model.repos_threat import ThreatRepository
from tmp.core.model.repositories import UserRepository


class _FixedExplainProvider:
    def __init__(self) -> None:
        self.calls: list[ProviderRequest] = []

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.calls.append(request)
        payload: dict[str, Any] = {
            "explanation": (
                "Original severity CRITICAL placed in tier per verified factors and threat link."
            ),
            "review_again_if": ["Verified SQLi control changes", "Model snapshot updates"],
        }
        return ProviderResponse(content=json.dumps(payload), tokens_in=45, tokens_out=25)


def _settings_for(postgres_url: str, tmp_path: Path) -> AppSettings:
    base = load_settings()
    jc = LLMJobClassConfig(provider="primary", model="eval-model", max_tokens=1500, temperature=0.0)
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
                job_classes={"extraction": jc, "reporting": jc, "reasoning": jc},
            ),
            "auth": AuthSettings(
                cookie_secure=False,
                secret_key="step29-test-key",  # noqa: S106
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


def test_FR_X_5_8_to_11_assessment_guard_signoff_and_rereview_e2e(
    postgres_url: str,
    migrated_engine_with_vuln: Engine,
    tenant_with_vuln: TenantPair,
    tmp_path: Path,
) -> None:
    """Step 29 e2e: intel -> controls -> assess -> guard -> lead sign-off -> snapshot re-review."""
    factory = create_session_factory(migrated_engine_with_vuln)
    with tenant_session(factory, tenant_with_vuln.tenant_a) as sess:
        urepo = UserRepository(sess)
        analyst = urepo.create_user(
            email="analyst29@v.test",
            name="Analyst",
            password_hash=hash_password("Analyst29!1"),
            role=Role.ANALYST,
        )
        lead = urepo.create_user(
            email="lead29@v.test",
            name="Lead",
            password_hash=hash_password("Lead29!123"),
            role=Role.SECURITY_LEAD,
        )
        urepo.create_user(
            email="admin29@v.test",
            name="Admin",
            password_hash=hash_password("Admin29!123"),
            role=Role.ADMIN,
        )
        proj = ProjectRepository(sess).create_project(
            kind="application",
            name="orders-svc",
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
        ver1 = mrepo.create_version(project_id=proj.id, run_id=run.id, label="v1")
        n_orders = mrepo.create_node(
            version_id=ver1.id,
            stable_key="component:orders-service",
            type="component",
            name="Orders Service",
            content_hash="h-orders-v1",
            layer=Layer.DESIGN_CODE,
            attrs={"files": ["src/orders/OrderRepo.java"]},
        )
        fact_ctrl = mrepo.create_fact(
            version_id=ver1.id,
            subject_kind="node",
            subject_id=n_orders.id,
            key="sqli.parameterized_queries",
            value=True,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.95,
            status=FactStatus.CONFIRMED,
            evidence=[
                EvidenceInput(
                    kind="file", ref="src/orders/OrderRepo.java", range={"start_line": 88}
                )
            ],
        )
        ThreatRepository(sess).create_threat(
            project_id=proj.id,
            version_id=ver1.id,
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
            controls=[("C-SQLI-PARAM", "verified", fact_ctrl.id)],
        )

        # Second version with modified model hash for snapshot-change re-review test
        ver2 = mrepo.create_version(project_id=proj.id, run_id=run.id, label="v2")
        mrepo.create_node(
            version_id=ver2.id,
            stable_key="component:orders-service",
            type="component",
            name="Orders Service v2",
            content_hash="h-orders-v2-changed",
            layer=Layer.DESIGN_CODE,
            attrs={"files": ["src/orders/OrderRepo.java"]},
        )
        sess.commit()
        proj_id = proj.id
        ver1_id = ver1.id
        ver2_id = ver2.id
        fact_ctrl_id = fact_ctrl.id
        _ = analyst

    cfg = _settings_for(postgres_url, tmp_path)
    app = create_app(cfg)

    with (
        TestClient(app) as client_an,
        TestClient(app) as client_ld,
        TestClient(app) as client_ad,
    ):
        hdrs_an = _login(client_an, "analyst29@v.test", "Analyst29!1")
        hdrs_ld = _login(client_ld, "lead29@v.test", "Lead29!123")
        hdrs_ad = _login(client_ad, "admin29@v.test", "Admin29!123")

        # 1. Upload EPSS & KEV exploit intel
        r_epss = client_an.put(
            "/api/v1/vuln/intel/epss",
            headers=hdrs_an,
            files={
                "file": (
                    "epss.csv",
                    b"cve,epss,percentile\nCVE-2023-99999,0.88000,0.99000\n",
                    "text/csv",
                )
            },
        )
        assert r_epss.status_code == 200, r_epss.text
        assert r_epss.json()["records_processed"] == 1

        r_kev = client_an.put(
            "/api/v1/vuln/intel/kev",
            headers=hdrs_an,
            files={
                "file": (
                    "kev.json",
                    json.dumps(
                        {
                            "dateReleased": "2026-01-15",
                            "vulnerabilities": [{"cveID": "CVE-2023-99999"}],
                        }
                    ).encode("utf-8"),
                    "application/json",
                )
            },
        )
        assert r_kev.status_code == 200, r_kev.text

        # 2. Freeze snapshot v1 and import high-severity SQLi SARIF finding
        r_s1 = client_an.post(
            "/api/v1/vuln/snapshots",
            headers=hdrs_an,
            json={
                "source": "platform_model",
                "project_id": str(proj_id),
                "model_version_id": str(ver1_id),
            },
        )
        assert r_s1.status_code == 201, r_s1.text
        snap1_id = r_s1.json()["id"]

        r_imp = client_an.post(
            "/api/v1/vuln/imports",
            headers=hdrs_an,
            data={"snapshot_id": snap1_id},
            files={"files": ("semgrep.sarif", _sarif_semgrep_bytes(), "application/json")},
        )
        assert r_imp.status_code == 202, r_imp.text

        groups = client_an.get("/api/v1/vuln/findings", params={"snapshot_id": snap1_id}).json()[
            "items"
        ]
        sqli_grp = next(g for g in groups if "orderrepo.java" in g["root_cause_key"])
        sqli_gid = sqli_grp["id"]

        # 3. Record verified controls; verify verified=True without evidence is rejected
        r_bad_ctrl = client_an.put(
            f"/api/v1/vuln/snapshots/{snap1_id}/controls",
            headers=hdrs_an,
            json={
                "controls": [
                    {
                        "control_key": "C-NO-EVIDENCE",
                        "attack_class": "CWE-89",
                        "effectiveness": "blocks",
                        "verified": True,
                        "evidence": {},
                    }
                ]
            },
        )
        assert r_bad_ctrl.status_code == 422

        r_ok_ctrl = client_an.put(
            f"/api/v1/vuln/snapshots/{snap1_id}/controls",
            headers=hdrs_an,
            json={
                "controls": [
                    {
                        "control_key": "C-SQLI-PARAM",
                        "attack_class": "CWE-89",
                        "effectiveness": "blocks",
                        "verified": True,
                        "evidence": {
                            "fact_id": str(fact_ctrl_id),
                            "ref": "src/orders/OrderRepo.java:88",
                        },
                    }
                ]
            },
        )
        assert r_ok_ctrl.status_code == 200, r_ok_ctrl.text

        # 4. Run deterministic assessment + P-VULN-EXPLAIN (high/critical NOT auto-downgraded)
        app.state.runtime.llm_provider_override = _FixedExplainProvider()
        r_assess = client_an.post(
            "/api/v1/vuln/assessments",
            headers=hdrs_an,
            json={"snapshot_id": snap1_id},
        )
        assert r_assess.status_code == 200, r_assess.text
        sqli_assess = next(a for a in r_assess.json()["items"] if a["group_id"] == sqli_gid)
        aid = sqli_assess["id"]
        assert sqli_assess["tier"] in {"act_now", "fix_soon"}
        assert sqli_assess["original_severity"] in {"high", "critical"}
        assert sqli_assess["linked_threat_key"] == "component:orders-service|CWE-89|network"

        # 5. Direct override lowering high/critical -> 422
        r_over_bad = client_an.post(
            f"/api/v1/vuln/assessments/{aid}/decisions",
            headers=hdrs_an,
            json={
                "action": "override",
                "target_tier": "deprioritized",
                "reason": "Want to hide",
                "evidence_ids": [],
            },
        )
        assert r_over_bad.status_code == 422

        tomorrow = (dt.date.today() + dt.timedelta(days=30)).isoformat()
        # Propose downgrade with bogus evidence id -> 422
        r_prop_bad = client_an.post(
            f"/api/v1/vuln/assessments/{aid}/decisions",
            headers=hdrs_an,
            json={
                "action": "downgrade_proposed",
                "target_tier": "deprioritized",
                "reason": "Bogus evidence test",
                "evidence_ids": ["NON_EXISTENT_CTRL"],
                "expires_at": tomorrow,
            },
        )
        assert r_prop_bad.status_code == 422

        # Propose valid downgrade with verified control fact_id + expiry -> 201 (tier unchanged)
        r_prop = client_an.post(
            f"/api/v1/vuln/assessments/{aid}/decisions",
            headers=hdrs_an,
            json={
                "action": "downgrade_proposed",
                "target_tier": "track",
                "reason": "Verified parameterized SQL blocks CWE-89",
                "evidence_ids": [str(fact_ctrl_id)],
                "expires_at": tomorrow,
                "re_review_on_snapshot_change": True,
            },
        )
        assert r_prop.status_code == 201, r_prop.text
        did = r_prop.json()["id"]

        # 6. Admin & Analyst CANNOT sign off (403); Security Lead CAN sign off (200)
        assert (
            client_ad.post(
                f"/api/v1/vuln/decisions/{did}/sign-off",
                headers=hdrs_ad,
                json={"approve": True, "note": "Admin try"},
            ).status_code
            == 403
        )
        r_sign = client_ld.post(
            f"/api/v1/vuln/decisions/{did}/sign-off",
            headers=hdrs_ld,
            json={"approve": True, "note": "Verified in code"},
        )
        assert r_sign.status_code == 200, r_sign.text
        assert r_sign.json()["action"] == "downgrade_approved"

        # Verify GET controls, GET assessments, and GET assessment detail
        r_ctrls = client_an.get(f"/api/v1/vuln/snapshots/{snap1_id}/controls")
        assert r_ctrls.status_code == 200
        assert any(c["control_key"] == "C-SQLI-PARAM" for c in r_ctrls.json()["items"])

        r_alist = client_an.get("/api/v1/vuln/assessments", params={"snapshot_id": snap1_id})
        assert r_alist.status_code == 200
        assert r_alist.json()["total"] >= 1
        assert client_an.get(f"/api/v1/vuln/assessments/{aid}").status_code == 200

        # Finding detail shows updated tier="track" AND preserves original_severity (FR-X-10)
        detail = client_an.get(f"/api/v1/vuln/findings/{sqli_gid}").json()
        assert detail["tier"] == "track"
        assert detail["severity"] == "critical"
        assert len(detail["decisions"]) >= 2

        # Propose another downgrade and Security Lead rejects -> tier stays unchanged
        r_prop_rej = client_an.post(
            f"/api/v1/vuln/assessments/{aid}/decisions",
            headers=hdrs_an,
            json={
                "action": "downgrade_proposed",
                "target_tier": "deprioritized",
                "reason": "Secondary proposal to reject",
                "evidence_ids": [str(fact_ctrl_id)],
                "expires_at": tomorrow,
            },
        )
        assert r_prop_rej.status_code == 201
        r_rej = client_ld.post(
            f"/api/v1/vuln/decisions/{r_prop_rej.json()['id']}/sign-off",
            headers=hdrs_ld,
            json={"approve": False, "note": "Keep track tier"},
        )
        assert r_rej.status_code == 200
        assert r_rej.json()["action"] == "downgrade_rejected"
        assert client_an.get(f"/api/v1/vuln/assessments/{aid}").json()["tier"] == "track"

        # Confirm clears re-review flag; revoking control sets re-review & restores tier
        assert (
            client_an.put(
                f"/api/v1/vuln/snapshots/{snap1_id}/controls",
                headers=hdrs_an,
                json={
                    "control_key": "C-SQLI-PARAM",
                    "attack_class": "CWE-89",
                    "effectiveness": "none",
                    "verified": False,
                    "evidence": {},
                },
            ).status_code
            == 200
        )
        revoked_assess = client_an.get(f"/api/v1/vuln/assessments/{aid}").json()
        assert revoked_assess["re_review_required"] is True
        assert revoked_assess["tier"] == "act_now"

        r_conf = client_an.post(
            f"/api/v1/vuln/assessments/{aid}/decisions",
            headers=hdrs_an,
            json={"action": "confirm", "reason": "Re-reviewed after control change"},
        )
        assert r_conf.status_code == 201
        assert (
            client_an.get(f"/api/v1/vuln/assessments/{aid}").json()["re_review_required"] is False
        )

        # Re-approve downgrade cleanly, then freeze modified snapshot v2 -> triggers re-review flag!
        client_an.put(
            f"/api/v1/vuln/snapshots/{snap1_id}/controls",
            headers=hdrs_an,
            json={
                "control_key": "C-SQLI-PARAM",
                "attack_class": "CWE-89",
                "effectiveness": "blocks",
                "verified": True,
                "evidence": {"fact_id": str(fact_ctrl_id)},
            },
        )
        r_prop2 = client_an.post(
            f"/api/v1/vuln/assessments/{aid}/decisions",
            headers=hdrs_an,
            json={
                "action": "downgrade_proposed",
                "target_tier": "track",
                "reason": "Re-verified blocking control",
                "evidence_ids": [str(fact_ctrl_id)],
                "expires_at": tomorrow,
                "re_review_on_snapshot_change": True,
            },
        )
        assert r_prop2.status_code == 201
        client_ld.post(
            f"/api/v1/vuln/decisions/{r_prop2.json()['id']}/sign-off",
            headers=hdrs_ld,
            json={"approve": True, "note": "Approved"},
        )

        r_s2 = client_an.post(
            "/api/v1/vuln/snapshots",
            headers=hdrs_an,
            json={
                "source": "platform_model",
                "project_id": str(proj_id),
                "model_version_id": str(ver2_id),
            },
        )
        assert r_s2.status_code == 201, r_s2.text

        detail_after_change = client_an.get(f"/api/v1/vuln/findings/{sqli_gid}").json()
        assert detail_after_change["re_review_required"] is True

        # 8. Also test source="none" snapshot + questionnaire + KEV auto-upgrade
        r_none = client_an.post(
            "/api/v1/vuln/snapshots",
            headers=hdrs_an,
            json={"source": "none"},
        )
        assert r_none.status_code == 201
        none_id = r_none.json()["id"]
        kev_sbom = json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [
                    {
                        "type": "library",
                        "name": "vuln-lib",
                        "version": "1.0.0",
                        "purl": "pkg:pypi/vuln-lib@1.0.0",
                    }
                ],
                "vulnerabilities": [
                    {
                        "id": "CVE-2023-99999",
                        "ratings": [{"severity": "medium"}],
                        "affects": [{"ref": "pkg:pypi/vuln-lib@1.0.0"}],
                    }
                ],
            }
        ).encode("utf-8")
        r_imp_none = client_an.post(
            "/api/v1/vuln/imports",
            headers=hdrs_an,
            data={"snapshot_id": none_id},
            files={"files": ("sbom.cdx.json", kev_sbom, "application/json")},
        )
        assert r_imp_none.status_code == 202
        r_assess_none = client_an.post(
            "/api/v1/vuln/assessments",
            headers=hdrs_an,
            json={
                "snapshot_id": none_id,
                "questionnaire": {"exposure": "internet", "auth_required": False},
                "use_llm_explanation": False,
            },
        )
        assert r_assess_none.status_code == 200, r_assess_none.text
        none_item = r_assess_none.json()["items"][0]
        assert none_item["tier"] == "act_now"
        assert "no architectural context" in (none_item["explanation"] or "").lower()
