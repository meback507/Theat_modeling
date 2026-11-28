"""Step 18 integration tests: risk settings API, scoring, controls, residual risk, coverage API.

Requirements: FR-T-6, FR-T-7, FR-T-10.
"""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from tests.integration.conftest import TenantPair

from tmp.api.app import create_app
from tmp.core.common.config import (
    AppSettings,
    AuthSettings,
    LLMSettings,
    RateLimitSettings,
    load_settings,
)
from tmp.core.common.db import create_session_factory, tenant_session
from tmp.core.common.exceptions import ValidationError
from tmp.core.llm.orm import LLMCallORM
from tmp.core.llm.providers import ProviderRequest, ProviderResponse
from tmp.core.model.auth import hash_password
from tmp.core.model.enums import (
    EdgeType,
    FactStatus,
    Layer,
    Role,
    Severity,
    SourceType,
    ThreatState,
    VerificationState,
)
from tmp.core.model.orm import (
    AuditLogORM,
    ControlAppliedORM,
    ModelVersionORM,
    RunORM,
    ThreatORM,
)
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.repos_project import ProjectRepository, RunRepository
from tmp.core.model.repos_threat import ThreatRepository
from tmp.core.model.repositories import UserRepository
from tmp.core.model.risk import RiskOverrideInput, RiskService
from tmp.core.model.service import ModelService
from tmp.engine.scoring import execute_scoring_stage


class _RiskFactorStubProvider:
    def complete(self, request: ProviderRequest) -> ProviderResponse:
        assert request.prompt_id == "P-RISK-FACTORS"
        return ProviderResponse(
            content=json.dumps(
                {
                    "likelihood": {
                        "value": 5,
                        "factors": {
                            "exposure": "internet",
                            "skill_required": "low",
                            "authn_required": "single_factor",
                        },
                        "rationale": "Public endpoint accepts attacker-controlled identifier.",
                    },
                    "impact": {
                        "value": 4,
                        "factors": {
                            "data_class": "customer_orders",
                            "scope": "multi_tenant_leak",
                        },
                        "rationale": "Unauthorized read exposes cross-customer order records.",
                    },
                }
            ),
            tokens_in=95,
            tokens_out=65,
            cost_usd=0.0012,
        )


def _settings_for(postgres_url: str, tmp_dir: Path, *, with_llm: bool) -> AppSettings:
    base = load_settings()
    return base.model_copy(
        update={
            "environment": "test",
            "database_url": postgres_url,
            "artifact_uri": (tmp_dir / "artifacts").as_uri(),
            "llm": LLMSettings(
                redaction_required=True,
                log_mode="metadata_only",
                llm_confidence_cap=0.8,
                vision_confidence_cap=0.5,
                providers=[{"name": "primary", "kind": "openai_compatible"}] if with_llm else [],
                job_classes={},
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


def _login(app: object, email: str, password: str) -> tuple[TestClient, str]:
    client = TestClient(app)  # type: ignore[arg-type]
    res = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200
    return client, str(res.cookies["tmp_csrf"])


def test_FR_T_6_T_7_T_10_risk_settings_scoring_stage_override_and_coverage_api(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-T-6, FR-T-7, FR-T-10: End-to-end scoring stage, overrides, controls, and 360 coverage."""
    postgres_url = str(migrated_engine.url.render_as_string(hide_password=False))
    settings = _settings_for(postgres_url, tmp_path, with_llm=True)
    factory = create_session_factory(migrated_engine)

    admin_email = f"admin-{uuid.uuid4().hex[:6]}@alpha.example"
    analyst_email = f"analyst-{uuid.uuid4().hex[:6]}@alpha.example"

    with tenant_session(factory, tenant.tenant_a) as session:
        admin = UserRepository(session).create_user(
            email=admin_email,
            name="Admin",
            password_hash=hash_password("pw-admin-1234"),
            role=Role.ADMIN,
        )
        UserRepository(session).create_user(
            email=analyst_email,
            name="Analyst",
            password_hash=hash_password("pw-analyst-1234"),
            role=Role.ANALYST,
        )
        proj = ProjectRepository(session).create_project(
            kind="application",
            name=f"risk-proj-{uuid.uuid4().hex[:6]}",
            scope={"approach": "code"},
            created_by=admin.id,
        )
        proj.exposure = "internet"
        proj.data_sensitivity = ["pii"]
        session.flush()

        run = RunRepository(session).create_run(
            project_id=proj.id,
            approach="code",
            config={},
            created_by=admin.id,
        )
        svc = ModelService(session)
        version = svc.create_version(project_id=proj.id, run_id=run.id, label="scored-v1")
        run.result_version_id = version.id

        ep_mitigated = svc.upsert_node(
            version_id=version.id,
            node_type="app.http_endpoint",
            identity="GET /orders/{order_id}",
            name="GET /orders/{order_id}",
            layer=Layer.IDENTITY_ACCESS,
            evidence=[
                EvidenceInput(
                    kind="file", ref="app/orders.py", range={"start_line": 1, "end_line": 5}
                )
            ],
        )
        ep_exposed = svc.upsert_node(
            version_id=version.id,
            node_type="app.http_endpoint",
            identity="POST /admin/export",
            name="POST /admin/export",
            layer=Layer.APIS_INTEGRATIONS,
            evidence=[
                EvidenceInput(
                    kind="file", ref="app/admin.py", range={"start_line": 1, "end_line": 5}
                )
            ],
        )
        ctrl_node = svc.upsert_node(
            version_id=version.id,
            node_type="control",
            identity="ownership-guard",
            name="Ownership Guard",
            layer=Layer.IDENTITY_ACCESS,
            evidence=[
                EvidenceInput(
                    kind="file", ref="app/authz.py", range={"start_line": 1, "end_line": 8}
                )
            ],
        )
        svc.upsert_edge(
            version_id=version.id,
            edge_type=EdgeType.PROTECTS,
            src_node_id=ctrl_node.id,
            dst_node_id=ep_mitigated.id,
            evidence=[
                EvidenceInput(
                    kind="file", ref="app/authz.py", range={"start_line": 1, "end_line": 8}
                )
            ],
        )
        f_ctrl = svc.upsert_fact(
            version_id=version.id,
            subject_kind="node",
            subject_id=ctrl_node.id,
            key="control.present",
            value={"control_id": "MIT-AUTHZ-OBJ", "enforced_at": "route_dep", "scope": "orders"},
            source_type=SourceType.HUMAN,
            confidence=0.95,
            status=FactStatus.CONFIRMED,
            layer=Layer.IDENTITY_ACCESS,
            evidence=[
                EvidenceInput(
                    kind="file", ref="app/authz.py", range={"start_line": 1, "end_line": 8}
                )
            ],
        ).fact
        f_absent = svc.upsert_fact(
            version_id=version.id,
            subject_kind="node",
            subject_id=ep_exposed.id,
            key="authz.function_level_check",
            value=False,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.90,
            status=FactStatus.CONFIRMED,
            layer=Layer.APIS_INTEGRATIONS,
            evidence=[
                EvidenceInput(
                    kind="file", ref="app/admin.py", range={"start_line": 1, "end_line": 5}
                )
            ],
            searched=["app/admin.py"],
        ).fact

        trepo = ThreatRepository(session)
        t_mit = trepo.create_threat(
            project_id=proj.id,
            version_id=version.id,
            threat_key="t-orders-bola",
            title="BOLA on orders lookup",
            scenario="Order read scenario",
            weakness_class="broken_object_level_authorization",
            layer=Layer.IDENTITY_ACCESS,
            state=ThreatState.VERIFIED,
            verification=VerificationState.VERIFIED,
            confidence=0.90,
            target_links=[("node", ep_mitigated.id)],
            fact_ids=[f_ctrl.id],
            evidence=[
                EvidenceInput(
                    kind="file", ref="app/orders.py", range={"start_line": 1, "end_line": 5}
                )
            ],
        )
        t_exp = trepo.create_threat(
            project_id=proj.id,
            version_id=version.id,
            threat_key="t-admin-func",
            title="Missing function-level authz on export",
            scenario="Any user triggers export",
            weakness_class="broken_function_level_authorization",
            layer=Layer.APIS_INTEGRATIONS,
            state=ThreatState.VERIFIED,
            verification=VerificationState.VERIFIED,
            confidence=0.90,
            target_links=[("node", ep_exposed.id)],
            fact_ids=[f_absent.id],
            evidence=[
                EvidenceInput(
                    kind="file", ref="app/admin.py", range={"start_line": 1, "end_line": 5}
                )
            ],
        )
        session.commit()
        run_id = run.id
        ver_id = version.id
        t_mit_id = t_mit.id
        t_exp_id = t_exp.id
        admin_id = admin.id

    app = create_app(settings)

    # Non-admin cannot access or modify /settings/risk (403)
    analyst_client, _ = _login(app, analyst_email, "pw-analyst-1234")
    assert analyst_client.get("/api/v1/settings/risk").status_code == 403

    # Admin configures risk thresholds & reads settings
    client, admin_csrf = _login(app, admin_email, "pw-admin-1234")
    get_r = client.get("/api/v1/settings/risk")
    assert get_r.status_code == 200
    assert get_r.json()["method"] == "qualitative_matrix"

    put_r = client.put(
        "/api/v1/settings/risk",
        headers={"X-CSRF-Token": admin_csrf},
        json={
            "method": "qualitative_matrix",
            "critical_min": 20.0,
            "high_min": 12.0,
            "medium_min": 6.0,
            "low_min": 3.0,
        },
    )
    assert put_r.status_code == 200

    # Execute scoring stage with P-RISK-FACTORS stub
    res = execute_scoring_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run_id,
        input_hash="score-hash-1",
        provider=_RiskFactorStubProvider(),
    )
    assert res.counts["threats_scored"] == 2
    assert res.counts["controls_present"] >= 1
    assert res.counts["layers_not_assessed"] >= 7

    with tenant_session(factory, tenant.tenant_a) as session:
        t1 = session.scalar(select(ThreatORM).where(ThreatORM.id == t_mit_id))
        t2 = session.scalar(select(ThreatORM).where(ThreatORM.id == t_exp_id))
        assert t1 is not None and t2 is not None

        # L=5, I=4 -> deterministic score 20.0 (CRITICAL) for both
        assert float(t1.risk_score or 0) == 20.0
        assert t1.risk_level == Severity.CRITICAL
        assert float(t2.risk_score or 0) == 20.0
        assert t2.risk_level == Severity.CRITICAL

        # t1 has verified MIT-AUTHZ-OBJ present -> residual risk reduced below CRITICAL
        assert t1.residual_risk is not None and t1.residual_risk in {Severity.HIGH, Severity.MEDIUM}
        # t2 has confirmed absent control -> residual risk remains CRITICAL
        assert t2.residual_risk == Severity.CRITICAL

        ctrls_t1 = list(
            session.scalars(
                select(ControlAppliedORM).where(ControlAppliedORM.threat_id == t_mit_id)
            ).all()
        )
        assert any(c.control_id == "MIT-AUTHZ-OBJ" and c.status == "present" for c in ctrls_t1)

        ctrls_t2 = list(
            session.scalars(
                select(ControlAppliedORM).where(ControlAppliedORM.threat_id == t_exp_id)
            ).all()
        )
        assert any(c.control_id == "MIT-AUTHZ-FUNC" and c.status == "absent" for c in ctrls_t2)

        calls = list(
            session.scalars(
                select(LLMCallORM).where(
                    LLMCallORM.run_id == run_id, LLMCallORM.prompt_id == "P-RISK-FACTORS"
                )
            ).all()
        )
        assert len(calls) == 2

        run_row = session.scalar(select(RunORM).where(RunORM.id == run_id))
        assert run_row is not None
        assert run_row.config["prompt_versions"]["P-RISK-FACTORS"] == "v1"

    # Human risk override requires reason & writes audit log; re-scoring preserves override
    risk_svc = RiskService(session_factory=factory, settings=settings)
    try:
        risk_svc.override_threat_risk(
            tenant_id=tenant.tenant_a,
            threat_id=t_exp_id,
            actor_user_id=admin_id,
            override=RiskOverrideInput(likelihood=2, impact=2, reason=""),
        )
        raise AssertionError("Expected ValidationError for empty override reason")
    except ValidationError:
        pass

    overridden = risk_svc.override_threat_risk(
        tenant_id=tenant.tenant_a,
        threat_id=t_exp_id,
        actor_user_id=admin_id,
        override=RiskOverrideInput(
            likelihood=2,
            impact=3,
            factors={"exposure": "vpc_internal"},
            reason="Verified restricted to internal admin VPC CIDR.",
        ),
    )
    assert overridden.risk_score == 6.0
    assert overridden.risk_level == Severity.MEDIUM

    # Re-run scoring stage -> override remains intact
    execute_scoring_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run_id,
        input_hash="score-hash-2",
        provider=_RiskFactorStubProvider(),
    )
    with tenant_session(factory, tenant.tenant_a) as session:
        t2_after = session.scalar(select(ThreatORM).where(ThreatORM.id == t_exp_id))
        assert t2_after is not None
        assert float(t2_after.risk_score or 0) == 6.0
        assert t2_after.risk_override is not None
        assert (
            session.scalar(
                select(AuditLogORM).where(
                    AuditLogORM.action == "threat.risk_overridden",
                    AuditLogORM.target_id == t_exp_id,
                )
            )
            is not None
        )
        ver_row = session.scalar(select(ModelVersionORM).where(ModelVersionORM.id == ver_id))
        assert ver_row is not None and "layer_matrix" in ver_row.coverage_report

    # Coverage endpoint returns 360 matrix showing hatched not_assessed layers
    cov_r = client.get(f"/api/v1/versions/{ver_id}/coverage")
    assert cov_r.status_code == 200
    cov_body = cov_r.json()
    assert len(cov_body["layers"]) == 9
    layers_map = {item["layer"]: item for item in cov_body["layers"]}
    assert layers_map["identity_access"]["hatched"] is False
    assert layers_map["identity_access"]["threat_count"] == 1
    assert layers_map["ai_components"]["status"] == "not_assessed"
    assert layers_map["ai_components"]["hatched"] is True
    assert "ai_components" in cov_body["not_assessed_layers"]

    # Also verify /api/v1/kb/sources now lists imported 'mitigations' catalog
    kb_r = client.get("/api/v1/kb/sources")
    assert kb_r.status_code == 200
    assert any(item["id"] == "mitigations" for item in kb_r.json()["items"])
