"""Step 19 integration tests: threat review lifecycle, bulk actions, comments, requirements.

Requirements: FR-R-1, FR-R-2, FR-R-6.
"""

from __future__ import annotations

import datetime as dt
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
from tmp.core.model.auth import hash_password
from tmp.core.model.enums import (
    FactStatus,
    Layer,
    Role,
    Severity,
    SourceType,
    ThreatState,
    VerificationState,
)
from tmp.core.model.orm import AuditLogORM
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.repos_project import ProjectRepository, RunRepository
from tmp.core.model.repos_threat import ThreatRepository
from tmp.core.model.repositories import UserRepository
from tmp.core.model.service import ModelService


def _settings_for(postgres_url: str, tmp_dir: Path) -> AppSettings:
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
                providers=[],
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
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200
    return client, str(resp.cookies["tmp_csrf"])


def test_FR_R_1_R_2_R_6_review_lifecycle_bulk_comments_and_requirements(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-R-1, FR-R-2, FR-R-6: Threat review API, RBAC, bulk actions, comments, requirements."""
    postgres_url = str(migrated_engine.url.render_as_string(hide_password=False))
    settings = _settings_for(postgres_url, tmp_path)
    factory = create_session_factory(migrated_engine)

    analyst_email = f"analyst-{uuid.uuid4().hex[:6]}@alpha.example"
    lead_email = f"lead-{uuid.uuid4().hex[:6]}@alpha.example"
    tenant_b_email = f"beta-{uuid.uuid4().hex[:6]}@beta.example"

    with tenant_session(factory, tenant.tenant_a) as session:
        urepo = UserRepository(session)
        analyst = urepo.create_user(
            email=analyst_email,
            name="AliceAnalyst",
            password_hash=hash_password("pw-analyst-1234"),
            role=Role.ANALYST,
        )
        lead = urepo.create_user(
            email=lead_email,
            name="LeadSec",
            password_hash=hash_password("pw-lead-1234"),
            role=Role.SECURITY_LEAD,
        )
        proj = ProjectRepository(session).create_project(
            kind="application",
            name=f"review-proj-{uuid.uuid4().hex[:6]}",
            scope={"approach": "code"},
            created_by=analyst.id,
        )
        run = RunRepository(session).create_run(
            project_id=proj.id,
            approach="code",
            config={},
            created_by=analyst.id,
        )
        msvc = ModelService(session)
        version = msvc.create_version(project_id=proj.id, run_id=run.id, label="review-v1")
        ep = msvc.upsert_node(
            version_id=version.id,
            node_type="app.http_endpoint",
            identity="GET /users/{id}",
            name="GET /users/{id}",
            layer=Layer.IDENTITY_ACCESS,
            evidence=[
                EvidenceInput(
                    kind="file", ref="app/users.py", range={"start_line": 1, "end_line": 5}
                )
            ],
        )
        fact = msvc.upsert_fact(
            version_id=version.id,
            subject_kind="node",
            subject_id=ep.id,
            key="authz.object_level_check",
            value=False,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.90,
            status=FactStatus.CONFIRMED,
            evidence=[
                EvidenceInput(
                    kind="file", ref="app/users.py", range={"start_line": 1, "end_line": 5}
                )
            ],
            searched=["app/users.py"],
        ).fact

        trepo = ThreatRepository(session)
        t1 = trepo.create_threat(
            project_id=proj.id,
            version_id=version.id,
            threat_key="t-rev-1",
            title="IDOR on user profile",
            scenario="Caller reads arbitrary user profiles.",
            weakness_class="broken_object_level_authorization",
            layer=Layer.IDENTITY_ACCESS,
            state=ThreatState.PROPOSED,
            verification=VerificationState.VERIFIED,
            confidence=0.90,
            target_links=[("node", ep.id)],
            fact_ids=[fact.id],
            tags=[("CWE", "CWE-639")],
            controls=[("MIT-AUTHZ-OBJ", "absent", fact.id)],
            evidence=[
                EvidenceInput(
                    kind="file", ref="app/users.py", range={"start_line": 1, "end_line": 5}
                )
            ],
        )
        t1.risk_score = 20.0
        t1.risk_level = Severity.CRITICAL
        t1.residual_risk = Severity.CRITICAL

        t2 = trepo.create_threat(
            project_id=proj.id,
            version_id=version.id,
            threat_key="t-rev-2",
            title="Verbose stack trace on error",
            scenario="Unhandled exception exposes stack trace.",
            weakness_class="information_exposure",
            layer=Layer.OPERATIONS,
            state=ThreatState.PROPOSED,
            verification=VerificationState.PLAUSIBLE,
            confidence=0.75,
            target_links=[("node", ep.id)],
            fact_ids=[fact.id],
            tags=[("CWE", "CWE-209")],
            evidence=[
                EvidenceInput(
                    kind="file", ref="app/users.py", range={"start_line": 3, "end_line": 5}
                )
            ],
        )
        t2.risk_score = 9.0
        t2.risk_level = Severity.MEDIUM
        t2.residual_risk = Severity.MEDIUM

        t3 = trepo.create_threat(
            project_id=proj.id,
            version_id=version.id,
            threat_key="t-rev-3",
            title="Missing audit trail on admin change",
            scenario="Admin actions unlogged.",
            weakness_class="missing_audit_logging",
            layer=Layer.OPERATIONS,
            state=ThreatState.PROPOSED,
            verification=VerificationState.PLAUSIBLE,
            confidence=0.70,
            target_links=[("node", ep.id)],
            fact_ids=[fact.id],
            tags=[("NIST", "AU-2")],
            evidence=[
                EvidenceInput(
                    kind="file", ref="app/users.py", range={"start_line": 2, "end_line": 4}
                )
            ],
        )
        t3.risk_score = 12.0
        t3.risk_level = Severity.HIGH
        t3.residual_risk = Severity.HIGH

        trepo.create_test_case(
            threat_id=t1.id,
            kind="authorization",
            title="Verify cross-user profile GET returns 403",
            spec={"method": "GET", "path": "/users/other-id", "expected_status": 403},
        )
        session.commit()
        proj_id = proj.id
        ver_id = version.id
        t1_id = t1.id
        t2_id = t2.id
        t3_id = t3.id
        analyst_id = analyst.id
        lead_id = lead.id

    with tenant_session(factory, tenant.tenant_b) as session:
        UserRepository(session).create_user(
            email=tenant_b_email,
            name="BetaUser",
            password_hash=hash_password("pw-beta-1234"),
            role=Role.SECURITY_LEAD,
        )
        session.commit()

    app = create_app(settings)
    client_a, csrf_a = _login(app, analyst_email, "pw-analyst-1234")
    client_lead, csrf_lead = _login(app, lead_email, "pw-lead-1234")
    client_b, _ = _login(app, tenant_b_email, "pw-beta-1234")

    # 1. Threat register filtering, sorting (-risk_score), and pagination
    reg = client_a.get(f"/api/v1/versions/{ver_id}/threats?sort=-risk_score&limit=2")
    assert reg.status_code == 200
    body = reg.json()
    assert body["total"] == 3
    assert [item["threat_key"] for item in body["items"]] == ["t-rev-1", "t-rev-3"]
    assert body["next_cursor"] is not None

    page2 = client_a.get(
        f"/api/v1/versions/{ver_id}/threats?sort=-risk_score&limit=2&cursor={body['next_cursor']}"
    )
    assert page2.status_code == 200
    assert [item["threat_key"] for item in page2.json()["items"]] == ["t-rev-2"]
    assert page2.json()["next_cursor"] is None

    filt_tag = client_a.get(f"/api/v1/versions/{ver_id}/threats?filter[tag]=CWE-639")
    assert filt_tag.status_code == 200
    assert len(filt_tag.json()["items"]) == 1
    assert filt_tag.json()["items"][0]["id"] == str(t1_id)

    # 2. Threat detail & generated tests endpoint
    detail = client_a.get(f"/api/v1/threats/{t1_id}")
    assert detail.status_code == 200
    djson = detail.json()
    assert len(djson["evidence"]) == 1
    assert len(djson["facts"]) == 1
    assert djson["controls"][0]["control_id"] == "MIT-AUTHZ-OBJ"
    assert len(djson["test_cases"]) == 1

    tests_resp = client_a.get(f"/api/v1/threats/{t1_id}/tests")
    assert tests_resp.status_code == 200
    assert len(tests_resp.json()["items"]) == 1

    # Cross-tenant read MUST be isolated (404)
    assert client_b.get(f"/api/v1/threats/{t1_id}").status_code == 404

    # 3. Rejection requires reason (422); valid reject -> rejected; illegal transition -> 409
    no_reason = client_a.patch(
        f"/api/v1/threats/{t2_id}",
        headers={"X-CSRF-Token": csrf_a},
        json={"state": "rejected", "reason": "  "},
    )
    assert no_reason.status_code == 422

    illegal_direct = client_a.patch(
        f"/api/v1/threats/{t2_id}",
        headers={"X-CSRF-Token": csrf_a},
        json={"state": "mitigated", "reason": "skip accept"},
    )
    assert illegal_direct.status_code == 409

    ok_reject = client_a.patch(
        f"/api/v1/threats/{t2_id}",
        headers={"X-CSRF-Token": csrf_a},
        json={"state": "rejected", "reason": "Masked by API gateway error serializer"},
    )
    assert ok_reject.status_code == 200
    assert ok_reject.json()["state"] == "rejected"

    # Rejected -> mitigated directly MUST be rejected (409)
    assert (
        client_a.patch(
            f"/api/v1/threats/{t2_id}",
            headers={"X-CSRF-Token": csrf_a},
            json={"state": "mitigated", "reason": "Invalid jump"},
        ).status_code
        == 409
    )

    # Patch assignment, due_date, accepted transition, and risk override
    due = (dt.date.today() + dt.timedelta(days=14)).isoformat()
    ok_patch = client_a.patch(
        f"/api/v1/threats/{t1_id}",
        headers={"X-CSRF-Token": csrf_a},
        json={
            "state": "accepted",
            "assignee": str(analyst_id),
            "due_date": due,
            "risk_override": {
                "likelihood": 3,
                "impact": 4,
                "factors": {"exposure": "authenticated_only"},
                "reason": "Requires valid session before object access",
            },
        },
    )
    assert ok_patch.status_code == 200
    pjson = ok_patch.json()
    assert pjson["state"] == "accepted"
    assert pjson["assignee"] == str(analyst_id)
    assert pjson["due_date"] == due
    assert pjson["risk_score"] == 12.0
    assert pjson["risk_level"] == "high"

    # 4. Risk acceptance RBAC: analyst -> 403; security_lead -> 200
    exp_on = (dt.date.today() + dt.timedelta(days=45)).isoformat()
    assert (
        client_a.post(
            f"/api/v1/threats/{t1_id}/risk-accept",
            headers={"X-CSRF-Token": csrf_a},
            json={"expires_on": exp_on, "reason": "Analyst cannot sign off"},
        ).status_code
        == 403
    )
    ra_ok = client_lead.post(
        f"/api/v1/threats/{t1_id}/risk-accept",
        headers={"X-CSRF-Token": csrf_lead},
        json={"expires_on": exp_on, "reason": "Accepted until Q4 authz refactor"},
    )
    assert ra_ok.status_code == 200
    assert ra_ok.json()["state"] == "risk_accepted"

    # 5. Comments + mentions resolution & audit (+ blank validation)
    assert (
        client_a.post(
            f"/api/v1/threats/{t1_id}/comments",
            headers={"X-CSRF-Token": csrf_a},
            json={"body": "   "},
        ).status_code
        == 422
    )
    c_resp = client_a.post(
        f"/api/v1/threats/{t1_id}/comments",
        headers={"X-CSRF-Token": csrf_a},
        json={"body": f"Escalated to @{lead_email} and @AliceAnalyst for SLA verification."},
    )
    assert c_resp.status_code == 201
    c_body = c_resp.json()
    assert set(c_body["mentions"]) == {str(lead_id), str(analyst_id)}
    assert len(client_a.get(f"/api/v1/threats/{t1_id}/comments").json()["items"]) == 1

    # 6. Bulk actions (atomic failure when reason missing + assign/state/due_date + filters/sorts)
    bad_bulk = client_a.post(
        "/api/v1/threats/bulk",
        headers={"X-CSRF-Token": csrf_a},
        json={"ids": [str(t3_id)], "action": "set_state", "value": "rejected", "reason": ""},
    )
    assert bad_bulk.status_code == 422

    ok_bulk_assign = client_a.post(
        "/api/v1/threats/bulk",
        headers={"X-CSRF-Token": csrf_a},
        json={"ids": [str(t3_id)], "action": "assign", "value": str(lead_id)},
    )
    assert ok_bulk_assign.status_code == 200
    assert ok_bulk_assign.json()["updated_count"] == 1

    ok_bulk_due = client_a.post(
        "/api/v1/threats/bulk",
        headers={"X-CSRF-Token": csrf_a},
        json={"ids": [str(t3_id)], "action": "set_due_date", "value": due},
    )
    assert ok_bulk_due.status_code == 200

    ok_bulk_state = client_a.post(
        "/api/v1/threats/bulk",
        headers={"X-CSRF-Token": csrf_a},
        json={"ids": [str(t3_id)], "action": "set_state", "value": "accepted"},
    )
    assert ok_bulk_state.status_code == 200
    assert ok_bulk_state.json()["updated_ids"] == [str(t3_id)]

    for q in [
        f"filter[state]=accepted&filter[assignee]={lead_id}",
        "filter[risk]=high&filter[layer]=operations&filter[verification]=plausible",
        "sort=risk_score",
        "sort=-confidence",
        "sort=created_at",
        "sort=-created_at",
    ]:
        assert client_a.get(f"/api/v1/versions/{ver_id}/threats?{q}").status_code == 200

    assert (
        client_a.patch(
            f"/api/v1/threats/{t3_id}",
            headers={"X-CSRF-Token": csrf_a},
            json={"clear_assignee": True},
        ).json()["assignee"]
        is None
    )

    # 7. Requirements CRUD (FR-R-6)
    req_create = client_a.post(
        f"/api/v1/projects/{proj_id}/requirements",
        headers={"X-CSRF-Token": csrf_a},
        json={
            "threat_id": str(t3_id),
            "title": "Emit immutable security audit logs",
            "body": "Log actor, action, and timestamp for admin mutations.",
            "standard_ref": "NIST AU-2",
            "owner": str(analyst_id),
            "due_date": due,
        },
    )
    assert req_create.status_code == 201
    req_id = req_create.json()["id"]

    req_patch = client_a.patch(
        f"/api/v1/projects/{proj_id}/requirements",
        headers={"X-CSRF-Token": csrf_a},
        json={
            "requirement_id": req_id,
            "title": "Emit signed security audit logs",
            "body": "Updated requirement body.",
            "standard_ref": "NIST AU-9",
            "status": "done",
            "owner": str(lead_id),
            "due_date": exp_on,
        },
    )
    assert req_patch.status_code == 200
    assert req_patch.json()["status"] == "done"
    assert req_patch.json()["owner"] == str(lead_id)

    req_list = client_a.get(f"/api/v1/projects/{proj_id}/requirements")
    assert req_list.status_code == 200
    assert len(req_list.json()["items"]) == 1

    # Verify audit entries written for all lifecycle mutations
    with tenant_session(factory, tenant.tenant_a) as session:
        actions = {row.action for row in session.scalars(select(AuditLogORM)).all()}
        assert "threat.updated" in actions
        assert "threat.risk_accepted" in actions
        assert "threat.commented" in actions
        assert "threat.bulk_updated" in actions
        assert "requirement.created" in actions
        assert "requirement.updated" in actions
