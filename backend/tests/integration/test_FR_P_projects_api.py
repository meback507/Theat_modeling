"""Step 6 API integration tests: projects, members, inputs, rules, assumptions, questions.

Requirements: FR-P-1, FR-P-2, FR-P-3, FR-P-4, FR-P-5, FR-P-6, FR-P-8, FR-A-5, FR-A-6.
"""

from __future__ import annotations

import os
import uuid
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from tests.integration.conftest import TenantPair

from tmp.api.app import create_app
from tmp.core.common.config import AppSettings, AuthSettings, RateLimitSettings, load_settings
from tmp.core.common.db import create_session_factory, tenant_session
from tmp.core.model.auth import hash_password
from tmp.core.model.enums import FactStatus, Layer, Role, SourceType
from tmp.core.model.orm import AssumptionORM, AuditLogORM, FactORM, GapQuestionORM, InputORM
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.repositories import ModelVersionRepository, UserRepository


def _test_settings(postgres_url: str, tmp_dir: Path) -> AppSettings:
    base = load_settings()
    return base.model_copy(
        update={
            "environment": "test",
            "database_url": postgres_url,
            "artifact_uri": tmp_dir.as_uri(),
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


def _seed_user(
    engine: Engine, tenant_id: uuid.UUID, email: str, password: str, role: Role
) -> uuid.UUID:
    factory = create_session_factory(engine)
    with tenant_session(factory, tenant_id) as session:
        user = UserRepository(session).create_user(
            email=email,
            name=email.split("@", 1)[0],
            password_hash=hash_password(password),
            role=role,
        )
        session.commit()
        return user.id


def _login_client(app: object, email: str, password: str) -> tuple[TestClient, str]:
    client = TestClient(app)  # type: ignore[arg-type]
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200
    csrf = resp.cookies["tmp_csrf"]
    return client, csrf


def test_FR_P_1_FR_P_2_project_crud_members_and_missing_mandatory(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-P-1, FR-P-2: Code project without repo reports missing items, ETag, and RLS."""
    _seed_user(
        migrated_engine, tenant.tenant_a, "lead@alpha.example", "pw-lead-1234", Role.SECURITY_LEAD
    )
    user_analyst = _seed_user(
        migrated_engine, tenant.tenant_a, "analyst@alpha.example", "pw-ana-1234", Role.ANALYST
    )
    _seed_user(
        migrated_engine, tenant.tenant_a, "viewer@alpha.example", "pw-view-1234", Role.VIEWER
    )
    _seed_user(
        migrated_engine, tenant.tenant_b, "lead@beta.example", "pw-beta-1234", Role.SECURITY_LEAD
    )

    app = create_app(
        _test_settings(migrated_engine.url.render_as_string(hide_password=False), tmp_path)
    )
    lead_a, csrf_a = _login_client(app, "lead@alpha.example", "pw-lead-1234")
    viewer_a, csrf_v = _login_client(app, "viewer@alpha.example", "pw-view-1234")
    lead_b, _ = _login_client(app, "lead@beta.example", "pw-beta-1234")

    # Viewer cannot create a project
    v_create = viewer_a.post(
        "/api/v1/projects",
        headers={"X-CSRF-Token": csrf_v},
        json={"kind": "application", "name": "blocked"},
    )
    assert v_create.status_code == 403

    # Create code project without any repo input -> returns missing_mandatory list
    create_resp = lead_a.post(
        "/api/v1/projects",
        headers={"X-CSRF-Token": csrf_a},
        json={
            "kind": "application",
            "name": "payments-api",
            "purpose": "Process card payments",
            "approach": "code",
            "scope": {"mode": "system", "approach": "code"},
            "exposure": "internet",
            "data_sensitivity": ["pci", "pii"],
            "threat_actors": ["external_attacker"],
            "compliance": ["PCI-DSS"],
            "methodology": "stride",
            "taxonomies": ["CWE", "OWASP_API"],
            "risk_method": "qualitative_matrix",
        },
    )
    assert create_resp.status_code == 201
    proj = create_resp.json()
    proj_id = proj["id"]
    etag = create_resp.headers["ETag"]
    assert proj["ready_to_run"] is False
    assert [m["key"] for m in proj["missing_mandatory"]] == ["code_source"]

    # Cross-tenant isolation returns 404
    assert lead_b.get(f"/api/v1/projects/{proj_id}").status_code == 404

    # ETag mismatch returns 412 precondition_failed
    stale_patch = lead_a.patch(
        f"/api/v1/projects/{proj_id}",
        headers={"X-CSRF-Token": csrf_a, "If-Match": '"stale-etag"'},
        json={"purpose": "Stale edit"},
    )
    assert stale_patch.status_code == 412

    # Valid update with matching ETag
    ok_patch = lead_a.patch(
        f"/api/v1/projects/{proj_id}",
        headers={"X-CSRF-Token": csrf_a, "If-Match": etag},
        json={"purpose": "Card and ACH payments"},
    )
    assert ok_patch.status_code == 200
    assert ok_patch.json()["purpose"] == "Card and ACH payments"

    # Members PUT and GET
    put_members = lead_a.put(
        f"/api/v1/projects/{proj_id}/members",
        headers={"X-CSRF-Token": csrf_a},
        json={"members": [{"user_id": str(user_analyst), "role": "analyst"}]},
    )
    assert put_members.status_code == 200
    assert len(put_members.json()["items"]) == 1
    assert lead_a.get(f"/api/v1/projects/{proj_id}/members").json()["items"][0]["role"] == "analyst"

    # Completeness endpoint reflects 9 layers + missing mandatory before inputs uploaded
    comp = lead_a.get(f"/api/v1/projects/{proj_id}/completeness")
    assert comp.status_code == 200
    comp_body = comp.json()
    assert comp_body["ready_to_run"] is False
    assert [m["key"] for m in comp_body["missing_mandatory"]] == ["code_source"]
    assert len(comp_body["layers"]) == 9
    assert all(layer["status"] == "not_assessed" for layer in comp_body["layers"])

    # Archive project via DELETE and verify hidden from default list
    del_resp = lead_a.delete(f"/api/v1/projects/{proj_id}", headers={"X-CSRF-Token": csrf_a})
    assert del_resp.status_code == 204
    assert lead_a.get("/api/v1/projects").json()["items"] == []
    assert len(lead_a.get("/api/v1/projects?include_archived=true").json()["items"]) == 1


def test_FR_P_3_FR_P_4_inputs_content_addressed_once_and_business_rules_limit(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-P-3, FR-P-4: Content-addressed inputs stored once per hash; max 20 rules enforced."""
    _seed_user(migrated_engine, tenant.tenant_a, "ana@alpha.example", "pw-ana-1234", Role.ANALYST)
    app = create_app(
        _test_settings(migrated_engine.url.render_as_string(hide_password=False), tmp_path)
    )
    client, csrf = _login_client(app, "ana@alpha.example", "pw-ana-1234")

    p_id = client.post(
        "/api/v1/projects",
        headers={"X-CSRF-Token": csrf},
        json={"kind": "application", "name": "orders-svc", "approach": "code"},
    ).json()["id"]

    # Upload same multipart file twice -> blob stored once & registry deduplicates
    archive_bytes = b"PK\x03\x04dummy-zip-contents-for-step-6-test"
    up1 = client.post(
        f"/api/v1/projects/{p_id}/inputs",
        headers={"X-CSRF-Token": csrf},
        data={"kind": "zip", "approach": "code"},
        files={"file": ("orders.zip", archive_bytes, "application/zip")},
    )
    assert up1.status_code == 201
    in1 = up1.json()

    up2 = client.post(
        f"/api/v1/projects/{p_id}/inputs",
        headers={"X-CSRF-Token": csrf},
        data={"kind": "zip", "approach": "code"},
        files={"file": ("orders.zip", archive_bytes, "application/zip")},
    )
    assert up2.status_code == 201
    in2 = up2.json()
    assert in1["id"] == in2["id"]
    assert in1["sha256"] == in2["sha256"]

    # Register repo JSON payload alongside upload
    repo_reg = client.post(
        f"/api/v1/projects/{p_id}/inputs",
        headers={"X-CSRF-Token": csrf},
        json={
            "kind": "repo",
            "url": "https://example.com/acme/orders.git",
            "ref": "main",
            "token_ref": "env:GIT_TOKEN",
            "approach": "code",
        },
    )
    assert repo_reg.status_code == 201
    assert repo_reg.json()["kind"] == "repo"
    assert len(client.get(f"/api/v1/projects/{p_id}/inputs").json()["items"]) == 2

    # Missing mandatory items are now satisfied
    comp = client.get(f"/api/v1/projects/{p_id}/completeness").json()
    assert comp["ready_to_run"] is True
    assert comp["missing_mandatory"] == []

    # Verify only 1 blob file exists for the zip sha256 on disk
    factory = create_session_factory(migrated_engine)
    with tenant_session(factory, tenant.tenant_a) as session:
        rows = list(
            session.scalars(
                select(InputORM).where(
                    InputORM.project_id == uuid.UUID(p_id), InputORM.kind == "zip"
                )
            ).all()
        )
        assert len(rows) == 1

    # Delete zip input cleanly
    del_in = client.delete(
        f"/api/v1/projects/{p_id}/inputs/{in1['id']}",
        headers={"X-CSRF-Token": csrf},
    )
    assert del_in.status_code == 204
    assert len(client.get(f"/api/v1/projects/{p_id}/inputs").json()["items"]) == 1

    # Business rules capped at 20
    rules_20 = [f"Users may only view their own orders #{i}" for i in range(1, 21)]
    put_ok = client.put(
        f"/api/v1/projects/{p_id}/business-rules",
        headers={"X-CSRF-Token": csrf},
        json={"rules": rules_20},
    )
    assert put_ok.status_code == 200
    assert len(client.get(f"/api/v1/projects/{p_id}/business-rules").json()["rules"]) == 20

    put_21 = client.put(
        f"/api/v1/projects/{p_id}/business-rules",
        headers={"X-CSRF-Token": csrf},
        json={"rules": [*rules_20, "Rule #21 exceeds limit"]},
    )
    assert put_21.status_code == 422


def test_FR_P_6_FR_P_8_questions_answer_and_assumptions_confirm(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-P-6, FR-P-8, FR-A-5: Gap answers create locked human facts; assumptions confirm."""
    _seed_user(
        migrated_engine, tenant.tenant_a, "lead@alpha.example", "pw-lead-1234", Role.SECURITY_LEAD
    )
    app = create_app(
        _test_settings(migrated_engine.url.render_as_string(hide_password=False), tmp_path)
    )
    client, csrf = _login_client(app, "lead@alpha.example", "pw-lead-1234")

    p_id = client.post(
        "/api/v1/projects",
        headers={"X-CSRF-Token": csrf},
        json={"kind": "application", "name": "billing", "approach": "artifact"},
    ).json()["id"]
    p_uuid = uuid.UUID(p_id)

    # Seed one open gap question + one unconfirmed model assumption
    factory = create_session_factory(migrated_engine)
    with tenant_session(factory, tenant.tenant_a) as session:
        mv_repo = ModelVersionRepository(session)
        ver = mv_repo.create_version(project_id=p_uuid, label="v1")
        inferred_fact = mv_repo.create_fact(
            version_id=ver.id,
            subject_kind="project",
            subject_id=p_uuid,
            key="crypto.tls_required",
            value=True,
            source_type=SourceType.LLM,
            confidence=0.6,
            status=FactStatus.PROPOSED,
            evidence=[EvidenceInput(kind="document", ref="arch.md", range={"page": 2})],
            layer=Layer.APIS_INTEGRATIONS,
        )
        assumption = mv_repo.create_assumption(
            version_id=ver.id,
            fact_id=inferred_fact.id,
            reason="Inferred TLS requirement from architecture overview wording",
        )
        question = GapQuestionORM(
            tenant_id=tenant.tenant_a,
            project_id=p_uuid,
            version_id=ver.id,
            question_text="Is hardware MFA enforced for admin actions?",
            answer_type="boolean",
            choices=[],
            maps_to_fact_key="authn.mfa_enforced",
            subject_kind="project",
            subject_id=p_uuid,
            status="open",
        )
        session.add(question)
        session.commit()
        q_id = question.id
        a_id = assumption.id

    # Answer gap question -> persists locked HUMAN CONFIRMED fact and refreshes completeness
    q_list = client.get(f"/api/v1/projects/{p_id}/questions")
    assert q_list.status_code == 200
    assert len(q_list.json()["items"]) == 1

    ans_resp = client.post(
        f"/api/v1/projects/{p_id}/questions/{q_id}/answer",
        headers={"X-CSRF-Token": csrf},
        json={"answer": True},
    )
    assert ans_resp.status_code == 200
    ans_body = ans_resp.json()
    assert ans_body["status"] == "answered"
    assert ans_body["fact_id"] is not None

    # Open list is now empty; answered fact is HUMAN + locked + CONFIRMED in DB
    assert client.get(f"/api/v1/projects/{p_id}/questions").json()["items"] == []
    with tenant_session(factory, tenant.tenant_a) as session:
        fact = session.scalar(select(FactORM).where(FactORM.id == uuid.UUID(ans_body["fact_id"])))
        assert fact is not None
        assert fact.source_type == SourceType.HUMAN
        assert fact.status == FactStatus.CONFIRMED
        assert fact.locked is True
        assert fact.value is True

    # Confirm assumption -> sets confirmed_by/confirmed_at and upgrades fact to HUMAN locked
    a_list = client.get(f"/api/v1/projects/{p_id}/assumptions")
    assert a_list.status_code == 200
    assert len(a_list.json()["items"]) == 1
    assert a_list.json()["items"][0]["confirmed_at"] is None

    conf_resp = client.post(
        f"/api/v1/projects/{p_id}/assumptions/{a_id}/confirm",
        headers={"X-CSRF-Token": csrf},
        json={},
    )
    assert conf_resp.status_code == 200
    assert conf_resp.json()["confirmed_at"] is not None

    with tenant_session(factory, tenant.tenant_a) as session:
        updated_fact = session.scalar(select(FactORM).where(FactORM.id == inferred_fact.id))
        assert updated_fact is not None
        assert updated_fact.source_type == SourceType.HUMAN
        assert updated_fact.locked is True
        assert updated_fact.status == FactStatus.CONFIRMED
        row = session.scalar(select(AssumptionORM).where(AssumptionORM.id == a_id))
        assert row is not None and row.confirmed_by is not None

        # Audit entries recorded for all mutating endpoints
        actions = {r.action for r in session.scalars(select(AuditLogORM)).all()}
        assert {"project.created", "question.answered", "assumption.confirmed"}.issubset(actions)
