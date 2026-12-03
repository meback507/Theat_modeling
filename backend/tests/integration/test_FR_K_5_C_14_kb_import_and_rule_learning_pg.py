"""Step 35 PostgreSQL integration tests: KB import dry-run diff & rule learning workflow.

Requirements: FR-K-5, FR-C-14, FR-A-3, FR-A-5, FR-A-6, NFR-14.
"""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from psycopg.errors import CheckViolation, InsufficientPrivilege
from sqlalchemy import Engine, select, text
from sqlalchemy.exc import IntegrityError, ProgrammingError
from tests.integration.conftest import TenantPair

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
from tmp.core.common.db import create_session_factory, system_session, tenant_session
from tmp.core.kb.orm import KBItemORM, KBMappingORM, KBSourceORM
from tmp.core.llm.providers import ProviderRequest, ProviderResponse
from tmp.core.model.auth import hash_password
from tmp.core.model.enums import FactStatus, Layer, Role, SourceType
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.repositories import (
    ModelVersionRepository,
    ProjectRepository,
    RunRepository,
    UserRepository,
)
from tmp.engine.candidates import generate_candidates_for_run

REPO_ROOT = Path(__file__).resolve().parents[3]


class _RuleProposeFakeProvider:
    def __init__(self, response_payload: dict[str, object]) -> None:
        self._payload = response_payload
        self.calls: list[ProviderRequest] = []

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.calls.append(request)
        return ProviderResponse(
            content=json.dumps(self._payload),
            tokens_in=80,
            tokens_out=150,
            model="reasoning-stub",
        )


def _settings(postgres_url: str, tmp_dir: Path, *, rule_learning: bool = False) -> AppSettings:
    base = load_settings()
    jc = {
        k: LLMJobClassConfig(
            provider="primary", model="reasoning-stub", max_tokens=2000, temperature=0.0
        )
        for k in ("extraction", "reasoning", "vision", "reporting")
    }
    return base.model_copy(
        update={
            "environment": "test",
            "database_url": postgres_url,
            "artifact_uri": (tmp_dir / "artifacts").as_uri(),
            "features": FeatureFlags(rule_learning=rule_learning),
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
            "llm": LLMSettings(
                redaction_required=True,
                log_mode="metadata_only",
                providers=[{"name": "primary", "kind": "mock", "redaction_required": True}],
                job_classes=jc,
            ),
        }
    )


def _login(client: TestClient, email: str, password: str) -> str:
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.cookies["tmp_csrf"]


def test_FR_K_5_kb_import_dry_run_apply_rollback_and_rbac_pg(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-K-5: Admin dry-run previews diff with 0 writes; apply/rollback are reversible."""
    factory = create_session_factory(migrated_engine)
    db_url = migrated_engine.url.render_as_string(hide_password=False)
    settings = _settings(db_url, tmp_path)

    with tenant_session(factory, tenant.tenant_a) as session:
        repo = UserRepository(session)
        repo.create_user(
            email="admin-kb@alpha.example",
            name="Admin",
            password_hash=hash_password("pw-admin-123"),
            role=Role.ADMIN,
        )
        repo.create_user(
            email="analyst-kb@alpha.example",
            name="Analyst",
            password_hash=hash_password("pw-analyst-123"),
            role=Role.ANALYST,
        )
        session.commit()

    app = create_app(settings)
    admin_client = TestClient(app)
    analyst_client = TestClient(app)
    admin_csrf = _login(admin_client, "admin-kb@alpha.example", "pw-admin-123")
    analyst_csrf = _login(analyst_client, "analyst-kb@alpha.example", "pw-analyst-123")

    bundle_v1 = {
        "bundles": [
            {
                "source": {
                    "id": "ORG-KB",
                    "name": "Org Catalog",
                    "version": "1.0.0",
                    "license": "Apache-2.0",
                },
                "items": [
                    {"code": "ORG-1", "title": "Original Rule One", "body": {"summary": "v1"}},
                    {"code": "ORG-2", "title": "To Be Removed", "body": {"summary": "legacy"}},
                ],
                "mappings": [
                    {
                        "from_source": "ORG-KB",
                        "from_code": "ORG-1",
                        "to_source": "CWE",
                        "to_code": "CWE-285",
                        "kind": "maps_to",
                    }
                ],
            }
        ],
        "dry_run": False,
    }
    # Non-admin must receive 403
    r_denied = analyst_client.post(
        "/api/v1/kb/import", headers={"X-CSRF-Token": analyst_csrf}, json=bundle_v1
    )
    assert r_denied.status_code == 403

    # Apply v1 -> rollback new source removes it completely -> re-apply v1
    r_v1_init = admin_client.post(
        "/api/v1/kb/import", headers={"X-CSRF-Token": admin_csrf}, json=bundle_v1
    )
    assert r_v1_init.status_code == 200, r_v1_init.text
    v1_init_rev = r_v1_init.json()["revision_id"]
    assert v1_init_rev is not None
    r_v1_rb = admin_client.post(
        "/api/v1/kb/import/rollback",
        headers={"X-CSRF-Token": admin_csrf},
        json={"revision_id": v1_init_rev},
    )
    assert r_v1_rb.status_code == 200
    assert (
        admin_client.post(
            "/api/v1/kb/import/rollback",
            headers={"X-CSRF-Token": admin_csrf},
            json={"revision_id": v1_init_rev},
        ).status_code
        == 409
    )

    r_v1 = admin_client.post(
        "/api/v1/kb/import", headers={"X-CSRF-Token": admin_csrf}, json=bundle_v1
    )
    assert r_v1.status_code == 200, r_v1.text
    v1_body = r_v1.json()
    assert v1_body["applied"] is True
    assert v1_body["diffs"][0]["items_added"] == ["ORG-1", "ORG-2"]

    # Dry-run v2: updates ORG-1, adds ORG-3, removes ORG-2, updates mapping
    bundle_v2_req = {
        "bundles": [
            {
                "source": {
                    "id": "ORG-KB",
                    "name": "Org Catalog",
                    "version": "2.0.0",
                    "license": "Apache-2.0",
                },
                "items": [
                    {"code": "ORG-1", "title": "Updated Rule One", "body": {"summary": "v2"}},
                    {"code": "ORG-3", "title": "New Control Three", "body": {"summary": "new"}},
                ],
                "mappings": [
                    {
                        "from_source": "ORG-KB",
                        "from_code": "ORG-3",
                        "to_source": "CWE",
                        "to_code": "CWE-770",
                        "kind": "maps_to",
                    }
                ],
            }
        ],
        "dry_run": True,
    }
    r_dry = admin_client.post(
        "/api/v1/kb/import", headers={"X-CSRF-Token": admin_csrf}, json=bundle_v2_req
    )
    assert r_dry.status_code == 200, r_dry.text
    dry_body = r_dry.json()
    assert dry_body["applied"] is False
    assert dry_body["revision_id"] is None
    diff = dry_body["diffs"][0]
    assert diff["previous_version"] == "1.0.0"
    assert diff["incoming_version"] == "2.0.0"
    assert diff["items_added"] == ["ORG-3"]
    assert diff["items_updated"] == ["ORG-1"]
    assert diff["items_removed"] == ["ORG-2"]
    assert diff["mappings_added_count"] == 1
    assert diff["mappings_removed_count"] == 1

    # DB MUST remain at 1.0.0 after dry_run=true!
    with system_session(factory) as sys_sess:
        src = sys_sess.scalar(select(KBSourceORM).where(KBSourceORM.id == "ORG-KB"))
        assert src is not None and src.version == "1.0.0"
        codes = {
            i.code
            for i in sys_sess.scalars(
                select(KBItemORM).where(KBItemORM.source_id == "ORG-KB")
            ).all()
        }
        assert codes == {"ORG-1", "ORG-2"}

    # Apply v2 then roll back
    bundle_v2_req["dry_run"] = False
    r_v2 = admin_client.post(
        "/api/v1/kb/import", headers={"X-CSRF-Token": admin_csrf}, json=bundle_v2_req
    )
    assert r_v2.status_code == 200
    v2_rev_id = r_v2.json()["revision_id"]
    assert v2_rev_id is not None

    with system_session(factory) as sys_sess:
        codes = {
            i.code
            for i in sys_sess.scalars(
                select(KBItemORM).where(KBItemORM.source_id == "ORG-KB")
            ).all()
        }
        assert codes == {"ORG-1", "ORG-3"}

    r_rb = admin_client.post(
        "/api/v1/kb/import/rollback",
        headers={"X-CSRF-Token": admin_csrf},
        json={"revision_id": v2_rev_id},
    )
    assert r_rb.status_code == 200, r_rb.text
    assert r_rb.json()["applied"] is True

    with system_session(factory) as sys_sess:
        src = sys_sess.scalar(select(KBSourceORM).where(KBSourceORM.id == "ORG-KB"))
        assert src is not None and src.version == "1.0.0"
        codes = {
            i.code
            for i in sys_sess.scalars(
                select(KBItemORM).where(KBItemORM.source_id == "ORG-KB")
            ).all()
        }
        assert codes == {"ORG-1", "ORG-2"}
        maps = sys_sess.scalars(
            select(KBMappingORM).where(KBMappingORM.from_source == "ORG-KB")
        ).all()
        assert len(maps) == 1 and maps[0].from_code == "ORG-1"

    # Audit log recorded import & rollback
    r_audit = admin_client.get("/api/v1/audit?action=kb.imported")
    assert r_audit.status_code == 200 and r_audit.json()["total"] >= 2


def test_FR_C_14_rule_learning_drafts_rls_approval_gate_and_execution_pg(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-C-14: Feature-flagged drafts stay blocked until tested & approved; PG RLS."""
    factory = create_session_factory(migrated_engine)
    db_url = migrated_engine.url.render_as_string(hide_password=False)

    # 1. Feature flag OFF returns 404
    with tenant_session(factory, tenant.tenant_a) as session:
        repo = UserRepository(session)
        lead_a = repo.create_user(
            email="lead-rl@alpha.example",
            name="Lead",
            password_hash=hash_password("pw-lead-1234"),
            role=Role.SECURITY_LEAD,
        )
        repo.create_user(
            email="analyst-rl@alpha.example",
            name="Analyst",
            password_hash=hash_password("pw-analyst-1234"),
            role=Role.ANALYST,
        )
        session.commit()
        lead_a_id = lead_a.id

    app_off = create_app(_settings(db_url, tmp_path, rule_learning=False))
    c_off = TestClient(app_off)
    csrf_off = _login(c_off, "lead-rl@alpha.example", "pw-lead-1234")
    assert c_off.get("/api/v1/rules/drafts").status_code == 404
    assert (
        c_off.post(
            "/api/v1/rules/drafts/propose",
            headers={"X-CSRF-Token": csrf_off},
            json={
                "fact_key": "http.webhook_signature_verified",
                "evidence_ref": "app/hook.py",
                "evidence_excerpt": "def hook(): pass",
            },
        ).status_code
        == 404
    )

    # 2. Feature flag ON: propose failing-test rule -> reject approve -> test -> approve -> run!
    bad_rule_yaml = """
id: LEARN-WEBHOOK-001
version: 1
pack: learned
title: Unverified incoming webhook signature
layer: apis_integrations
applies_to:
  node_type: entry_point
  where:
    - fact: deploy.exposure
      in: [internet, partner]
requires_facts:
  - http.webhook_signature_verified
condition:
  all:
    - fact: http.webhook_signature_verified
      is: [false, unknown]
unknown_handling: emit_with_needs_info
severity_hint: high
weakness_class: unverified_webhook_origin
attack_vector: forged_webhook_payload
tags:
  - {scheme: STRIDE, code: S}
  - {scheme: CWE, code: CWE-345}
scenario_template: >
  External attacker sends forged webhook requests to {entry_point.name}.
mitigation_refs: [ASVS-13.1.3]
test_hints: [hmac_webhook_signature_test]
""".strip()

    provider = _RuleProposeFakeProvider(
        {
            "rule_yaml": bad_rule_yaml,
            "positive_cases": [
                {
                    "name": "missing webhook verification emits",
                    "graph": {
                        "nodes": [
                            {
                                "stable_key": "ep:hook",
                                "type": "entry_point",
                                "name": "POST /webhook",
                            }
                        ],
                        "facts": [
                            {"subject": "ep:hook", "key": "deploy.exposure", "value": "internet"},
                            {
                                "subject": "ep:hook",
                                "key": "http.webhook_signature_verified",
                                "value": False,
                                "searched": ["hmac"],
                            },
                        ],
                    },
                    "expect": {"emitted": 1},
                }
            ],
            "negative_cases": [
                {
                    "name": "intentional failing negative expects 0 on vulnerable graph",
                    "graph": {
                        "nodes": [
                            {
                                "stable_key": "ep:hook",
                                "type": "entry_point",
                                "name": "POST /webhook",
                            }
                        ],
                        "facts": [
                            {"subject": "ep:hook", "key": "deploy.exposure", "value": "internet"},
                            {
                                "subject": "ep:hook",
                                "key": "http.webhook_signature_verified",
                                "value": False,
                                "searched": ["hmac"],
                            },
                        ],
                    },
                    "expect": {"emitted": 0},
                }
            ],
            "evidence_ids": ["E1"],
            "rationale": "Detected custom webhook handler without HMAC verification.",
        }
    )

    app_on = create_app(_settings(db_url, tmp_path, rule_learning=True))
    app_on.state.runtime.llm_provider_override = provider
    lead_c = TestClient(app_on)
    analyst_c = TestClient(app_on)
    lead_csrf = _login(lead_c, "lead-rl@alpha.example", "pw-lead-1234")
    analyst_csrf = _login(analyst_c, "analyst-rl@alpha.example", "pw-analyst-1234")

    r_prop = lead_c.post(
        "/api/v1/rules/drafts/propose",
        headers={"X-CSRF-Token": lead_csrf},
        json={
            "fact_key": "http.webhook_signature_verified",
            "evidence_ref": "app/hook.py",
            "evidence_excerpt": "@app.post('/webhook')\ndef webhook():\n  return 'ok'",
        },
    )
    assert r_prop.status_code == 201, r_prop.text
    draft = r_prop.json()
    draft_id = draft["id"]
    assert draft["status"] == "draft"
    assert draft["tests_passed"] is False

    # Cannot approve when tests failed!
    r_bad_approve = lead_c.post(
        f"/api/v1/rules/drafts/{draft_id}/review",
        headers={"X-CSRF-Token": lead_csrf},
        json={"approve": True},
    )
    assert r_bad_approve.status_code in {400, 422}

    # Build a small project version/run and assert the unapproved rule does NOT fire yet
    with tenant_session(factory, tenant.tenant_a) as session:
        proj = ProjectRepository(session).create_project(
            kind="application", name="hook-svc", created_by=lead_a_id
        )
        run = RunRepository(session).create_run(
            project_id=proj.id, approach="code", config={}, created_by=lead_a_id
        )
        mrepo = ModelVersionRepository(session)
        ver = mrepo.create_version(project_id=proj.id, run_id=run.id, label="v1")
        ep = mrepo.create_node(
            version_id=ver.id,
            stable_key="app.http_endpoint:POST /webhook",
            type="entry_point",
            name="POST /webhook",
            content_hash="h1",
            layer=Layer.APIS_INTEGRATIONS,
        )
        mrepo.create_fact(
            version_id=ver.id,
            subject_kind="node",
            subject_id=ep.id,
            key="deploy.exposure",
            value="internet",
            source_type=SourceType.DETERMINISTIC,
            confidence=0.9,
            status=FactStatus.CONFIRMED,
            evidence=[EvidenceInput(kind="file", ref="app/hook.py")],
        )
        mrepo.create_fact(
            version_id=ver.id,
            subject_kind="node",
            subject_id=ep.id,
            key="http.webhook_signature_verified",
            value=False,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.85,
            status=FactStatus.PROPOSED,
            searched=["hmac"],
            evidence=[EvidenceInput(kind="file", ref="app/hook.py")],
        )
        session.commit()
        run_id, ver_id = run.id, ver.id

    with tenant_session(factory, tenant.tenant_a) as session:
        pre_res = generate_candidates_for_run(
            session=session,
            run_id=run_id,
            version_id=ver_id,
            include_learned_rules=True,
        )
        assert not any(c.rule_id == "LEARN-WEBHOOK-001" for c in pre_res.candidates)
        session.rollback()

    # Run tests with corrected negative snippet -> passes -> still 'tested', NOT 'approved'
    r_test = lead_c.post(
        f"/api/v1/rules/drafts/{draft_id}/test",
        headers={"X-CSRF-Token": lead_csrf},
        json={
            "negative_cases": [
                {
                    "name": "verified webhook signature emits nothing",
                    "graph": {
                        "nodes": [
                            {
                                "stable_key": "ep:hook",
                                "type": "entry_point",
                                "name": "POST /webhook",
                            }
                        ],
                        "facts": [
                            {"subject": "ep:hook", "key": "deploy.exposure", "value": "internet"},
                            {
                                "subject": "ep:hook",
                                "key": "http.webhook_signature_verified",
                                "value": True,
                            },
                        ],
                    },
                    "expect": {"emitted": 0},
                }
            ]
        },
    )
    assert r_test.status_code == 200, r_test.text
    assert r_test.json()["tests_passed"] is True
    assert r_test.json()["status"] == "tested"

    # Analyst cannot approve draft rules (403)
    assert (
        analyst_c.post(
            f"/api/v1/rules/drafts/{draft_id}/review",
            headers={"X-CSRF-Token": analyst_csrf},
            json={"approve": True},
        ).status_code
        == 403
    )

    # DB CHECK rejects forcing status='approved' when tests_passed=false or approved_by IS NULL
    with pytest.raises((IntegrityError, ProgrammingError)) as exc_info:
        with tenant_session(factory, tenant.tenant_a) as session:
            session.execute(
                text(
                    "UPDATE draft_rules SET status = 'approved', approved_by = NULL WHERE id = :did"
                ),
                {"did": uuid.UUID(draft_id)},
            )
            session.commit()
    assert isinstance(exc_info.value.orig, (CheckViolation, InsufficientPrivilege))

    # Security Lead approves -> now candidate generation emits LEARN-WEBHOOK-001 for Tenant A
    r_ok = lead_c.post(
        f"/api/v1/rules/drafts/{draft_id}/review",
        headers={"X-CSRF-Token": lead_csrf},
        json={"approve": True},
    )
    assert r_ok.status_code == 200, r_ok.text
    assert r_ok.json()["status"] == "approved"

    with tenant_session(factory, tenant.tenant_a) as session:
        post_res = generate_candidates_for_run(
            session=session,
            run_id=run_id,
            version_id=ver_id,
            include_learned_rules=True,
        )
        assert any(c.rule_id == "LEARN-WEBHOOK-001" for c in post_res.candidates)
        session.commit()

    # Tenant B cannot see Tenant A's draft_rules (RLS)
    with tenant_session(factory, tenant.tenant_b) as session_b:
        rows_b = session_b.execute(text("SELECT id FROM draft_rules")).all()
        assert rows_b == []

    # List drafts & exercise rejection workflow cleanly
    listed = lead_c.get("/api/v1/rules/drafts").json()["items"]
    assert len(listed) == 1 and listed[0]["id"] == draft_id
    r_rej = lead_c.post(
        f"/api/v1/rules/drafts/{draft_id}/review",
        headers={"X-CSRF-Token": lead_csrf},
        json={"approve": False, "reason": "Superseded"},
    )
    assert r_rej.status_code == 200 and r_rej.json()["status"] == "rejected"
