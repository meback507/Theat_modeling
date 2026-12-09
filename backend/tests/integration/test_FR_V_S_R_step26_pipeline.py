"""Step 26 TDD integration tests: extra verification, rules-only, settings, retention, lifecycle.

Requirements: FR-V-4, FR-V-5, FR-V-8, FR-L-8, FR-S-1, FR-S-2,
FR-R-3, FR-R-5, FR-R-8, FR-A-5, FR-A-6.
"""

from __future__ import annotations

import datetime as dt
import io
import json
import os
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from tests.integration.conftest import TenantPair, list_public_tables

from tmp.api.app import create_app
from tmp.core.common.config import AppSettings, AuthSettings, RateLimitSettings, load_settings
from tmp.core.common.db import create_session_factory, tenant_session
from tmp.core.common.ids import uuid7
from tmp.core.common.migrations import downgrade_database, upgrade_database
from tmp.core.common.storage import FilesystemArtifactStore
from tmp.core.llm.orm import LLMCallORM
from tmp.core.llm.providers import LLMProvider, ProviderRequest, ProviderResponse
from tmp.core.llm.repositories import LLMCallRepository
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
from tmp.core.model.notifications import (
    NotificationService,
    RecordedWebhookDispatcher,
    verify_webhook_signature,
)
from tmp.core.model.orm import (
    AuditLogORM,
    EvidenceORM,
    ExportORM,
    GateItemORM,
    InputORM,
    NotificationORM,
    RequirementORM,
    RunORM,
    RunStageORM,
    SuppressionCandidateORM,
    ThreatORM,
    ThreatTagORM,
)
from tmp.core.model.platform_settings import PlatformSettingsService
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.repos_model import ModelVersionRepository
from tmp.core.model.repos_project import ProjectRepository
from tmp.core.model.repos_threat import ThreatRepository
from tmp.core.model.repositories import UserRepository
from tmp.core.model.service import ModelService
from tmp.engine.stage import execute_threat_generation_stage
from tmp.review.service import ReviewService
from tmp.verification.stage import execute_verifying_stage


def _settings_for(postgres_url: str, tmp_dir: Path) -> AppSettings:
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


def _login(client: TestClient, email: str, password: str) -> dict[str, str]:
    res = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    csrf = client.cookies.get("tmp_csrf") or res.cookies.get("tmp_csrf") or ""
    return {"X-CSRF-Token": csrf}


class _ToggleStabilityProvider(LLMProvider):
    """Returns 'yes' at temp<=0.1 and 'no' at higher temp for a target threat key."""

    def __init__(self, *, flip_key: str) -> None:
        self._flip_key = flip_key
        self.calls: list[ProviderRequest] = []

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.calls.append(request)
        if request.prompt_id == "P-VERIFY-THREAT":
            verdict = "yes"
            overall = "verified"
            if self._flip_key in request.user_prompt and request.temperature > 0.2:
                verdict = "no"
                overall = "contradicted"
            return ProviderResponse(
                content=json.dumps(
                    {
                        "overall": overall,
                        "conditions": [
                            {
                                "condition": "Verified threat condition",
                                "verdict": verdict,
                                "evidence_ids": ["E1"],
                                "quote_location": "E1:1-1",
                            }
                        ],
                        "rationale": f"Test verification pass: {overall}",
                    }
                ),
                tokens_in=50,
                tokens_out=25,
                cost_usd=0.001,
            )
        raise AssertionError(f"Unexpected prompt_id: {request.prompt_id}")


def test_step26_migration_0007_tables_and_rls_isolation(
    postgres_url: str,
    migrated_engine: Engine,
    tenant: TenantPair,
) -> None:
    """Step 26 tables apply cleanly, enforce RLS across tenants, and roll back cleanly."""
    tables = list_public_tables(migrated_engine)
    assert "suppression_candidates" in tables
    assert "notifications" in tables

    factory = create_session_factory(migrated_engine)
    with tenant_session(factory, tenant.tenant_a) as sess_a:
        proj = ProjectRepository(sess_a).create_project(kind="application", name="rls-proj")
        sess_a.add(
            SuppressionCandidateORM(
                id=uuid7(),
                tenant_id=tenant.tenant_a,
                project_id=proj.id,
                threat_key="t-rls-1",
                reason="Internal admin only behind VPN",
            )
        )
        sess_a.add(
            NotificationORM(
                id=uuid7(),
                tenant_id=tenant.tenant_a,
                project_id=proj.id,
                event_type="run.completed",
                title="Run finished",
                body="Completed analysis",
                payload={"project_id": str(proj.id)},
            )
        )
        sess_a.commit()

    with tenant_session(factory, tenant.tenant_b) as sess_b:
        assert sess_b.scalars(select(SuppressionCandidateORM)).all() == []
        assert sess_b.scalars(select(NotificationORM)).all() == []

    # Verify rollback cleanly removes 0007 tables
    downgrade_database(postgres_url, include_vuln=False, revision="0006_exports_tests_format")
    try:
        after = list_public_tables(migrated_engine)
        assert "suppression_candidates" not in after
        assert "notifications" not in after
    finally:
        upgrade_database(postgres_url, include_vuln=False)


def test_FR_S_1_FR_L_8_FR_A_5_settings_and_audit_api_rbac(
    postgres_url: str,
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FR-S-1, FR-L-8, FR-A-5: Admin settings CRUD, LLM test, and Lead/Admin audit export."""
    monkeypatch.setenv("TEST_TMP_LLM_KEY", "synthetic-test-key-not-real")
    factory = create_session_factory(migrated_engine)
    with tenant_session(factory, tenant.tenant_a) as session:
        repo = UserRepository(session)
        repo.create_user(
            email="admin@alpha.test",
            name="Admin",
            password_hash=hash_password("AdminPass!123"),
            role=Role.ADMIN,
        )
        lead = repo.create_user(
            email="lead@alpha.test",
            name="Lead",
            password_hash=hash_password("LeadPass!123"),
            role=Role.SECURITY_LEAD,
        )
        analyst = repo.create_user(
            email="analyst@alpha.test",
            name="Analyst",
            password_hash=hash_password("AnalystPass!123"),
            role=Role.ANALYST,
        )
        session.commit()

    with tenant_session(factory, tenant.tenant_b) as sess_b:
        b_admin = UserRepository(sess_b).create_user(
            email="admin@beta.test",
            name="Beta Admin",
            password_hash=hash_password("BetaPass!123"),
            role=Role.ADMIN,
        )
        sess_b.add(
            AuditLogORM(
                tenant_id=tenant.tenant_b,
                actor=b_admin.id,
                action="tenant_b.secret_event",
                target_kind="settings",
                summary={"note": "tenant b only"},
            )
        )
        sess_b.commit()

    cfg = _settings_for(postgres_url, tmp_path)
    app = create_app(settings=cfg)
    app.state.runtime.llm_provider_override = _ToggleStabilityProvider(flip_key="never")

    with TestClient(app) as client:
        # Non-admin denied on settings (even with valid CSRF header)
        a_hdrs = _login(client, "analyst@alpha.test", "AnalystPass!123")
        assert client.get("/api/v1/settings/llm").status_code == 403
        assert (
            client.put(
                "/api/v1/settings/frameworks",
                headers=a_hdrs,
                json={
                    "enabled_methodologies": ["stride"],
                    "default_methodology": "stride",
                    "enabled_taxonomies": ["cwe"],
                },
            ).status_code
            == 403
        )
        assert client.get("/api/v1/audit").status_code == 403

        # Security lead can view/export audit, cannot change admin settings
        _login(client, "lead@alpha.test", "LeadPass!123")
        assert client.get("/api/v1/settings/llm").status_code == 403
        assert client.get("/api/v1/audit").status_code == 200

        # Admin manages LLM, frameworks, retention settings & runs LLM test
        hdrs = _login(client, "admin@alpha.test", "AdminPass!123")
        r_get = client.get("/api/v1/settings/llm")
        assert r_get.status_code == 200
        assert r_get.json()["rules_only_mode"] is True
        assert "llm_threat_context_generation" in r_get.json()["unavailable_capabilities"]

        # Reject raw key leak
        r_bad = client.put(
            "/api/v1/settings/llm",
            headers=hdrs,
            json={
                "providers": [
                    {
                        "name": "primary",
                        "kind": "openai",
                        "api_base": "https://api.openai.com/v1",
                        "api_key_env": "TEST_TMP_LLM_KEY",
                        "api_key": "sk-inline-leak",
                    }
                ]
            },
        )
        assert r_bad.status_code in {400, 422}

        r_put_llm = client.put(
            "/api/v1/settings/llm",
            headers=hdrs,
            json={
                "providers": [
                    {
                        "name": "primary",
                        "kind": "openai_compatible",
                        "api_base": "https://llm.internal/v1",
                        "api_key_env": "TEST_TMP_LLM_KEY",
                        "redaction_required": True,
                    }
                ],
                "job_classes": {
                    "extraction": {
                        "provider": "primary",
                        "model": "qwen-small",
                        "max_tokens": 1500,
                        "temperature": 0.0,
                    },
                    "reasoning": {
                        "provider": "primary",
                        "model": "qwen-large",
                        "max_tokens": 4096,
                        "temperature": 0.2,
                    },
                },
                "log_mode": "metadata_only",
                "redaction_required": True,
                "rules_only": False,
                "stability_sample_size": 2,
            },
        )
        assert r_put_llm.status_code == 200, r_put_llm.text
        llm_body = r_put_llm.json()
        assert llm_body["rules_only_mode"] is False
        assert llm_body["providers"][0]["configured"] is True
        assert "synthetic-test-key-not-real" not in r_put_llm.text

        r_test = client.post("/api/v1/settings/llm/test", headers=hdrs)
        assert r_test.status_code == 200, r_test.text
        assert r_test.json()["ok"] is True
        assert r_test.json()["validation"] == "passed"

        r_fw = client.put(
            "/api/v1/settings/frameworks",
            headers=hdrs,
            json={
                "enabled_methodologies": ["stride", "pasta"],
                "default_methodology": "pasta",
                "enabled_taxonomies": ["cwe", "attack", "owasp_api"],
            },
        )
        assert r_fw.status_code == 200, r_fw.text
        assert r_fw.json()["default_methodology"] == "pasta"
        assert client.get("/api/v1/settings/frameworks").json()["default_methodology"] == "pasta"

        r_ret = client.put(
            "/api/v1/settings/retention",
            headers=hdrs,
            json={
                "inputs_days": 30,
                "llm_prompts_days": 14,
                "audit_log_days": 90,
                "exports_days": 45,
            },
        )
        assert r_ret.status_code == 200, r_ret.text
        assert r_ret.json()["inputs_days"] == 30
        assert client.get("/api/v1/settings/retention").json()["inputs_days"] == 30

        r_risk = client.get("/api/v1/settings/risk")
        assert r_risk.status_code == 200
        assert (
            client.put(
                "/api/v1/settings/risk",
                headers=hdrs,
                json=r_risk.json(),
            ).status_code
            == 200
        )

        # Audit filters & isolation & formula-safe CSV
        r_audit = client.get(
            "/api/v1/audit", params={"action": "settings.llm.updated", "limit": 10}
        )
        assert r_audit.status_code == 200
        audit_items = r_audit.json()["items"]
        assert len(audit_items) >= 1
        assert all(i["action"] == "settings.llm.updated" for i in audit_items)
        assert all(i["action"] != "tenant_b.secret_event" for i in audit_items)

        r_csv = client.get("/api/v1/audit", params={"format": "csv"})
        assert r_csv.status_code == 200
        assert "text/csv" in r_csv.headers["content-type"]
        assert "settings.llm.updated" in r_csv.text
        assert "tenant_b.secret_event" not in r_csv.text
        _ = (lead, analyst)


def test_FR_S_2_retention_policy_prunes_expired_records_only(
    postgres_url: str,
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-S-2: Retention sweep removes expired unconfirmed inputs/LLM/exports/audits safely."""
    factory = create_session_factory(migrated_engine)
    store = FilesystemArtifactStore(artifact_uri=(tmp_path / "artifacts").as_uri())
    settings = _settings_for(postgres_url, tmp_path)
    svc = PlatformSettingsService(
        session_factory=factory,
        settings=settings,
        artifact_store=store,
        llm_pruner=lambda sess, cutoff, dry: (
            LLMCallRepository(sess).count_older_than(cutoff)
            if dry
            else LLMCallRepository(sess).delete_older_than(cutoff)
        ),
    )

    now = dt.datetime.now(dt.UTC)
    old_ts = now - dt.timedelta(days=120)
    fresh_ts = now - dt.timedelta(days=2)

    with tenant_session(factory, tenant.tenant_a) as session:
        user = UserRepository(session).create_user(
            email="ret@alpha.test",
            name="Ret",
            password_hash=hash_password("RetPass!123"),
            role=Role.ADMIN,
        )
        proj = ProjectRepository(session).create_project(
            kind="application", name="ret-app", created_by=user.id
        )
        old_blob = store.put_bytes(tenant_id=tenant.tenant_a, content=b"expired-input")
        old_inp = InputORM(
            id=uuid7(),
            tenant_id=tenant.tenant_a,
            project_id=proj.id,
            kind="zip",
            approach="code",
            sha256=old_blob.sha256,
            size_bytes=old_blob.size_bytes,
            storage_uri=old_blob.storage_uri,
            meta={},
            created_by=user.id,
            created_at=old_ts,
        )
        fresh_inp = InputORM(
            id=uuid7(),
            tenant_id=tenant.tenant_a,
            project_id=proj.id,
            kind="zip",
            approach="code",
            sha256="b" * 64,
            size_bytes=12,
            storage_uri="file:///nonexistent/fresh.bin",
            meta={},
            created_by=user.id,
            created_at=fresh_ts,
        )
        session.add_all([old_inp, fresh_inp])

        old_call = LLMCallRepository(session).record_call(
            run_id=None,
            stage="verifying",
            prompt_id="P-VERIFY-THREAT",
            prompt_version="v1",
            model="test",
            tokens_in=10,
            tokens_out=5,
            cost_usd=0.0001,
            cache_hit=False,
            validation="passed",
            redactions={},
            latency_ms=5,
        )
        old_call.created_at = old_ts

        ver_old = ModelService(session).create_version(project_id=proj.id, label="v-ret")
        exp_old = ExportORM(
            id=uuid7(),
            tenant_id=tenant.tenant_a,
            project_id=proj.id,
            version_id=ver_old.id,
            format="json",
            status="completed",
            options={},
            filename="old.json",
            media_type="application/json",
            sha256="c" * 64,
            size_bytes=2,
            storage_uri="file:///nonexistent/old.json",
            created_by=user.id,
            created_at=old_ts,
        )
        session.add(exp_old)
        old_audit = AuditLogORM(
            tenant_id=tenant.tenant_a,
            actor=user.id,
            action="old.event",
            target_kind="project",
            target_id=proj.id,
            at=old_ts,
        )
        session.add(old_audit)
        session.commit()
        admin_id = user.id
        fresh_id = fresh_inp.id

    svc.update_retention_settings(
        tenant_id=tenant.tenant_a,
        actor_user_id=admin_id,
        inputs_days=60,
        llm_prompts_days=30,
        audit_log_days=90,
        exports_days=60,
    )

    dry = svc.apply_retention_policy(
        tenant_id=tenant.tenant_a, actor_user_id=admin_id, dry_run=True, now=now
    )
    assert dry.dry_run is True
    assert dry.inputs_deleted == 1
    assert dry.llm_calls_deleted == 1
    assert dry.exports_deleted == 1
    assert dry.audit_deleted == 1

    real = svc.apply_retention_policy(
        tenant_id=tenant.tenant_a, actor_user_id=admin_id, dry_run=False, now=now
    )
    assert real.dry_run is False
    assert real.inputs_deleted == 1

    with tenant_session(factory, tenant.tenant_a) as session:
        remaining_inputs = session.scalars(select(InputORM)).all()
        assert [i.id for i in remaining_inputs] == [fresh_id]
        assert len(session.scalars(select(LLMCallORM)).all()) == 0
        assert len(session.scalars(select(ExportORM)).all()) == 0
        actions = [a.action for a in session.scalars(select(AuditLogORM)).all()]
        assert "old.event" not in actions
        assert "retention.sweep.completed" in actions


def test_FR_V_4_5_8_L_8_verification_extras_and_rules_only_run(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-V-4/5/8 & FR-L-8: Conflicts, contradictions, stability sampling & rules-only stage."""
    factory = create_session_factory(migrated_engine)
    store = FilesystemArtifactStore(artifact_uri=(tmp_path / "artifacts").as_uri())
    settings = _settings_for(str(migrated_engine.url), tmp_path)

    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("app/orders.py", "def get_order(order_id):\n    return db.get(order_id)\n")
    stored = store.put_bytes(tenant_id=tenant.tenant_a, content=zbuf.getvalue())

    with tenant_session(factory, tenant.tenant_a) as session:
        user = UserRepository(session).create_user(
            email="sec@alpha.test",
            name="Sec",
            password_hash=hash_password("SecPass!123"),
            role=Role.SECURITY_LEAD,
        )
        proj = ProjectRepository(session).create_project(
            kind="application", name="verify-extra", created_by=user.id
        )
        inp = ProjectRepository(session).create_input(
            project_id=proj.id,
            kind="zip",
            approach="code",
            sha256=stored.sha256,
            size_bytes=stored.size_bytes,
            storage_uri=stored.storage_uri,
            created_by=user.id,
        )
        run = RunORM(
            id=uuid7(),
            tenant_id=tenant.tenant_a,
            project_id=proj.id,
            approach="code",
            status=RunStatus.VERIFYING,
            config={"methodology": "stride", "stability_sample_size": 2},
            created_by=user.id,
        )
        session.add(run)
        session.flush()
        svc = ModelService(session)
        version = svc.create_version(project_id=proj.id, run_id=run.id, label="v1")
        run.result_version_id = version.id

        ep = svc.upsert_node(
            version_id=version.id,
            node_type="app.http_endpoint",
            identity="GET /orders/{id}",
            name="GET /orders/{id}",
            layer=Layer.APIS_INTEGRATIONS,
            evidence=[
                EvidenceInput(
                    kind="file",
                    ref="app/orders.py",
                    range={"start_line": 1, "end_line": 2},
                    input_id=inp.id,
                )
            ],
        )
        # Cross-source conflict + contradiction on same endpoint:
        # deterministic says authn.required=False while openapi fact says authn.required=True,
        # AND authn.mechanism='jwt' contradicts authn.required=False!
        f_code = svc.upsert_fact(
            version_id=version.id,
            subject_kind="node",
            subject_id=ep.id,
            key="authn.required",
            value=False,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.85,
            status=FactStatus.PROPOSED,
            evidence=[
                EvidenceInput(
                    kind="file",
                    ref="app/orders.py",
                    range={"start_line": 1, "end_line": 2},
                    input_id=inp.id,
                )
            ],
            searched=["app/orders.py"],
        ).fact
        f_mech = svc.upsert_fact(
            version_id=version.id,
            subject_kind="node",
            subject_id=ep.id,
            key="authn.mechanism",
            value="jwt",
            source_type=SourceType.DETERMINISTIC,
            confidence=0.85,
            status=FactStatus.PROPOSED,
            evidence=[
                EvidenceInput(
                    kind="file",
                    ref="app/orders.py",
                    range={"start_line": 1, "end_line": 2},
                    input_id=inp.id,
                )
            ],
        ).fact
        f_spec = ModelVersionRepository(session).create_fact(
            version_id=version.id,
            subject_kind="node",
            subject_id=ep.id,
            key="authn.required",
            value=True,
            source_type=SourceType.IMPORTED,
            confidence=0.8,
            status=FactStatus.PROPOSED,
            evidence=[
                EvidenceInput(
                    kind="document",
                    ref="openapi.yaml#/paths/orders",
                    range={"start_line": 1, "end_line": 2},
                )
            ],
        )

        trepo = ThreatRepository(session)
        # Threat 1: clean key subject to stability flip
        t_flip = trepo.create_threat(
            project_id=proj.id,
            version_id=version.id,
            threat_key="t-flip-stability",
            title="Unstable check threat",
            scenario="Check stability flip",
            layer=Layer.APIS_INTEGRATIONS,
            state=ThreatState.PROPOSED,
            verification=VerificationState.PLAUSIBLE,
            confidence=0.8,
            evidence=[
                EvidenceInput(
                    kind="file",
                    ref="app/orders.py",
                    range={"start_line": 1, "end_line": 2},
                    input_id=inp.id,
                )
            ],
            fact_ids=[f_mech.id],
            target_links=[("node", ep.id)],
        )
        # Threat 2: linked to conflicting authn.required fact
        t_conflict = trepo.create_threat(
            project_id=proj.id,
            version_id=version.id,
            threat_key="t-conflict-authn",
            title="Missing authn conflict",
            scenario="Conflict between code and OpenAPI",
            layer=Layer.APIS_INTEGRATIONS,
            state=ThreatState.PROPOSED,
            verification=VerificationState.VERIFIED,
            confidence=0.85,
            evidence=[
                EvidenceInput(
                    kind="file",
                    ref="app/orders.py",
                    range={"start_line": 1, "end_line": 2},
                    input_id=inp.id,
                )
            ],
            fact_ids=[f_code.id, f_spec.id],
            target_links=[("node", ep.id)],
        )
        session.commit()
        run_id = run.id
        flip_id = t_flip.id
        conflict_id = t_conflict.id

    provider = _ToggleStabilityProvider(flip_key="Unstable check threat")
    res = execute_verifying_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run_id,
        input_hash="h_verify",
        provider=provider,
        artifact_store=store,
    )
    assert res.counts["cross_source_conflicts"] >= 1
    assert res.counts["contradictions"] >= 1
    assert res.counts["unstable_threats"] >= 1
    assert "unstable_threats_detected" in res.warnings

    with tenant_session(factory, tenant.tenant_a) as session:
        gates = session.scalars(select(GateItemORM).where(GateItemORM.run_id == run_id)).all()
        reasons = [g.reason for g in gates]
        assert any(r.startswith("cross_source_conflict:authn.required:") for r in reasons)
        assert any(r.startswith("fact_contradiction:authn_required_vs_mechanism:") for r in reasons)

        refreshed_flip = session.get(ThreatORM, flip_id)
        refreshed_conflict = session.get(ThreatORM, conflict_id)
        assert refreshed_flip is not None
        assert refreshed_conflict is not None
        assert refreshed_flip.risk_override.get("stability", {}).get("stable") is False
        assert refreshed_conflict.verification == VerificationState.NEEDS_INFO

    # Rules-only stage check (FR-L-8)
    with tenant_session(factory, tenant.tenant_a) as session:
        proj2 = ProjectRepository(session).create_project(kind="application", name="rules-only-app")
        run2 = RunORM(
            id=uuid7(),
            tenant_id=tenant.tenant_a,
            project_id=proj2.id,
            approach="code",
            status=RunStatus.MODELING,
            config={"methodology": "stride"},
        )
        session.add(run2)
        session.flush()
        svc2 = ModelService(session)
        ver2 = svc2.create_version(project_id=proj2.id, run_id=run2.id, label="v-ro")
        run2.result_version_id = ver2.id
        node2 = svc2.upsert_node(
            version_id=ver2.id,
            node_type="app.http_endpoint",
            identity="GET /public",
            name="GET /public",
            layer=Layer.APIS_INTEGRATIONS,
            evidence=[
                EvidenceInput(kind="file", ref="app.py", range={"start_line": 1, "end_line": 2})
            ],
        )
        svc2.upsert_fact(
            version_id=ver2.id,
            subject_kind="node",
            subject_id=node2.id,
            key="authn.required",
            value=False,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.9,
            status=FactStatus.CONFIRMED,
            evidence=[
                EvidenceInput(kind="file", ref="app.py", range={"start_line": 1, "end_line": 2})
            ],
            searched=["app.py"],
        )
        session.commit()
        run2_id = run2.id

    ro_res = execute_threat_generation_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run2_id,
        input_hash="h_ro",
        provider=None,
    )
    assert "rules_only_mode" in ro_res.warnings
    with tenant_session(factory, tenant.tenant_a) as session:
        r2 = session.get(RunORM, run2_id)
        assert r2 is not None
        assert r2.config["rules_only"]["rules_only_mode"] is True
        assert (
            "llm_threat_context_generation" in r2.config["rules_only"]["unavailable_capabilities"]
        )
        _ = (EvidenceORM, RunStageORM)


def test_FR_R_3_R_5_R_8_suppressions_expiry_tasks_and_signed_notifications(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FR-R-3, FR-R-5, FR-R-8: Rejections record suppressions; expiry creates task + webhook."""
    monkeypatch.setenv("WEBHOOK_HMAC_TEST_SECRET", "webhook-test-signing-key-999")
    factory = create_session_factory(migrated_engine)
    settings = _settings_for(str(migrated_engine.url), tmp_path)
    dispatcher = RecordedWebhookDispatcher()
    settings_svc = PlatformSettingsService(session_factory=factory, settings=settings)
    review_svc = ReviewService(
        session_factory=factory,
        settings=settings,
        webhook_dispatcher=dispatcher,
    )

    with tenant_session(factory, tenant.tenant_a) as session:
        lead = UserRepository(session).create_user(
            email="lead@alpha.test",
            name="Lead",
            password_hash=hash_password("LeadPass!123"),
            role=Role.SECURITY_LEAD,
        )
        owner = UserRepository(session).create_user(
            email="dev@alpha.test",
            name="Dev",
            password_hash=hash_password("DevPass!123"),
            role=Role.ANALYST,
        )
        proj = ProjectRepository(session).create_project(
            kind="application", name="lifecycle-app", created_by=lead.id
        )
        run = RunORM(
            id=uuid7(),
            tenant_id=tenant.tenant_a,
            project_id=proj.id,
            approach="code",
            status=RunStatus.MODELING,
            config={"methodology": "stride"},
            created_by=lead.id,
        )
        session.add(run)
        session.flush()
        svc = ModelService(session)
        ver1 = svc.create_version(project_id=proj.id, run_id=run.id, label="v1")
        ep = svc.upsert_node(
            version_id=ver1.id,
            node_type="app.http_endpoint",
            identity="GET /admin/health",
            name="GET /admin/health",
            layer=Layer.APIS_INTEGRATIONS,
            evidence=[
                EvidenceInput(kind="file", ref="api.py", range={"start_line": 1, "end_line": 2})
            ],
        )
        f_authn = svc.upsert_fact(
            version_id=ver1.id,
            subject_kind="node",
            subject_id=ep.id,
            key="authn.required",
            value=False,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.9,
            status=FactStatus.CONFIRMED,
            evidence=[
                EvidenceInput(kind="file", ref="api.py", range={"start_line": 1, "end_line": 2})
            ],
            searched=["api.py"],
        ).fact
        run.result_version_id = ver1.id
        session.commit()
        lead_id = lead.id
        owner_id = owner.id
        proj_id = proj.id
        run_id = run.id
        _ = f_authn

    # Enable webhook delivery on tenant
    settings_svc.update_webhook_settings(
        tenant_id=tenant.tenant_a,
        actor_user_id=lead_id,
        enabled=True,
        endpoints=[
            {
                "url": "https://hooks.internal.test/tmp",
                "events": ["threat.state_changed", "risk_acceptance.expiring"],
                "secret_env": "WEBHOOK_HMAC_TEST_SECRET",
            }
        ],
    )

    # Generate deterministic threats in v1 so we get an exact canonical key (FR-R-3)
    execute_threat_generation_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run_id,
        input_hash="h_gen1",
        provider=None,
    )

    with tenant_session(factory, tenant.tenant_a) as session:
        v1_threats = session.scalars(select(ThreatORM).where(ThreatORM.project_id == proj_id)).all()
        assert len(v1_threats) >= 1
        rejected_target = v1_threats[0]
        accept_target = v1_threats[1] if len(v1_threats) > 1 else None
        if accept_target is None:
            accept_target = ThreatRepository(session).create_threat(
                project_id=proj_id,
                version_id=rejected_target.version_id,
                threat_key="t-risk-accept-expiring",
                title="Expiring Risk Threat",
                scenario="Temporary acceptance",
                layer=Layer.APIS_INTEGRATIONS,
                state=ThreatState.PROPOSED,
                verification=VerificationState.PLAUSIBLE,
                confidence=0.8,
                evidence=[
                    EvidenceInput(kind="file", ref="api.py", range={"start_line": 1, "end_line": 2})
                ],
            )
            session.commit()
        rej_id = rejected_target.id
        rej_key = rejected_target.threat_key
        acc_id = accept_target.id

    # Reject threat 1 -> creates SuppressionCandidateORM + state notification + webhook
    review_svc.patch_threat(
        tenant_id=tenant.tenant_a,
        threat_id=rej_id,
        state=ThreatState.REJECTED,
        reason="Public read-only liveness probe without sensitive data",
        assignee=owner_id,
        due_date=None,
        clear_assignee=False,
        actor_user_id=lead_id,
        actor_role=Role.SECURITY_LEAD,
    )

    with tenant_session(factory, tenant.tenant_a) as session:
        cand = session.scalar(
            select(SuppressionCandidateORM).where(
                SuppressionCandidateORM.project_id == proj_id,
                SuppressionCandidateORM.threat_key == rej_key,
            )
        )
        assert cand is not None
        assert "liveness probe" in cand.reason

    # Subsequent re-run on same project marks regenerated threat with suppression candidate hint
    with tenant_session(factory, tenant.tenant_a) as session:
        run_re = RunORM(
            id=uuid7(),
            tenant_id=tenant.tenant_a,
            project_id=proj_id,
            approach="code",
            status=RunStatus.MODELING,
            config={"methodology": "stride"},
            created_by=lead_id,
        )
        session.add(run_re)
        session.flush()
        svc2 = ModelService(session)
        ver2 = svc2.create_version(project_id=proj_id, run_id=run_re.id, label="v2")
        ep2 = svc2.upsert_node(
            version_id=ver2.id,
            node_type="app.http_endpoint",
            identity="GET /admin/health",
            name="GET /admin/health",
            layer=Layer.APIS_INTEGRATIONS,
            evidence=[
                EvidenceInput(kind="file", ref="api.py", range={"start_line": 1, "end_line": 2})
            ],
        )
        svc2.upsert_fact(
            version_id=ver2.id,
            subject_kind="node",
            subject_id=ep2.id,
            key="authn.required",
            value=False,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.9,
            status=FactStatus.CONFIRMED,
            evidence=[
                EvidenceInput(kind="file", ref="api.py", range={"start_line": 1, "end_line": 2})
            ],
            searched=["api.py"],
        )
        run_re.result_version_id = ver2.id
        session.commit()
        run_re_id = run_re.id
        ver2_id = ver2.id

    gen2_res = execute_threat_generation_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run_re_id,
        input_hash="h_gen2",
        provider=None,
    )
    assert gen2_res.counts["suppression_candidates_matched"] >= 1
    with tenant_session(factory, tenant.tenant_a) as session:
        regen = session.scalar(
            select(ThreatORM).where(
                ThreatORM.version_id == ver2_id, ThreatORM.threat_key == rej_key
            )
        )
        assert regen is not None
        assert "suppression_candidate" in regen.risk_override
        tags = {
            t.code
            for t in session.scalars(
                select(ThreatTagORM).where(ThreatTagORM.threat_id == regen.id)
            ).all()
        }
        assert "suppression_candidate" in tags

    # Accept risk on threat 2 with expiry date, assign owner, then run expiry sweep past due
    review_svc.patch_threat(
        tenant_id=tenant.tenant_a,
        threat_id=acc_id,
        state=None,
        reason=None,
        assignee=owner_id,
        due_date=None,
        clear_assignee=False,
        actor_user_id=lead_id,
        actor_role=Role.SECURITY_LEAD,
    )
    exp_date = dt.date(2026, 12, 10)
    review_svc.accept_threat_risk(
        tenant_id=tenant.tenant_a,
        threat_id=acc_id,
        expires_on=exp_date,
        reason="Compensating WAF until next sprint",
        actor_user_id=lead_id,
        actor_role=Role.SECURITY_LEAD,
    )

    sweep = review_svc.sweep_expired_risk_acceptances(
        tenant_id=tenant.tenant_a,
        project_id=proj_id,
        as_of_date=dt.date(2026, 12, 11),
        actor_user_id=lead_id,
    )
    assert sweep.expired_count == 1
    assert sweep.review_tasks_created == 1

    with tenant_session(factory, tenant.tenant_a) as session:
        acc_after = session.get(ThreatORM, acc_id)
        assert acc_after is not None
        assert acc_after.state == ThreatState.PROPOSED
        reqs = session.scalars(
            select(RequirementORM).where(RequirementORM.threat_id == acc_id)
        ).all()
        assert len(reqs) >= 1
        assert reqs[0].owner == owner_id
        assert reqs[0].status == "open"

        notifs = session.scalars(
            select(NotificationORM).where(NotificationORM.event_type == "risk_acceptance.expiring")
        ).all()
        assert len(notifs) >= 1
        assert notifs[0].user_id == owner_id

    # Verify HMAC-signed webhooks were dispatched with IDs/summaries only
    assert any(d.event_type == "risk_acceptance.expiring" for d in dispatcher.deliveries)
    exp_del = next(d for d in dispatcher.deliveries if d.event_type == "risk_acceptance.expiring")
    assert verify_webhook_signature(
        b"webhook-test-signing-key-999",
        exp_del.headers["X-TMP-Timestamp"],
        exp_del.body,
        exp_del.headers["X-TMP-Signature"],
    )
    parsed_webhook = json.loads(exp_del.body.decode("utf-8"))
    assert parsed_webhook["threat_id"] == str(acc_id)
    assert "source_code" not in parsed_webhook

    notif_svc = NotificationService(session_factory=factory, dispatcher=dispatcher)
    unread_for_owner = notif_svc.list_notifications(
        tenant_id=tenant.tenant_a,
        user_id=owner_id,
        unread_only=True,
    )
    assert any(n.event_type == "risk_acceptance.expiring" for n in unread_for_owner)


def test_FR_S_1_db_llm_settings_drive_pipeline_stages_and_test_guard(
    postgres_url: str,
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FR-S-1, FR-L-2: Stages use DB-saved LLM providers/models even when YAML has none."""
    monkeypatch.setenv("TEST_STEP_GEMINI_KEY", "gem-db-test-secret")
    factory = create_session_factory(migrated_engine)
    # Deliberately start from defaults where llm.providers == [] and model == configured-in-settings
    settings = _settings_for(postgres_url, tmp_path)
    app = create_app(settings)

    with tenant_session(factory, tenant.tenant_a) as session:
        admin = UserRepository(session).create_user(
            email="llm-admin@alpha.test",
            name="Admin",
            password_hash=hash_password("AdminPass!123"),
            role=Role.ADMIN,
        )
        proj = ProjectRepository(session).create_project(
            kind="application", name="db-llm-app", created_by=admin.id
        )
        run = RunORM(
            id=uuid7(),
            tenant_id=tenant.tenant_a,
            project_id=proj.id,
            approach="code",
            status=RunStatus.THREAT_GENERATION,
            config={"methodology": "stride", "taxonomies": ["cwe"]},
            created_by=admin.id,
        )
        session.add(run)
        session.flush()
        svc = ModelService(session)
        ver = svc.create_version(project_id=proj.id, run_id=run.id, label="v1")
        run.result_version_id = ver.id
        comp = svc.upsert_node(
            version_id=ver.id,
            node_type="component",
            identity="orders-api",
            name="orders-api",
            layer=Layer.DESIGN_CODE,
            evidence=[
                EvidenceInput(
                    kind="file",
                    ref="app.py",
                    range={"start_line": 1, "end_line": 5},
                    excerpt_redacted="app = FastAPI()",
                )
            ],
        )
        ep = svc.upsert_node(
            version_id=ver.id,
            node_type="app.http_endpoint",
            identity="GET /orders/{id}",
            name="GET /orders/{id}",
            parent_node_id=comp.id,
            layer=Layer.APIS_INTEGRATIONS,
            evidence=[
                EvidenceInput(
                    kind="file",
                    ref="app.py",
                    range={"start_line": 1, "end_line": 5},
                    excerpt_redacted="@app.get('/orders/{id}')\ndef get_order(): ...",
                )
            ],
        )
        svc.upsert_fact(
            version_id=ver.id,
            subject_kind="node",
            subject_id=ep.id,
            key="authn.required",
            value=False,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.9,
            status=FactStatus.CONFIRMED,
            evidence=[
                EvidenceInput(kind="file", ref="app.py", range={"start_line": 1, "end_line": 5})
            ],
            searched=["app.py"],
        )
        session.commit()
        run_id = run.id

    with TestClient(app) as client:
        hdrs = _login(client, "llm-admin@alpha.test", "AdminPass!123")
        # Saving provider without changing default 'configured-in-settings' fails test guard cleanly
        r_prov_only = client.put(
            "/api/v1/settings/llm",
            headers=hdrs,
            json={
                "providers": [
                    {
                        "name": "primary",
                        "kind": "openai_compatible",
                        "api_base": "https://generativelanguage.googleapis.com/v1beta/openai/",
                        "api_key_env": "TEST_STEP_GEMINI_KEY",
                        "redaction_required": True,
                    }
                ],
                "rules_only": False,
            },
        )
        assert r_prov_only.status_code == 200, r_prov_only.text
        r_unconfigured_model = client.post("/api/v1/settings/llm/test", headers=hdrs)
        assert r_unconfigured_model.status_code == 200
        assert r_unconfigured_model.json()["ok"] is False
        assert r_unconfigured_model.json()["error_code"] == "llm_model_not_configured"

        # Save explicit model names per job class
        r_full = client.put(
            "/api/v1/settings/llm",
            headers=hdrs,
            json={
                "providers": [
                    {
                        "name": "primary",
                        "kind": "openai_compatible",
                        "api_base": "https://generativelanguage.googleapis.com/v1beta/openai/",
                        "api_key_env": "TEST_STEP_GEMINI_KEY",
                        "redaction_required": True,
                    }
                ],
                "job_classes": {
                    "extraction": {
                        "provider": "primary",
                        "model": "gemini-2.5-flash",
                        "max_tokens": 2000,
                        "temperature": 0.0,
                    },
                    "reasoning": {
                        "provider": "primary",
                        "model": "gemini-2.5-flash",
                        "max_tokens": 4000,
                        "temperature": 0.2,
                    },
                },
                "rules_only": False,
            },
        )
        assert r_full.status_code == 200, r_full.text

    class _StageRecordingProvider(LLMProvider):
        def __init__(self) -> None:
            self.calls: list[ProviderRequest] = []

        def complete(self, request: ProviderRequest) -> ProviderResponse:
            self.calls.append(request)
            if request.prompt_id == "P-VERIFY-THREAT":
                return ProviderResponse(
                    content=json.dumps(
                        {
                            "overall": "verified",
                            "conditions": [
                                {
                                    "condition": "No auth dependency",
                                    "verdict": "yes",
                                    "evidence_ids": ["E1"],
                                    "quote_location": "E1:1-1",
                                }
                            ],
                            "rationale": "Confirmed unauthenticated endpoint.",
                        }
                    ),
                    tokens_in=20,
                    tokens_out=15,
                    cost_usd=0.0,
                )
            return ProviderResponse(
                content=json.dumps(
                    {
                        "new_threats": [],
                        "rationale": "Test pass.",
                    }
                ),
                tokens_in=20,
                tokens_out=10,
                cost_usd=0.0,
            )

    rec = _StageRecordingProvider()
    stage_res = execute_threat_generation_stage(
        session_factory=factory,
        settings=settings,  # base YAML has providers=[] & model=configured-in-settings
        tenant_id=tenant.tenant_a,
        run_id=run_id,
        input_hash="h-db-llm-1",
        provider=rec,
    )
    assert "rules_only_mode" not in stage_res.warnings
    assert len(rec.calls) >= 1
    assert rec.calls[0].model == "openai/gemini-2.5-flash"
    assert rec.calls[0].api_base == "https://generativelanguage.googleapis.com/v1beta/openai/"
    assert rec.calls[0].api_key == "gem-db-test-secret"

    verify_res = execute_verifying_stage(
        session_factory=factory,
        settings=settings,
        tenant_id=tenant.tenant_a,
        run_id=run_id,
        input_hash="h-db-llm-2",
        provider=rec,
        artifact_store=FilesystemArtifactStore(artifact_uri=settings.artifact_uri),
    )
    assert "rules_only_mode" not in verify_res.warnings
