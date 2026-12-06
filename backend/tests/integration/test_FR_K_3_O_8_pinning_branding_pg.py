"""PostgreSQL RLS integration tests for Step 45 signed packs, pinning & branding.

Requirements: FR-K-3, FR-O-8, FR-A-5, FR-A-6.
"""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from tests.integration.conftest import TenantPair

from tmp.api.app import create_app
from tmp.core.common.config import AuthSettings, load_settings
from tmp.core.common.db import create_session_factory, tenant_session
from tmp.core.common.exceptions import ValidationError
from tmp.core.kb.rules_loader import (
    SignedRulePackManifest,
    compute_rule_pack_manifests,
    load_all_starter_rules,
    verify_rule_pack_manifest,
)
from tmp.core.model.auth import hash_password
from tmp.core.model.enums import Layer, Role, RunStatus, Severity, ThreatState, VerificationState
from tmp.core.model.orm import (
    AuditLogORM,
    EvidenceORM,
    ModelVersionORM,
    ProjectORM,
    RunORM,
    ThreatORM,
    UserORM,
)
from tmp.engine.candidates import generate_candidates_for_run


def test_FR_K_3_O_8_A_5_pinning_signature_and_branding_exports_pg(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    pg_url = str(migrated_engine.url.render_as_string(hide_password=False))
    sf = create_session_factory(migrated_engine)
    pw = "Step45Pass123!"
    uid_admin = uuid.uuid4()
    for tid, email, role, uid in (
        (tenant.tenant_a, "step45-admin@example.com", Role.ADMIN, uid_admin),
        (tenant.tenant_a, "step45-analyst@example.com", Role.ANALYST, uuid.uuid4()),
        (tenant.tenant_b, "step45-b@example.com", Role.ADMIN, uuid.uuid4()),
    ):
        with tenant_session(sf, tid) as s:
            s.add(
                UserORM(
                    id=uid,
                    tenant_id=tid,
                    email=email,
                    name="Step45 User",
                    role=role,
                    password_hash=hash_password(pw),
                )
            )
            s.commit()

    base = load_settings()
    settings = base.model_copy(
        update={
            "database_url": pg_url,
            "artifact_uri": (tmp_path / "artifacts").as_uri(),
            "auth": AuthSettings(
                cookie_secure=False,
                session_ttl_seconds=3600,
                secret_key="step45-signing-secret-for-tests-only",  # noqa: S106
            ),
        }
    )
    app = create_app(settings)
    c_admin = TestClient(app)
    c_analyst = TestClient(app)
    c_b = TestClient(app)

    r_admin = c_admin.post(
        "/api/v1/auth/login", json={"email": "step45-admin@example.com", "password": pw}
    )
    r_analyst = c_analyst.post(
        "/api/v1/auth/login", json={"email": "step45-analyst@example.com", "password": pw}
    )
    r_b = c_b.post("/api/v1/auth/login", json={"email": "step45-b@example.com", "password": pw})
    assert r_b.status_code == 200
    hdr_admin = {"X-CSRF-Token": r_admin.cookies["tmp_csrf"]}
    hdr_analyst = {"X-CSRF-Token": r_analyst.cookies["tmp_csrf"]}

    # 1. Analyst cannot mutate branding settings (403); Admin updates Tenant A branding & audits
    deny_resp = c_analyst.put(
        "/api/v1/settings/branding",
        headers=hdr_analyst,
        json={"organization_name": "Unauthorized Org"},
    )
    assert deny_resp.status_code == 403

    put_brand = c_admin.put(
        "/api/v1/settings/branding",
        headers=hdr_admin,
        json={
            "organization_name": "Acme Global AppSec",
            "report_title_prefix": "[INTERNAL]",
            "header_text": "Prepared for CISO Office",
            "footer_text": "Acme Proprietary Threat Assessment",
            "classification_label": "INTERNAL",
            "accent_color": "#0F172A",
        },
    )
    assert put_brand.status_code == 200, put_brand.text
    assert put_brand.json()["organization_name"] == "Acme Global AppSec"

    # Tenant B remains strictly isolated with default branding
    b_brand = c_b.get("/api/v1/settings/branding")
    assert b_brand.status_code == 200
    assert b_brand.json()["organization_name"] == "Threat Modeling Platform"

    # 2. Signed rule packs endpoint returns HMAC-verifiable manifest
    sig_resp = c_admin.get("/api/v1/rules/packs/signature")
    assert sig_resp.status_code == 200, sig_resp.text
    sig_data = sig_resp.json()
    manifests = compute_rule_pack_manifests(load_all_starter_rules())
    verify_rule_pack_manifest(
        manifests=manifests,
        signed=SignedRulePackManifest.model_validate(sig_data),
        hmac_key=settings.auth.secret_key.encode("utf-8"),  # type: ignore[union-attr]
    )

    # 3. Seed project + version + threat -> verify branded Markdown export & project pin enforcement
    with tenant_session(sf, tenant.tenant_a) as s:
        proj = ProjectORM(
            id=uuid.uuid4(),
            tenant_id=tenant.tenant_a,
            kind="application",
            name="Branded Portal",
            created_by=uid_admin,
        )
        s.add(proj)
        s.flush()
        run = RunORM(
            id=uuid.uuid4(),
            tenant_id=tenant.tenant_a,
            project_id=proj.id,
            approach="code",
            status=RunStatus.COMPLETED,
            created_by=uid_admin,
        )
        s.add(run)
        s.flush()
        ver = ModelVersionORM(
            id=uuid.uuid4(),
            tenant_id=tenant.tenant_a,
            project_id=proj.id,
            run_id=run.id,
            label="v1",
            is_confirmed=True,
        )
        s.add(ver)
        s.flush()
        run.result_version_id = ver.id
        threat_id = uuid.uuid4()
        s.add(
            ThreatORM(
                id=threat_id,
                tenant_id=tenant.tenant_a,
                project_id=proj.id,
                version_id=ver.id,
                threat_key="tk:brand-1",
                title="Sample Threat",
                scenario="Scenario body",
                layer=Layer.DESIGN_CODE,
                weakness_class="broken_auth",
                attack_vector="http",
                state=ThreatState.PROPOSED,
                verification=VerificationState.PLAUSIBLE,
                confidence=0.8,
                risk_level=Severity.HIGH,
                unconfirmed_model=False,
            )
        )
        s.add(
            EvidenceORM(
                id=uuid.uuid4(),
                tenant_id=tenant.tenant_a,
                owner_kind="threat",
                owner_id=threat_id,
                kind="file",
                ref="src/app.py#L10-L20",
                excerpt_redacted="route handler",
            )
        )
        s.commit()
        proj_id = proj.id
        ver_id = ver.id
        run_id = run.id

    exp_resp = c_admin.post(
        f"/api/v1/versions/{ver_id}/exports",
        headers=hdr_admin,
        json={"format": "md", "options": {"use_llm_summary": False}},
    )
    assert exp_resp.status_code == 202, exp_resp.text
    job_id = exp_resp.json()["job_id"]
    dl_md = c_admin.get(f"/api/v1/exports/{job_id}/download")
    assert dl_md.status_code == 200
    assert "Acme Global AppSec" in dl_md.text
    assert "Acme Proprietary Threat Assessment" in dl_md.text
    assert "[INTERNAL]" in dl_md.text

    # 4. Pin project to exact combined hash -> succeeds; wrong hash -> ValidationError
    pin_ok = c_admin.put(
        f"/api/v1/projects/{proj_id}/rule-pack-pin",
        headers=hdr_admin,
        json={"pinned_combined_hash": manifests.combined_hash, "pinned_packs": {}},
    )
    assert pin_ok.status_code == 200, pin_ok.text
    assert pin_ok.json()["pinned_combined_hash"] == manifests.combined_hash

    with tenant_session(sf, tenant.tenant_a) as s:
        res_ok = generate_candidates_for_run(
            session=s, run_id=run_id, version_id=ver_id, include_learned_rules=False
        )
        assert res_ok.manifest.combined_hash == manifests.combined_hash

    pin_bad = c_admin.put(
        f"/api/v1/projects/{proj_id}/rule-pack-pin",
        headers=hdr_admin,
        json={"pinned_combined_hash": "0" * 64, "pinned_packs": {}},
    )
    assert pin_bad.status_code == 200
    with tenant_session(sf, tenant.tenant_a) as s:
        with pytest.raises(ValidationError, match=r"(?i)pin"):
            generate_candidates_for_run(
                session=s, run_id=run_id, version_id=ver_id, include_learned_rules=False
            )

    with tenant_session(sf, tenant.tenant_a) as s:
        audit = s.scalar(
            select(AuditLogORM).where(AuditLogORM.action == "settings.branding.updated")
        )
        assert audit is not None
