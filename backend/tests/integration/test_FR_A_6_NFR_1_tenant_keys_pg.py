"""PostgreSQL RLS & API integration tests for Step 46 tenant keys & operational sweeps.

Requirements: FR-A-6, FR-S-2, FR-S-4, NFR-1, NFR-14.
"""

from __future__ import annotations

import datetime as dt
import uuid
from pathlib import Path

import pyotp
import pytest
from fastapi.testclient import TestClient
from psycopg.errors import InsufficientPrivilege
from sqlalchemy import Engine, text
from sqlalchemy.exc import IntegrityError, ProgrammingError
from tests.integration.conftest import TenantPair

from tmp.api.app import create_app
from tmp.core.common.config import AuthSettings, load_settings, resolve_secret_key
from tmp.core.common.db import create_session_factory, tenant_session
from tmp.core.common.exceptions import ValidationError
from tmp.core.common.migrations import downgrade_database, upgrade_database
from tmp.core.model.auth import encrypt_totp_secret, hash_password
from tmp.core.model.enums import Role
from tmp.core.model.orm import ExportORM, InputORM, ModelVersionORM, ProjectORM, UserORM
from tmp.core.model.tenant_keys import TenantKeyService


def test_FR_A_6_NFR_14_tenant_keys_rls_rotation_and_ops_sweep_pg(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    """FR-A-6/NFR-1/FR-S-2: Per-tenant DEK isolation, online rotation, TOTP upgrade & ops sweep."""
    pg_url = str(migrated_engine.url.render_as_string(hide_password=False))
    sf = create_session_factory(migrated_engine)

    # 1. Verify migration 0009_tenant_keys rolls back to 0008 and re-upgrades cleanly
    downgrade_database(pg_url, include_vuln=False, revision="0008_kb_rev_draft_rules")
    upgrade_database(pg_url, include_vuln=False)

    pw = "Step46Pass123!"
    settings = load_settings().model_copy(
        update={
            "database_url": pg_url,
            "artifact_uri": (tmp_path / "artifacts").as_uri(),
            "auth": AuthSettings(
                cookie_secure=False,
                session_ttl_seconds=3600,
                secret_key="step46-master-key-for-pg-tests-32b",  # noqa: S106
            ),
        }
    )
    secret_bytes = resolve_secret_key(settings)
    totp_b32_a = pyotp.random_base32()
    totp_b32_legacy = pyotp.random_base32()

    uid_a_admin = uuid.uuid4()
    uid_a_legacy_totp = uuid.uuid4()
    uid_b_admin = uuid.uuid4()

    # Initialize Tenant A v1 key and encrypt Tenant A TOTP secret under Tenant A's DEK
    key_svc = TenantKeyService(session_factory=sf, master_secret=secret_bytes)
    ct_a_totp, ver_used = key_svc.encrypt_for_tenant(
        tenant_id=tenant.tenant_a,
        plaintext=totp_b32_a.encode("utf-8"),
        purpose="totp",
    )
    assert ver_used == 1

    with tenant_session(sf, tenant.tenant_a) as s:
        s.add(
            UserORM(
                id=uid_a_admin,
                tenant_id=tenant.tenant_a,
                email="step46-admin@alpha.example",
                name="Alpha Admin",
                role=Role.ADMIN,
                password_hash=hash_password(pw),
                totp_secret_enc=ct_a_totp,
            )
        )
        s.add(
            UserORM(
                id=uid_a_legacy_totp,
                tenant_id=tenant.tenant_a,
                email="step46-analyst@alpha.example",
                name="Alpha Analyst",
                role=Role.ANALYST,
                password_hash=hash_password(pw),
                totp_secret_enc=encrypt_totp_secret(totp_b32_legacy, secret_bytes),
            )
        )
        proj_a = ProjectORM(
            id=uuid.uuid4(),
            tenant_id=tenant.tenant_a,
            kind="application",
            name="alpha-app",
            created_by=uid_a_admin,
        )
        s.add(proj_a)
        s.flush()
        ver_a = ModelVersionORM(
            id=uuid.uuid4(),
            tenant_id=tenant.tenant_a,
            project_id=proj_a.id,
            label="v1",
            is_confirmed=True,
        )
        s.add(ver_a)
        s.flush()
        old_ts = dt.datetime.now(dt.UTC) - dt.timedelta(days=120)
        s.add(
            InputORM(
                id=uuid.uuid4(),
                tenant_id=tenant.tenant_a,
                project_id=proj_a.id,
                kind="document",
                approach="artifact",
                sha256="a" * 64,
                size_bytes=128,
                storage_uri=(tmp_path / "artifacts" / "old.txt").as_uri(),
                created_by=uid_a_admin,
                created_at=old_ts,
            )
        )
        s.add(
            ExportORM(
                id=uuid.uuid4(),
                tenant_id=tenant.tenant_a,
                project_id=proj_a.id,
                version_id=ver_a.id,
                format="md",
                status="completed",
                options={},
                filename="old.md",
                media_type="text/markdown",
                sha256="b" * 64,
                size_bytes=64,
                storage_uri=(tmp_path / "artifacts" / "old.md").as_uri(),
                created_by=uid_a_admin,
                created_at=old_ts,
            )
        )
        s.commit()

    with tenant_session(sf, tenant.tenant_b) as s:
        s.add(
            UserORM(
                id=uid_b_admin,
                tenant_id=tenant.tenant_b,
                email="step46-admin@beta.example",
                name="Beta Admin",
                role=Role.ADMIN,
                password_hash=hash_password(pw),
            )
        )
        s.commit()

    # Cross-tenant key decryption is rejected cleanly & PG RLS blocks cross-tenant INSERT
    with pytest.raises(ValidationError, match=r"(?i)unavailable|revoked"):
        key_svc.decrypt_for_tenant(
            tenant_id=tenant.tenant_b,
            ciphertext=ct_a_totp,
            purpose="totp",
        )
    with tenant_session(sf, tenant.tenant_b) as sb:
        rows = sb.execute(text("SELECT key_version FROM tenant_keys")).fetchall()
        assert rows == []
        with pytest.raises((ProgrammingError, IntegrityError)) as exc_info:
            sb.execute(
                text(
                    "INSERT INTO tenant_keys "
                    "(id, tenant_id, key_version, algorithm, wrapped_dek, dek_fingerprint, status) "
                    "VALUES (:id, :tid, 99, 'AES-256-GCM', :w, 'deadbeef00001111', 'retired')"
                ),
                {"id": uuid.uuid4(), "tid": tenant.tenant_a, "w": b"x" * 28},
            )
            sb.flush()
        assert isinstance(exc_info.value.orig, InsufficientPrivilege)

    # Even once Tenant B provisions its own v1 DEK, Tenant A ciphertexts remain undecryptable
    key_svc.encrypt_for_tenant(
        tenant_id=tenant.tenant_b,
        plaintext=b"beta-only",
        purpose="totp",
    )
    with pytest.raises(ValidationError, match=r"(?i)decrypt"):
        key_svc.decrypt_for_tenant(
            tenant_id=tenant.tenant_b,
            ciphertext=ct_a_totp,
            purpose="totp",
        )

    # 2. Boot FastAPI app & verify TOTP login under per-tenant DEK v1 and legacy TOTP
    app = create_app(settings)
    c_admin = TestClient(app)
    c_analyst = TestClient(app)

    r_admin = c_admin.post(
        "/api/v1/auth/login",
        json={
            "email": "step46-admin@alpha.example",
            "password": pw,
            "totp_code": pyotp.TOTP(totp_b32_a).now(),
        },
    )
    assert r_admin.status_code == 200, r_admin.text
    r_analyst = c_analyst.post(
        "/api/v1/auth/login",
        json={
            "email": "step46-analyst@alpha.example",
            "password": pw,
            "totp_code": pyotp.TOTP(totp_b32_legacy).now(),
        },
    )
    assert r_analyst.status_code == 200, r_analyst.text

    hdr_admin = {"X-CSRF-Token": r_admin.cookies["tmp_csrf"]}
    hdr_analyst = {"X-CSRF-Token": r_analyst.cookies["tmp_csrf"]}

    # Pre-rotation data ciphertext under v1
    v1_blob, v1_ver = key_svc.encrypt_for_tenant(
        tenant_id=tenant.tenant_a,
        plaintext=b"v1-sensitive-blob",
        purpose="artifact",
    )
    assert v1_ver == 1

    # 3. Analyst forbidden from key endpoints/rotation/sweep; Admin rotates to v2
    assert c_analyst.get("/api/v1/settings/keys").status_code == 403
    assert c_analyst.post("/api/v1/settings/keys/rotate", headers=hdr_analyst).status_code == 403
    assert (
        c_analyst.post("/api/v1/settings/retention/sweep", headers=hdr_analyst).status_code == 403
    )
    assert c_analyst.get("/api/v1/ops/tenant-summary").status_code == 403

    rot = c_admin.post("/api/v1/settings/keys/rotate", headers=hdr_admin)
    assert rot.status_code == 200, rot.text
    rot_body = rot.json()
    assert rot_body["new_key"]["key_version"] == 2
    assert rot_body["new_key"]["status"] == "active"
    assert rot_body["previous_version"] == 1
    assert rot_body["totp_secrets_rotated"] == 2

    keys_list = c_admin.get("/api/v1/settings/keys")
    assert keys_list.status_code == 200
    versions = {item["key_version"]: item["status"] for item in keys_list.json()["items"]}
    assert versions == {1: "retired", 2: "active"}

    # Pre-rotation v1 blob remains decryptable cleanly & TOTP logins work after v2 rotation
    pt_v1, pt_ver = key_svc.decrypt_for_tenant(
        tenant_id=tenant.tenant_a, ciphertext=v1_blob, purpose="artifact"
    )
    assert pt_v1 == b"v1-sensitive-blob"
    assert pt_ver == 1

    c_admin_2 = TestClient(app)
    r_login_after = c_admin_2.post(
        "/api/v1/auth/login",
        json={
            "email": "step46-admin@alpha.example",
            "password": pw,
            "totp_code": pyotp.TOTP(totp_b32_a).now(),
        },
    )
    assert r_login_after.status_code == 200, r_login_after.text

    c_analyst_2 = TestClient(app)
    r_legacy_after = c_analyst_2.post(
        "/api/v1/auth/login",
        json={
            "email": "step46-analyst@alpha.example",
            "password": pw,
            "totp_code": pyotp.TOTP(totp_b32_legacy).now(),
        },
    )
    assert r_legacy_after.status_code == 200, r_legacy_after.text

    # 4. Operational summary & retention sweep endpoints (dry_run=True -> dry_run=False)
    summary = c_admin.get("/api/v1/ops/tenant-summary")
    assert summary.status_code == 200, summary.text
    sum_data = summary.json()
    assert sum_data["tenant_id"] == str(tenant.tenant_a)
    assert sum_data["active_key_version"] == 2
    assert sum_data["counts"]["projects"] == 1
    assert sum_data["counts"]["inputs"] == 1
    assert sum_data["counts"]["exports"] == 1

    sweep_dry = c_admin.post(
        "/api/v1/settings/retention/sweep",
        headers=hdr_admin,
        json={"dry_run": True},
    )
    assert sweep_dry.status_code == 200, sweep_dry.text
    assert sweep_dry.json()["dry_run"] is True
    assert sweep_dry.json()["inputs_deleted"] == 1
    assert sweep_dry.json()["exports_deleted"] == 1

    sweep_real = c_admin.post(
        "/api/v1/settings/retention/sweep",
        headers=hdr_admin,
        json={"dry_run": False},
    )
    assert sweep_real.status_code == 200, sweep_real.text
    assert sweep_real.json()["dry_run"] is False
    assert sweep_real.json()["inputs_deleted"] == 1
    assert sweep_real.json()["exports_deleted"] == 1

    # Confirm rotation and sweep are both recorded in immutable tenant audit log
    audit_resp = c_admin.get("/api/v1/audit")
    assert audit_resp.status_code == 200
    actions = {item["action"] for item in audit_resp.json()["items"]}
    assert {"settings.keys.rotated", "retention.sweep.completed"}.issubset(actions)
