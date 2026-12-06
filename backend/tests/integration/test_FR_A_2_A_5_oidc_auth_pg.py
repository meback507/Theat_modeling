"""PostgreSQL RLS integration tests for Step 43 Generic OIDC login & audit (FR-A-2, FR-A-5)."""

from __future__ import annotations

import uuid
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import Engine, select
from tests.integration.conftest import TenantPair

from tmp.api.app import create_app
from tmp.core.common.config import AuthSettings, OidcSettings, load_settings
from tmp.core.common.db import create_session_factory, tenant_session
from tmp.core.model.auth import hash_password
from tmp.core.model.enums import Role
from tmp.core.model.oidc import OidcVerifiedClaims
from tmp.core.model.orm import AuditLogORM, UserORM


class _StubOidcAdapter:
    def __init__(self, claims_by_code: dict[str, OidcVerifiedClaims]) -> None:
        self._claims_by_code = claims_by_code

    def exchange_code_for_claims(
        self,
        *,
        code: str,
        code_verifier: str,
        redirect_uri: str,
        expected_nonce: str,
    ) -> OidcVerifiedClaims:
        assert code_verifier
        assert redirect_uri
        claims = self._claims_by_code.get(code)
        if claims is None or claims.nonce != expected_nonce:
            from tmp.core.common.exceptions import UnauthenticatedError

            raise UnauthenticatedError("Invalid OIDC authorization code or nonce")
        return claims


def test_FR_A_2_A_5_oidc_disabled_login_replay_jit_and_tenant_isolation_pg(
    migrated_engine: Engine,
    tenant: TenantPair,
    tmp_path: Path,
) -> None:
    pg_url = str(migrated_engine.url.render_as_string(hide_password=False))
    sf = create_session_factory(migrated_engine)

    with tenant_session(sf, tenant.tenant_a) as s:
        active_user = UserORM(
            id=uuid.uuid4(),
            tenant_id=tenant.tenant_a,
            email="oidc-active@example.com",
            name="OIDC Active",
            role=Role.SECURITY_LEAD,
            password_hash=hash_password("UnusedLocal123!"),
            is_active=True,
        )
        inactive_user = UserORM(
            id=uuid.uuid4(),
            tenant_id=tenant.tenant_a,
            email="oidc-disabled@example.com",
            name="OIDC Inactive",
            role=Role.ANALYST,
            password_hash=None,
            is_active=False,
        )
        s.add_all([active_user, inactive_user])
        s.commit()
        active_uid = active_user.id

    base = load_settings()
    # 1. Disabled by default -> /config shows enabled=false; authorize/callback return 404
    disabled_cfg = base.model_copy(
        update={
            "database_url": pg_url,
            "artifact_uri": (tmp_path / "art-off").as_uri(),
            "auth": AuthSettings(cookie_secure=False, oidc=OidcSettings(enabled=False)),
        }
    )
    c_off = TestClient(create_app(disabled_cfg))
    cfg_resp = c_off.get("/api/v1/auth/oidc/config")
    assert cfg_resp.status_code == 200
    assert cfg_resp.json()["enabled"] is False
    assert c_off.get("/api/v1/auth/oidc/authorize").status_code == 404
    assert (
        c_off.post(
            "/api/v1/auth/oidc/callback",
            json={"code": "dummy-code", "state": "disabled-state-check"},
        ).status_code
        == 404
    )

    # 2. Enabled OIDC without JIT -> existing active user signs in, writes audit, blocks replay
    enabled_cfg = base.model_copy(
        update={
            "database_url": pg_url,
            "artifact_uri": (tmp_path / "art-on").as_uri(),
            "auth": AuthSettings(
                cookie_secure=False,
                session_ttl_seconds=3600,
                oidc=OidcSettings(
                    enabled=True,
                    provider_name="Corp Entra OIDC",
                    issuer="https://idp.example.com",
                    client_id="tmp-client",
                    authorization_endpoint="https://idp.example.com/authorize",
                    token_endpoint="https://idp.example.com/token",  # noqa: S106
                    redirect_uri="http://localhost:5173/auth/oidc/callback",
                    jit_provision=False,
                ),
            ),
        }
    )
    app = create_app(enabled_cfg)
    client = TestClient(app)

    cfg_on = client.get("/api/v1/auth/oidc/config")
    assert cfg_on.status_code == 200
    assert cfg_on.json()["enabled"] is True
    assert cfg_on.json()["provider_name"] == "Corp Entra OIDC"

    auth_resp = client.get(f"/api/v1/auth/oidc/authorize?tenant_id={tenant.tenant_a}")
    assert auth_resp.status_code == 200, auth_resp.text
    auth_data = auth_resp.json()

    app.state.runtime.auth_service.set_oidc_adapter(
        _StubOidcAdapter(
            {
                "code-active": OidcVerifiedClaims(
                    issuer="https://idp.example.com",
                    sub="sub-active-1",
                    email="oidc-active@example.com",
                    name="OIDC Active",
                    nonce=auth_data["nonce"],
                )
            }
        )
    )

    cb_resp = client.post(
        "/api/v1/auth/oidc/callback",
        json={"code": "code-active", "state": auth_data["state"]},
    )
    assert cb_resp.status_code == 200, cb_resp.text
    me_body = cb_resp.json()
    assert me_body["id"] == str(active_uid)
    assert me_body["role"] == "security_lead"
    assert cb_resp.cookies.get("tmp_session")
    assert cb_resp.cookies.get("tmp_csrf")

    # Authenticated session cookie + CSRF work immediately
    me_check = client.get("/api/v1/me")
    assert me_check.status_code == 200
    assert me_check.json()["email"] == "oidc-active@example.com"

    # Replaying the exact same state fails
    replay_resp = client.post(
        "/api/v1/auth/oidc/callback",
        json={"code": "code-active", "state": auth_data["state"]},
    )
    assert replay_resp.status_code == 401

    # Verify audit event written without raw OIDC tokens
    with tenant_session(sf, tenant.tenant_a) as s:
        audit = s.scalar(
            select(AuditLogORM)
            .where(AuditLogORM.action == "auth.oidc_login")
            .order_by(AuditLogORM.id.desc())
        )
        assert audit is not None
        assert audit.actor == active_uid
        assert "code-active" not in str(audit.summary)

    # Inactive account or cross-tenant mismatch denied
    auth_inact = client.get(f"/api/v1/auth/oidc/authorize?tenant_id={tenant.tenant_a}").json()
    auth_wrong_t = client.get(f"/api/v1/auth/oidc/authorize?tenant_id={tenant.tenant_b}").json()
    app.state.runtime.auth_service.set_oidc_adapter(
        _StubOidcAdapter(
            {
                "code-disabled": OidcVerifiedClaims(
                    issuer="https://idp.example.com",
                    sub="sub-dis",
                    email="oidc-disabled@example.com",
                    name="Disabled",
                    nonce=auth_inact["nonce"],
                ),
                "code-wrong-tenant": OidcVerifiedClaims(
                    issuer="https://idp.example.com",
                    sub="sub-active-1",
                    email="oidc-active@example.com",
                    name="OIDC Active",
                    nonce=auth_wrong_t["nonce"],
                ),
                "code-unknown": OidcVerifiedClaims(
                    issuer="https://idp.example.com",
                    sub="sub-new-user",
                    email="jit-new@example.com",
                    name="JIT User",
                    nonce=auth_inact["nonce"],
                ),
            }
        )
    )
    assert (
        client.post(
            "/api/v1/auth/oidc/callback",
            json={"code": "code-disabled", "state": auth_inact["state"]},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/v1/auth/oidc/callback",
            json={"code": "code-wrong-tenant", "state": auth_wrong_t["state"]},
        ).status_code
        == 401
    )

    # Unprovisioned user denied when jit_provision=False
    auth_nojit = client.get(f"/api/v1/auth/oidc/authorize?tenant_id={tenant.tenant_a}").json()
    app.state.runtime.auth_service.set_oidc_adapter(
        _StubOidcAdapter(
            {
                "code-jit": OidcVerifiedClaims(
                    issuer="https://idp.example.com",
                    sub="sub-jit-1",
                    email="jit-new@example.com",
                    name="JIT Analyst",
                    nonce=auth_nojit["nonce"],
                )
            }
        )
    )
    assert (
        client.post(
            "/api/v1/auth/oidc/callback",
            json={"code": "code-jit", "state": auth_nojit["state"]},
        ).status_code
        == 401
    )

    # With jit_provision=True -> provisions Analyst cleanly inside tenant_b
    jit_cfg = enabled_cfg.model_copy(
        update={
            "auth": AuthSettings(
                cookie_secure=False,
                session_ttl_seconds=3600,
                oidc=enabled_cfg.auth.oidc.model_copy(
                    update={"jit_provision": True, "default_role": "analyst"}
                ),
            )
        }
    )
    jit_app = create_app(jit_cfg)
    c_jit = TestClient(jit_app)
    auth_j = c_jit.get(f"/api/v1/auth/oidc/authorize?tenant_id={tenant.tenant_b}").json()
    jit_app.state.runtime.auth_service.set_oidc_adapter(
        _StubOidcAdapter(
            {
                "code-jit-ok": OidcVerifiedClaims(
                    issuer="https://idp.example.com",
                    sub="sub-jit-1",
                    email="jit-new@example.com",
                    name="JIT Analyst",
                    nonce=auth_j["nonce"],
                )
            }
        )
    )
    jit_res = c_jit.post(
        "/api/v1/auth/oidc/callback",
        json={"code": "code-jit-ok", "state": auth_j["state"]},
    )
    assert jit_res.status_code == 200, jit_res.text
    assert jit_res.json()["tenant_id"] == str(tenant.tenant_b)
    assert jit_res.json()["role"] == "analyst"
