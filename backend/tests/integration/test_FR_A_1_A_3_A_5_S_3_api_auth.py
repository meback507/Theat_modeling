"""Step 2 integration tests: auth, cookies/CSRF, TOTP, tokens, RBAC matrix, audit, health.

Requirements: FR-A-1, FR-A-3, FR-A-5, FR-S-3.
"""

from __future__ import annotations

import os
import uuid

import pyotp
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from tests.integration.conftest import TenantPair

from tmp.api.app import create_app
from tmp.core.common.config import AppSettings, AuthSettings, RateLimitSettings, load_settings
from tmp.core.common.db import create_session_factory, tenant_session
from tmp.core.model.auth import encrypt_totp_secret, hash_password
from tmp.core.model.enums import Role
from tmp.core.model.orm import UserORM
from tmp.core.model.repositories import PlatformRepository, UserRepository


def _test_settings(postgres_url: str, *, login_limit: int = 50) -> AppSettings:
    base = load_settings()
    return base.model_copy(
        update={
            "environment": "test",
            "database_url": postgres_url,
            "auth": AuthSettings(
                cookie_secure=True,
                session_ttl_seconds=3600,
                secret_key=os.urandom(32).hex(),
            ),
            "rate_limits": RateLimitSettings(
                login_max_attempts=login_limit,
                login_window_seconds=60,
            ),
        }
    )


def _seed_user(
    engine: Engine,
    tenant_id: uuid.UUID,
    *,
    email: str,
    password: str,
    role: Role,
    totp_secret: str | None = None,
    secret_key_bytes: bytes | None = None,
    is_active: bool = True,
) -> uuid.UUID:
    factory = create_session_factory(engine)
    with tenant_session(factory, tenant_id) as session:
        user = UserRepository(session).create_user(
            email=email,
            name=email.split("@", 1)[0],
            password_hash=hash_password(password),
            role=role,
            is_active=is_active,
        )
        if totp_secret is not None:
            assert secret_key_bytes is not None
            db_user = session.get(UserORM, user.id)
            assert db_user is not None
            db_user.totp_secret_enc = encrypt_totp_secret(totp_secret, secret_key_bytes)
        session.commit()
        return user.id


def test_FR_S_3_health_ready_version_and_error_envelope(
    migrated_engine: Engine,
    postgres_url: str,
) -> None:
    """FR-S-3: /health, /ready, /version return expected payloads; errors follow 08-API-SPEC.md."""
    settings = _test_settings(postgres_url)
    app = create_app(settings=settings)
    client = TestClient(app, base_url="https://testserver")

    h = client.get("/api/v1/health")
    assert h.status_code == 200
    assert h.json() == {"status": "ok"}

    r = client.get("/api/v1/ready")
    assert r.status_code == 200
    assert r.json()["status"] == "ready"
    assert r.json()["checks"]["database"] == "ok"

    v = client.get("/api/v1/version")
    assert v.status_code == 200
    assert v.json()["version"] == "0.1.0"

    # Unauthenticated request uses 08-API-SPEC.md error format
    me = client.get("/api/v1/me")
    assert me.status_code == 401
    err = me.json()["error"]
    assert err["code"] == "unauthenticated"
    assert "request_id" in err
    assert "traceback" not in me.text.lower()

    # Unconfigured database readiness returns 503
    unconfigured_client = TestClient(
        create_app(settings=load_settings().model_copy(update={"database_url": ""}))
    )
    assert unconfigured_client.get("/api/v1/ready").status_code == 503


def test_FR_A_1_login_cookies_csrf_totp_and_logout(
    migrated_engine: Engine,
    postgres_url: str,
    tenant: TenantPair,
) -> None:
    """FR-A-1: Session cookies require CSRF on mutations, TOTP is enforced when configured,
    and logout revokes the session.
    """
    settings = _test_settings(postgres_url)
    key_bytes = bytes.fromhex(settings.auth.secret_key or "")
    totp_secret = pyotp.random_base32()
    _seed_user(
        migrated_engine,
        tenant.tenant_a,
        email="lead@alpha.example",
        password="Valid-Password-123!",  # noqa: S106
        role=Role.SECURITY_LEAD,
        totp_secret=totp_secret,
        secret_key_bytes=key_bytes,
    )
    _seed_user(
        migrated_engine,
        tenant.tenant_a,
        email="disabled@alpha.example",
        password="Valid-Password-123!",  # noqa: S106
        role=Role.ANALYST,
        is_active=False,
    )

    app = create_app(settings=settings)
    client = TestClient(app, base_url="https://testserver")

    # Wrong password -> 401
    bad = client.post(
        "/api/v1/auth/login",
        json={"email": "lead@alpha.example", "password": "wrong"},
    )
    assert bad.status_code == 401

    # Disabled user -> 401
    inactive = client.post(
        "/api/v1/auth/login",
        json={"email": "disabled@alpha.example", "password": "Valid-Password-123!"},
    )
    assert inactive.status_code == 401

    # TOTP required when enabled
    no_totp = client.post(
        "/api/v1/auth/login",
        json={"email": "lead@alpha.example", "password": "Valid-Password-123!"},
    )
    assert no_totp.status_code == 401

    bad_totp = client.post(
        "/api/v1/auth/login",
        json={
            "email": "lead@alpha.example",
            "password": "Valid-Password-123!",
            "totp_code": "000000",
        },
    )
    assert bad_totp.status_code == 401

    # Valid login sets session and CSRF cookies
    ok = client.post(
        "/api/v1/auth/login",
        json={
            "email": "lead@alpha.example",
            "password": "Valid-Password-123!",
            "totp_code": pyotp.TOTP(totp_secret).now(),
        },
    )
    assert ok.status_code == 200
    assert "tmp_session" in client.cookies
    csrf = client.cookies.get("tmp_csrf")
    assert csrf is not None

    # GET /me works with cookie
    me = client.get("/api/v1/me")
    assert me.status_code == 200
    assert me.json()["role"] == "security_lead"

    # Mutating endpoint without CSRF header is rejected (403)
    no_csrf = client.post("/api/v1/tokens", json={"name": "ci", "scopes": ["runs:read"]})
    assert no_csrf.status_code == 403
    assert no_csrf.json()["error"]["code"] == "forbidden"

    # With matching X-CSRF-Token succeeds
    created = client.post(
        "/api/v1/tokens",
        json={"name": "ci", "scopes": ["runs:read"]},
        headers={"X-CSRF-Token": csrf},
    )
    assert created.status_code == 201

    # Logout revokes session
    saved_session = client.cookies["tmp_session"]
    out = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
    assert out.status_code == 200
    assert client.get("/api/v1/me").status_code == 401

    # Replaying old cookie after logout is rejected
    client.cookies.set("tmp_session", saved_session)
    assert client.get("/api/v1/me").status_code == 401


def test_FR_A_1_api_tokens_hash_only_and_bearer_auth(
    migrated_engine: Engine,
    postgres_url: str,
    tenant: TenantPair,
) -> None:
    """FR-A-1, FR-A-4: API tokens store SHA-256 hash only, work via Bearer auth, and revoke."""
    settings = _test_settings(postgres_url)
    user_id = _seed_user(
        migrated_engine,
        tenant.tenant_a,
        email="analyst@alpha.example",
        password="Analyst-Password-123!",  # noqa: S106
        role=Role.ANALYST,
    )
    other_id = _seed_user(
        migrated_engine,
        tenant.tenant_a,
        email="viewer@alpha.example",
        password="Viewer-Password-123!",  # noqa: S106
        role=Role.VIEWER,
    )
    assert other_id != user_id

    app = create_app(settings=settings)
    client = TestClient(app, base_url="https://testserver")
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@alpha.example", "password": "Analyst-Password-123!"},
    )
    assert login_resp.status_code == 200
    csrf = client.cookies["tmp_csrf"]

    tok_resp = client.post(
        "/api/v1/tokens",
        json={"name": "ci-runner", "scopes": ["runs:write"], "expires_in_days": 7},
        headers={"X-CSRF-Token": csrf},
    )
    assert tok_resp.status_code == 201
    tok_body = tok_resp.json()
    raw_secret = tok_body["secret"]
    tok_id = tok_body["id"]
    assert raw_secret.startswith("tmp_")

    # Verify DB stores hash only, never plaintext secret
    factory = create_session_factory(migrated_engine)
    with tenant_session(factory, tenant.tenant_a) as session:
        stored_hash = session.execute(
            text("SELECT token_hash FROM api_tokens WHERE id = :id"),
            {"id": uuid.UUID(tok_id)},
        ).scalar_one()
        assert stored_hash != raw_secret
        assert len(stored_hash) == 64

    # Listing tokens omits secret & hash
    listed = client.get("/api/v1/tokens")
    assert listed.status_code == 200
    assert "secret" not in listed.json()["items"][0]
    assert "token_hash" not in listed.json()["items"][0]

    # Separate client using Bearer token needs no cookies or CSRF
    api_client = TestClient(app, base_url="https://testserver")
    me = api_client.get("/api/v1/me", headers={"Authorization": f"Bearer {raw_secret}"})
    assert me.status_code == 200
    assert me.json()["email"] == "analyst@alpha.example"

    # Viewer cannot revoke analyst's token
    viewer_client = TestClient(app, base_url="https://testserver")
    viewer_client.post(
        "/api/v1/auth/login",
        json={"email": "viewer@alpha.example", "password": "Viewer-Password-123!"},
    )
    v_csrf = viewer_client.cookies["tmp_csrf"]
    forbid_del = viewer_client.delete(
        f"/api/v1/tokens/{tok_id}",
        headers={"X-CSRF-Token": v_csrf},
    )
    assert forbid_del.status_code == 403

    # Owner revokes via Bearer token
    rev = api_client.delete(
        f"/api/v1/tokens/{tok_id}",
        headers={"Authorization": f"Bearer {raw_secret}"},
    )
    assert rev.status_code == 204
    assert (
        api_client.get("/api/v1/me", headers={"Authorization": f"Bearer {raw_secret}"}).status_code
        == 401
    )


@pytest.mark.parametrize(
    ("role", "expected_users_status"),
    [
        (Role.ADMIN, 200),
        (Role.SECURITY_LEAD, 403),
        (Role.ANALYST, 403),
        (Role.VIEWER, 403),
        (Role.CI_CLIENT, 403),
    ],
)
def test_FR_A_3_role_matrix_across_endpoint_classes(
    migrated_engine: Engine,
    postgres_url: str,
    tenant: TenantPair,
    role: Role,
    expected_users_status: int,
) -> None:
    """FR-A-3: Every endpoint class enforces the role matrix from 01-SRS.md & 08-API-SPEC.md."""
    settings = _test_settings(postgres_url)
    email = f"{role.value}@alpha.example"
    _seed_user(
        migrated_engine,
        tenant.tenant_a,
        email=email,
        password="Role-Password-123!",  # noqa: S106
        role=role,
    )
    target_id = _seed_user(
        migrated_engine,
        tenant.tenant_a,
        email="target@alpha.example",
        password="Target-Password-123!",  # noqa: S106
        role=Role.VIEWER,
    )

    app = create_app(settings=settings)
    client = TestClient(app, base_url="https://testserver")

    # Public operational
    assert client.get("/api/v1/health").status_code == 200
    assert client.get("/api/v1/ready").status_code == 200
    assert client.get("/api/v1/version").status_code == 200

    # Anonymous blocked from authenticated endpoints
    assert client.get("/api/v1/me").status_code == 401
    assert client.get("/api/v1/users").status_code == 401
    assert client.get("/api/v1/tokens").status_code == 401

    login = client.post(
        "/api/v1/auth/login",
        json={"email": email, "password": "Role-Password-123!"},
    )
    assert login.status_code == 200
    csrf = client.cookies["tmp_csrf"]

    # Any authenticated role can read /me and manage own /tokens
    assert client.get("/api/v1/me").status_code == 200
    assert client.get("/api/v1/tokens").status_code == 200
    tok = client.post(
        "/api/v1/tokens",
        json={"name": "own", "scopes": ["runs:read"]},
        headers={"X-CSRF-Token": csrf},
    )
    assert tok.status_code == 201

    # Admin-only endpoints: GET/POST /users and PATCH /users/{id}
    assert client.get("/api/v1/users").status_code == expected_users_status
    create_res = client.post(
        "/api/v1/users",
        json={
            "email": "new@alpha.example",
            "name": "New",
            "password": "New-User-Password-123!",
            "role": "analyst",
        },
        headers={"X-CSRF-Token": csrf},
    )
    assert create_res.status_code == (201 if role == Role.ADMIN else 403)

    patch_res = client.patch(
        f"/api/v1/users/{target_id}",
        json={"role": "analyst", "is_active": True},
        headers={"X-CSRF-Token": csrf},
    )
    assert patch_res.status_code == expected_users_status


def test_FR_A_5_every_mutating_route_audited_and_redacted(
    migrated_engine: Engine,
    postgres_url: str,
    tenant: TenantPair,
) -> None:
    """FR-A-5: Every mutating endpoint carries @audited and writes immutable audit records
    without leaking passwords or token secrets.
    """
    settings = _test_settings(postgres_url)
    admin_id = _seed_user(
        migrated_engine,
        tenant.tenant_a,
        email="admin@alpha.example",
        password="Admin-Password-123!",  # noqa: S106
        role=Role.ADMIN,
    )
    app = create_app(settings=settings)

    # Structural check: every mutating route handler in /api/v1 is wrapped with @audited
    for route in app.routes:
        methods = getattr(route, "methods", set()) or set()
        if methods & {"POST", "PUT", "PATCH", "DELETE"}:
            endpoint = getattr(route, "endpoint", None)
            assert getattr(endpoint, "_tmp_audited", False) is True, (
                f"Mutating route {route.path} {methods} is missing @audited decorator"
            )

    client = TestClient(app, base_url="https://testserver")
    secret_pw = "Brand-New-User-Password-99!"  # noqa: S105
    client.post(
        "/api/v1/auth/login",
        json={"email": "admin@alpha.example", "password": "Admin-Password-123!"},
    )
    csrf = client.cookies["tmp_csrf"]

    created = client.post(
        "/api/v1/users",
        json={"email": "bob@alpha.example", "name": "Bob", "password": secret_pw, "role": "viewer"},
        headers={"X-CSRF-Token": csrf},
    )
    assert created.status_code == 201
    bob_id = created.json()["id"]

    patched = client.patch(
        f"/api/v1/users/{bob_id}",
        json={"role": "analyst"},
        headers={"X-CSRF-Token": csrf},
    )
    assert patched.status_code == 200

    # Validation, conflict, and not-found envelopes follow 08-API-SPEC.md
    bad_email = client.post(
        "/api/v1/users",
        json={"email": "not-an-email", "password": secret_pw, "role": "viewer"},
        headers={"X-CSRF-Token": csrf},
    )
    assert bad_email.status_code == 422
    assert bad_email.json()["error"]["code"] == "validation_failed"

    dup_email = client.post(
        "/api/v1/users",
        json={"email": "bob@alpha.example", "password": secret_pw, "role": "viewer"},
        headers={"X-CSRF-Token": csrf},
    )
    assert dup_email.status_code == 409
    assert dup_email.json()["error"]["code"] == "conflict"

    missing_patch = client.patch(
        f"/api/v1/users/{uuid.uuid4()}",
        json={"role": "viewer"},
        headers={"X-CSRF-Token": csrf},
    )
    assert missing_patch.status_code == 404
    assert missing_patch.json()["error"]["code"] == "not_found"

    tok = client.post(
        "/api/v1/tokens",
        json={"name": "audit-tok", "scopes": ["runs:read"]},
        headers={"X-CSRF-Token": csrf},
    )
    assert tok.status_code == 201
    tok_secret = tok.json()["secret"]
    tok_id = tok.json()["id"]

    client.delete(f"/api/v1/tokens/{tok_id}", headers={"X-CSRF-Token": csrf})
    client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})

    factory = create_session_factory(migrated_engine)
    with tenant_session(factory, tenant.tenant_a) as session:
        rows = PlatformRepository(session).list_audit()
        actions = [r.action for r in rows]
        assert actions == [
            "auth.login",
            "user.created",
            "user.updated",
            "token.created",
            "token.revoked",
            "auth.logout",
        ]
        assert rows[0].actor == admin_id
        for row in rows:
            serialized = str(row.summary or {})
            assert "Admin-Password-123!" not in serialized
            assert secret_pw not in serialized
            assert tok_secret not in serialized


def test_FR_A_1_login_rate_limiting_works(
    migrated_engine: Engine,
    postgres_url: str,
    tenant: TenantPair,
) -> None:
    """FR-A-1: Exceeding configured login attempts returns 429 rate_limited."""
    settings = _test_settings(postgres_url, login_limit=3)
    _seed_user(
        migrated_engine,
        tenant.tenant_a,
        email="ratelimit@alpha.example",
        password="Rate-Password-123!",  # noqa: S106
        role=Role.ANALYST,
    )
    app = create_app(settings=settings)
    client = TestClient(app, base_url="https://testserver")

    for _ in range(3):
        resp = client.post(
            "/api/v1/auth/login",
            json={"email": "ratelimit@alpha.example", "password": "wrong"},
        )
        assert resp.status_code == 401

    limited = client.post(
        "/api/v1/auth/login",
        json={"email": "ratelimit@alpha.example", "password": "wrong"},
    )
    assert limited.status_code == 429
    assert limited.json()["error"]["code"] == "rate_limited"
    assert "Retry-After" in limited.headers


def test_FR_A_1_first_time_setup_bootstrap_is_once_only_and_audited(
    migrated_engine: Engine,
    postgres_url: str,
) -> None:
    """FR-A-1, FR-A-5: Empty database allows one-time Admin bootstrap, then fails closed (409)."""
    settings = _test_settings(postgres_url, login_limit=20)
    app = create_app(settings=settings)
    client = TestClient(app, base_url="https://testserver")

    # 1. Fresh DB with zero users advertises setup needed
    status_before = client.get("/api/v1/auth/setup-status")
    assert status_before.status_code == 200
    assert status_before.json() == {"needs_setup": True}

    # 2. Validation enforces email shape & minimum password length
    bad_pw = client.post(
        "/api/v1/auth/bootstrap",
        json={
            "email": "owner@first.example",
            "name": "First Admin",
            "password": "short",
            "workspace_name": "acme",
        },
    )
    assert bad_pw.status_code == 422

    # 3. Valid bootstrap creates tenant + Admin user, sets auth cookies, and records audit event
    setup_pw = "First-Admin-Pass-2026!"
    boot = client.post(
        "/api/v1/auth/bootstrap",
        json={
            "email": "Owner@First.Example",
            "name": "First Admin",
            "password": setup_pw,
            "workspace_name": "acme",
        },
    )
    assert boot.status_code == 201, boot.text
    boot_body = boot.json()
    assert boot_body["email"] == "owner@first.example"
    assert boot_body["name"] == "First Admin"
    assert boot_body["role"] == "admin"
    assert boot.cookies.get("tmp_session")
    csrf = boot.cookies.get("tmp_csrf") or ""
    assert csrf

    # Session works immediately for /me and /audit without separate login
    me = client.get("/api/v1/me")
    assert me.status_code == 200
    assert me.json()["email"] == "owner@first.example"
    audits = client.get("/api/v1/audit")
    assert audits.status_code == 200
    audit_actions = [item["action"] for item in audits.json()["items"]]
    assert "auth.bootstrap_admin" in audit_actions
    assert setup_pw not in audits.text

    # 4. Subsequent setup-status returns False and second bootstrap is rejected with 409 Conflict
    status_after = client.get("/api/v1/auth/setup-status")
    assert status_after.status_code == 200
    assert status_after.json() == {"needs_setup": False}

    second = client.post(
        "/api/v1/auth/bootstrap",
        json={
            "email": "attacker@first.example",
            "name": "Second",
            "password": "Another-Strong-Password-1!",
        },
    )
    assert second.status_code == 409
    assert second.json()["error"]["code"] == "conflict"

    # 5. Can log out and sign back in with the newly bootstrapped credentials
    out = client.post("/api/v1/auth/logout", headers={"X-CSRF-Token": csrf})
    assert out.status_code == 200
    relogin = client.post(
        "/api/v1/auth/login",
        json={"email": "owner@first.example", "password": setup_pw},
    )
    assert relogin.status_code == 200
    assert relogin.json()["role"] == "admin"
