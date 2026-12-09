"""Authentication endpoints (/auth/login, /auth/logout, /me).

Requirements: FR-A-1, FR-A-5.
"""

from __future__ import annotations

import hashlib
import uuid

from fastapi import APIRouter, Request, Response

from tmp.api.deps.audit import audited, set_audit_context
from tmp.api.deps.auth import (
    CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    CurrentPrincipal,
    RuntimeDep,
)
from tmp.api.schemas.auth import (
    BootstrapAdminRequest,
    LoginRequest,
    MeResponse,
    OidcAuthorizeResponse,
    OidcCallbackRequest,
    OidcConfigResponse,
    SetupStatusResponse,
)
from tmp.core.common.exceptions import RateLimitedError
from tmp.core.model.auth_service import LoginOutcome

router = APIRouter(tags=["auth"])


def _client_key(request: Request, email: str) -> str:
    ip = request.client.host if request.client else "unknown"
    return f"login:{ip}:{email.strip().lower()}"


def _set_auth_cookies(
    *,
    response: Response,
    outcome: LoginOutcome,
    runtime: RuntimeDep,
) -> None:
    cookie_secure = runtime.settings.auth.cookie_secure
    ttl = runtime.settings.auth.session_ttl_seconds
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=outcome.session_token,
        httponly=True,
        secure=cookie_secure,
        samesite="lax",
        max_age=ttl,
        path="/",
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=outcome.csrf_token,
        httponly=False,
        secure=cookie_secure,
        samesite="lax",
        max_age=ttl,
        path="/",
    )


def _to_me_response(outcome: LoginOutcome) -> MeResponse:
    p = outcome.principal
    return MeResponse(
        id=p.user_id,
        tenant_id=p.tenant_id,
        email=p.email,
        name=p.name,
        role=p.role,
        auth_method=p.auth_method,
        scopes=p.token_scopes,
    )


@router.get("/auth/setup-status", response_model=SetupStatusResponse)
def get_setup_status(runtime: RuntimeDep) -> SetupStatusResponse:
    """Indicate whether first-time administrator setup is needed (zero users in database)."""
    return SetupStatusResponse(needs_setup=runtime.auth_service.needs_initial_setup())


@router.post("/auth/bootstrap", response_model=MeResponse, status_code=201)
@audited(action="auth.bootstrap_admin", target_kind="user")
def bootstrap_admin(
    request: Request,
    response: Response,
    body: BootstrapAdminRequest,
    runtime: RuntimeDep,
) -> MeResponse:
    """Create the initial Admin account once when zero users exist, and sign in."""
    ip_key = _client_key(request, body.email)
    limit = runtime.login_limiter.check(ip_key)
    if not limit.allowed:
        raise RateLimitedError(
            "Too many setup attempts. Try again later.",
            retry_after=limit.retry_after,
        )

    outcome = runtime.auth_service.bootstrap_initial_admin(
        email=body.email,
        password=body.password,
        name=body.name,
        workspace_name=body.workspace_name,
    )
    principal = outcome.principal
    _set_auth_cookies(response=response, outcome=outcome, runtime=runtime)
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=principal.user_id,
        summary={"role": principal.role.value, "workspace": body.workspace_name.strip()},
    )
    return _to_me_response(outcome)


@router.post("/auth/login", response_model=MeResponse)
@audited(action="auth.login", target_kind="user")
def login(
    request: Request,
    response: Response,
    body: LoginRequest,
    runtime: RuntimeDep,
) -> MeResponse:
    """Authenticate local account via Argon2 password and optional TOTP."""
    ip_key = _client_key(request, body.email)
    limit = runtime.login_limiter.check(ip_key)
    if not limit.allowed:
        raise RateLimitedError(
            "Too many login attempts. Try again later.",
            retry_after=limit.retry_after,
        )

    outcome = runtime.auth_service.authenticate_password(
        email=body.email,
        password=body.password,
        totp_code=body.totp_code,
    )
    principal = outcome.principal
    _set_auth_cookies(response=response, outcome=outcome, runtime=runtime)
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=principal.user_id,
        summary={"method": "password+totp" if body.totp_code else "password"},
    )
    return _to_me_response(outcome)


@router.get("/auth/oidc/config", response_model=OidcConfigResponse)
def get_oidc_config(runtime: RuntimeDep) -> OidcConfigResponse:
    """Expose whether OIDC SSO login is enabled for UI rendering."""
    enabled, provider_name = runtime.auth_service.get_oidc_public_config()
    return OidcConfigResponse(enabled=enabled, provider_name=provider_name)


@router.get("/auth/oidc/authorize", response_model=OidcAuthorizeResponse)
def oidc_authorize(
    runtime: RuntimeDep,
    tenant_id: uuid.UUID | None = None,
) -> OidcAuthorizeResponse:
    """Create PKCE/nonce OIDC authorization challenge when configured (FR-A-2)."""
    req = runtime.auth_service.begin_oidc_login(tenant_id=tenant_id)
    return OidcAuthorizeResponse(
        authorization_url=req.authorization_url,
        state=req.state,
        nonce=req.nonce,
        code_challenge=req.code_challenge,
    )


@router.post("/auth/oidc/callback", response_model=MeResponse)
@audited(action="auth.oidc_login", target_kind="user")
def oidc_callback(
    request: Request,
    response: Response,
    body: OidcCallbackRequest,
    runtime: RuntimeDep,
) -> MeResponse:
    """Complete OIDC PKCE callback, issue session/CSRF cookies, and audit sign-in (FR-A-2/5)."""
    ip_key = _client_key(request, "oidc")
    limit = runtime.login_limiter.check(ip_key)
    if not limit.allowed:
        raise RateLimitedError(
            "Too many login attempts. Try again later.",
            retry_after=limit.retry_after,
        )

    outcome, claims = runtime.auth_service.authenticate_oidc(
        code=body.code,
        state=body.state,
    )
    principal = outcome.principal
    _set_auth_cookies(response=response, outcome=outcome, runtime=runtime)
    sub_hash = hashlib.sha256(claims.sub.encode("utf-8")).hexdigest()[:12]
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=principal.user_id,
        summary={"method": "oidc", "issuer": claims.issuer, "sub_hash": sub_hash},
    )
    return _to_me_response(outcome)


@router.post("/auth/logout")
@audited(action="auth.logout", target_kind="user")
def logout(
    request: Request,
    response: Response,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> dict[str, str]:
    """Revoke current session and clear auth/CSRF cookies."""
    runtime.auth_service.logout(principal)
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    response.delete_cookie(key=CSRF_COOKIE_NAME, path="/")
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=principal.user_id,
        summary={"method": principal.auth_method},
    )
    return {"status": "logged_out"}


@router.get("/me", response_model=MeResponse)
def me(principal: CurrentPrincipal) -> MeResponse:
    """Return current authenticated user identity and role."""
    return MeResponse(
        id=principal.user_id,
        tenant_id=principal.tenant_id,
        email=principal.email,
        name=principal.name,
        role=principal.role,
        auth_method=principal.auth_method,
        scopes=principal.token_scopes,
    )
