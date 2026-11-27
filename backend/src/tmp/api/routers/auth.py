"""Authentication endpoints (/auth/login, /auth/logout, /me).

Requirements: FR-A-1, FR-A-5.
"""

from __future__ import annotations

from fastapi import APIRouter, Request, Response

from tmp.api.deps.audit import audited, set_audit_context
from tmp.api.deps.auth import (
    CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    CurrentPrincipal,
    RuntimeDep,
)
from tmp.api.schemas.auth import LoginRequest, MeResponse
from tmp.core.common.exceptions import RateLimitedError

router = APIRouter(tags=["auth"])


def _client_key(request: Request, email: str) -> str:
    ip = request.client.host if request.client else "unknown"
    return f"login:{ip}:{email.strip().lower()}"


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
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=principal.user_id,
        summary={"method": "password+totp" if body.totp_code else "password"},
    )
    return MeResponse(
        id=principal.user_id,
        tenant_id=principal.tenant_id,
        email=principal.email,
        name=principal.name,
        role=principal.role,
        auth_method=principal.auth_method,
        scopes=principal.token_scopes,
    )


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
