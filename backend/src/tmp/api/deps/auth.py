"""FastAPI authentication, CSRF validation, and RBAC dependencies.

Requirements: FR-A-1, FR-A-3, FR-A-4.
"""

from __future__ import annotations

import hmac
from collections.abc import Callable
from typing import Annotated

from fastapi import Depends, Request

from tmp.api.deps.container import AppRuntime
from tmp.core.common.exceptions import ForbiddenError, UnauthenticatedError
from tmp.core.model.auth_service import Principal
from tmp.core.model.enums import Role

SESSION_COOKIE_NAME = "tmp_session"
CSRF_COOKIE_NAME = "tmp_csrf"
CSRF_HEADER_NAME = "X-CSRF-Token"
_UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def get_runtime(request: Request) -> AppRuntime:
    """Retrieve the AppRuntime container from FastAPI application state."""
    return request.app.state.runtime  # type: ignore[no-any-return]


RuntimeDep = Annotated[AppRuntime, Depends(get_runtime)]


def get_current_principal(
    request: Request,
    runtime: RuntimeDep,
) -> Principal:
    """Authenticate caller via Bearer API token or signed session cookie + CSRF header."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header:
        scheme, _, raw_token = auth_header.partition(" ")
        if scheme.lower() != "bearer" or not raw_token.strip():
            raise UnauthenticatedError("Invalid Authorization header")
        return runtime.auth_service.authenticate_bearer(raw_token.strip())

    session_cookie = request.cookies.get(SESSION_COOKIE_NAME)
    if not session_cookie:
        raise UnauthenticatedError("Authentication required")

    principal = runtime.auth_service.authenticate_session(session_cookie)
    if request.method.upper() in _UNSAFE_METHODS:
        csrf_cookie = request.cookies.get(CSRF_COOKIE_NAME) or ""
        csrf_header = request.headers.get(CSRF_HEADER_NAME) or ""
        expected = principal.csrf_token or ""
        if (
            not csrf_cookie
            or not csrf_header
            or not hmac.compare_digest(csrf_cookie, csrf_header)
            or not hmac.compare_digest(expected, csrf_header)
        ):
            raise ForbiddenError("CSRF token missing or invalid")
    return principal


CurrentPrincipal = Annotated[Principal, Depends(get_current_principal)]


def require_roles(*allowed: Role) -> Callable[..., Principal]:
    """Dependency enforcing that the authenticated principal has one of the allowed roles."""
    allowed_set = set(allowed)

    def _checker(principal: CurrentPrincipal) -> Principal:
        if principal.role not in allowed_set:
            raise ForbiddenError("Insufficient role permissions")
        return principal

    return _checker


AdminPrincipal = Annotated[Principal, Depends(require_roles(Role.ADMIN))]
