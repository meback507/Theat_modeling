"""Admin user management endpoints (/users).

Requirements: FR-A-1, FR-A-3, FR-A-5.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Request

from tmp.api.deps.audit import audited, set_audit_context
from tmp.api.deps.auth import AdminPrincipal, RuntimeDep
from tmp.api.schemas.auth import (
    UserCreateRequest,
    UserListResponse,
    UserPatchRequest,
    UserResponse,
)

router = APIRouter(prefix="/users", tags=["users"])


@router.get("", response_model=UserListResponse)
def list_users(
    principal: AdminPrincipal,
    runtime: RuntimeDep,
) -> UserListResponse:
    """List all users in the admin's tenant."""
    users = runtime.user_service.list_users(tenant_id=principal.tenant_id)
    return UserListResponse(
        items=[UserResponse(**u.model_dump()) for u in users],
        total=len(users),
    )


@router.post("", response_model=UserResponse, status_code=201)
@audited(action="user.created", target_kind="user")
def create_user(
    request: Request,
    body: UserCreateRequest,
    principal: AdminPrincipal,
    runtime: RuntimeDep,
) -> UserResponse:
    """Create a local user account within the admin's tenant."""
    created = runtime.user_service.create_user(
        tenant_id=principal.tenant_id,
        email=body.email,
        name=body.name,
        password=body.password,
        role=body.role,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=created.id,
        summary={"email": created.email, "role": created.role.value},
    )
    return UserResponse(**created.model_dump())


@router.patch("/{user_id}", response_model=UserResponse)
@audited(action="user.updated", target_kind="user")
def patch_user(
    request: Request,
    user_id: uuid.UUID,
    body: UserPatchRequest,
    principal: AdminPrincipal,
    runtime: RuntimeDep,
) -> UserResponse:
    """Update a user's role or active status."""
    outcome = runtime.user_service.update_user(
        tenant_id=principal.tenant_id,
        user_id=user_id,
        role=body.role,
        is_active=body.is_active,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=outcome.user.id,
        summary=outcome.diff_summary,
    )
    return UserResponse(**outcome.user.model_dump())
