"""API token endpoints (/tokens).

Requirements: FR-A-1, FR-A-3, FR-A-4, FR-A-5.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Request, Response

from tmp.api.deps.audit import audited, set_audit_context
from tmp.api.deps.auth import CurrentPrincipal, RuntimeDep
from tmp.api.schemas.auth import (
    TokenCreatedResponse,
    TokenCreateRequest,
    TokenListResponse,
    TokenResponse,
)

router = APIRouter(prefix="/tokens", tags=["tokens"])


@router.get("", response_model=TokenListResponse)
def list_tokens(
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> TokenListResponse:
    """List own API tokens (or all tenant tokens for admins)."""
    tokens = runtime.token_service.list_tokens(principal=principal)
    return TokenListResponse(
        items=[TokenResponse(**t.model_dump()) for t in tokens],
        total=len(tokens),
    )


@router.post("", response_model=TokenCreatedResponse, status_code=201)
@audited(action="token.created", target_kind="api_token")
def create_token(
    request: Request,
    body: TokenCreateRequest,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> TokenCreatedResponse:
    """Create a scoped API token; plaintext secret is returned once."""
    created = runtime.token_service.create_token(
        principal=principal,
        name=body.name,
        scopes=body.scopes,
        expires_in_days=body.expires_in_days,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=created.id,
        summary={"name": created.name, "scopes": created.scopes},
    )
    return TokenCreatedResponse(**created.model_dump())


@router.delete("/{token_id}", status_code=204)
@audited(action="token.revoked", target_kind="api_token")
def revoke_token(
    request: Request,
    token_id: uuid.UUID,
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> Response:
    """Revoke an API token owned by the caller (or any token for admins)."""
    revoked = runtime.token_service.revoke_token(principal=principal, token_id=token_id)
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=revoked.id,
        summary={"name": revoked.name, "owner_id": str(revoked.user_id)},
    )
    return Response(status_code=204)
