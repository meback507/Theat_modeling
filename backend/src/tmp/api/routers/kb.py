"""Knowledge base sources, items search, and rule packs routes (`08-API-SPEC.md` §8).

Requirements: FR-K-1, FR-K-2, FR-K-4.
"""

from __future__ import annotations

from fastapi import APIRouter, Query

from tmp.api.deps.auth import CurrentPrincipal, RuntimeDep
from tmp.api.schemas.kb import (
    KBItemListResponse,
    KBItemResponse,
    KBSourceListResponse,
    KBSourceResponse,
    RulePackListResponse,
    RulePackResponse,
)

router = APIRouter(tags=["kb"])


@router.get("/kb/sources", response_model=KBSourceListResponse)
def list_kb_sources(
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> KBSourceListResponse:
    """List imported knowledge base sources, versions, and licenses (FR-K-1, FR-K-4)."""
    _ = principal
    dtos = runtime.kb_service.list_sources()
    return KBSourceListResponse(
        items=[KBSourceResponse.model_validate(d.model_dump()) for d in dtos]
    )


@router.get("/kb/items", response_model=KBItemListResponse)
def search_kb_items(
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
    source: str | None = None,
    q: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
) -> KBItemListResponse:
    """Search indexed knowledge base codes and titles (`FR-K-1`)."""
    _ = principal
    dtos = runtime.kb_service.search_items(source=source, q=q, limit=limit)
    return KBItemListResponse(items=[KBItemResponse.model_validate(d.model_dump()) for d in dtos])


@router.get("/rules/packs", response_model=RulePackListResponse)
def list_rule_packs(
    principal: CurrentPrincipal,
    runtime: RuntimeDep,
) -> RulePackListResponse:
    """Return active rule packs with versions and manifest hashes (`FR-K-2`)."""
    _ = principal
    dtos = runtime.kb_service.list_rule_packs()
    return RulePackListResponse(
        items=[RulePackResponse.model_validate(d.model_dump()) for d in dtos]
    )
