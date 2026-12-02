"""Audit log query and formula-safe export route (`08-API-SPEC.md` §8).

Requirements: FR-A-3, FR-A-5, FR-A-6.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response

from tmp.api.deps.auth import RuntimeDep, require_roles
from tmp.api.schemas.settings import AuditEntryResponse, AuditListResponse
from tmp.core.model.auth_service import Principal
from tmp.core.model.enums import Role

router = APIRouter(tags=["audit"])

LeadOrAdminPrincipal = Annotated[
    Principal,
    Depends(require_roles(Role.ADMIN, Role.SECURITY_LEAD)),
]


@router.get("/audit", response_model=None)
def query_audit_log(
    principal: LeadOrAdminPrincipal,
    runtime: RuntimeDep,
    action: str | None = None,
    actor: uuid.UUID | None = None,
    target_kind: str | None = None,
    since: dt.datetime | None = None,
    until: dt.datetime | None = None,
    cursor: str | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    format: Literal["json", "csv"] = "json",
) -> AuditListResponse | Response:
    """Filter or export immutable tenant audit records (`admin`, `security_lead`)."""
    if format == "csv":
        csv_text = runtime.audit_service.export_csv(
            tenant_id=principal.tenant_id,
            action=action,
            actor=actor,
            target_kind=target_kind,
            since=since,
            until=until,
        )
        return Response(
            content=csv_text,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="audit-log.csv"'},
        )

    page = runtime.audit_service.list_entries(
        tenant_id=principal.tenant_id,
        action=action,
        actor=actor,
        target_kind=target_kind,
        since=since,
        until=until,
        cursor=cursor,
        limit=limit,
    )
    return AuditListResponse(
        items=[
            AuditEntryResponse(
                id=e.id,
                actor=e.actor,
                action=e.action,
                target_kind=e.target_kind,
                target_id=e.target_id,
                summary=e.summary,
                at=e.at,
            )
            for e in page.items
        ],
        next_cursor=page.next_cursor,
        total=page.total,
    )
