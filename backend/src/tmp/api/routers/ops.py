"""Operational health, readiness, and version endpoints.

Requirements: FR-S-3.
"""

from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from tmp.api.deps.auth import AdminPrincipal, RuntimeDep
from tmp.api.schemas.auth import HealthResponse, ReadyResponse, VersionResponse
from tmp.api.schemas.settings import TenantOpsSummaryResponse

router = APIRouter(tags=["operations"])


@router.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    """Liveness check."""
    return HealthResponse(status="ok")


@router.get("/ready", response_model=ReadyResponse)
def ready(runtime: RuntimeDep) -> ReadyResponse | JSONResponse:
    """Readiness check validating database connectivity."""
    db_ok = runtime.auth_service.check_database_ready()
    payload = ReadyResponse(
        status="ready" if db_ok else "not_ready",
        checks={"database": "ok" if db_ok else "unavailable"},
    )
    if not db_ok:
        return JSONResponse(status_code=503, content=payload.model_dump())
    return payload


@router.get("/version", response_model=VersionResponse)
def version(runtime: RuntimeDep) -> VersionResponse:
    """Platform application metadata."""
    return VersionResponse(
        app=runtime.settings.app_name,
        version="0.1.0",
        environment=runtime.settings.environment,
    )


@router.get("/ops/tenant-summary", response_model=TenantOpsSummaryResponse)
def tenant_ops_summary(
    principal: AdminPrincipal,
    runtime: RuntimeDep,
) -> TenantOpsSummaryResponse:
    """Return RLS-scoped operational metrics & active encryption version (`FR-S-4`, `admin`)."""
    return runtime.tenant_key_service.get_tenant_ops_summary(tenant_id=principal.tenant_id)
