"""Settings endpoints (08-API-SPEC.md §9): `/settings/risk`.

Requirements: FR-T-6, FR-A-3.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from tmp.api.deps.audit import audited
from tmp.api.deps.auth import RuntimeDep, require_roles
from tmp.api.schemas.risk import RiskSettingsPayload
from tmp.core.model.auth_service import Principal
from tmp.core.model.enums import Role
from tmp.core.model.risk import RiskSettingsConfig

router = APIRouter(prefix="/settings", tags=["settings"])

AdminPrincipal = Annotated[Principal, Depends(require_roles(Role.ADMIN))]


@router.get("/risk", response_model=RiskSettingsPayload)
def get_risk_settings(
    principal: AdminPrincipal,
    runtime: RuntimeDep,
) -> RiskSettingsPayload:
    """Return active risk matrix and scoring method settings (`admin` only)."""
    cfg = runtime.risk_service.get_risk_settings(tenant_id=principal.tenant_id)
    return RiskSettingsPayload.model_validate(cfg.model_dump())


@router.put("/risk", response_model=RiskSettingsPayload)
@audited(action="settings.risk.updated", target_kind="settings")
def update_risk_settings(
    body: RiskSettingsPayload,
    principal: AdminPrincipal,
    runtime: RuntimeDep,
) -> RiskSettingsPayload:
    """Update tenant risk scoring method and matrix thresholds (`admin` only)."""
    cfg = RiskSettingsConfig.model_validate(body.model_dump())
    saved = runtime.risk_service.update_risk_settings(
        tenant_id=principal.tenant_id,
        config=cfg,
        actor_user_id=principal.user_id,
    )
    return RiskSettingsPayload.model_validate(saved.model_dump())
