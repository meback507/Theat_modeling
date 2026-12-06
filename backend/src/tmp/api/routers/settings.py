"""Settings routes (`08-API-SPEC.md` §8).

Requirements: FR-S-1, FR-S-2, FR-T-6, FR-L-8, FR-A-3, FR-A-5.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request

from tmp.api.deps.audit import audited, set_audit_context
from tmp.api.deps.auth import RuntimeDep, require_roles
from tmp.api.schemas.risk import RiskSettingsPayload
from tmp.api.schemas.settings import (
    AdaptersSettingsResponse,
    AdaptersSettingsUpdateRequest,
    FrameworkSettingsPayload,
    LLMSettingsResponse,
    LLMSettingsUpdateRequest,
    LLMTestResponse,
    ReportBrandingSettingsPayload,
    RetentionSettingsPayload,
    RetentionSweepRequest,
    RetentionSweepResponse,
    TenantKeyListResponse,
    TenantKeyRotationResponse,
)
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
    """Read tenant risk scoring method & matrix thresholds (`admin`)."""
    cfg = runtime.risk_service.get_risk_settings(tenant_id=principal.tenant_id)
    return RiskSettingsPayload.model_validate(cfg.model_dump())


@router.put("/risk", response_model=RiskSettingsPayload)
@audited(action="settings.risk.updated", target_kind="settings")
def update_risk_settings(
    request: Request,
    body: RiskSettingsPayload,
    principal: AdminPrincipal,
    runtime: RuntimeDep,
) -> RiskSettingsPayload:
    """Update tenant risk scoring method & matrix thresholds (`admin`)."""
    saved = runtime.risk_service.update_risk_settings(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.user_id,
        config=RiskSettingsConfig.model_validate(body.model_dump()),
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=principal.tenant_id,
        summary={"method": saved.method, "critical_min": saved.critical_min},
    )
    return RiskSettingsPayload.model_validate(saved.model_dump())


@router.get("/llm", response_model=LLMSettingsResponse)
def get_llm_settings(
    principal: AdminPrincipal,
    runtime: RuntimeDep,
) -> LLMSettingsResponse:
    """Read tenant LLM config, job classes, logging mode, and rules-only state (`admin`)."""
    return runtime.platform_settings_service.get_llm_settings(tenant_id=principal.tenant_id)


@router.put("/llm", response_model=LLMSettingsResponse)
def update_llm_settings(
    body: LLMSettingsUpdateRequest,
    principal: AdminPrincipal,
    runtime: RuntimeDep,
) -> LLMSettingsResponse:
    """Update LLM providers (env refs only), job classes, and rules-only flag (`admin`)."""
    return runtime.platform_settings_service.update_llm_settings(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.user_id,
        payload=body,
    )


@router.post("/llm/test", response_model=LLMTestResponse)
def test_llm_settings(
    principal: AdminPrincipal,
    runtime: RuntimeDep,
) -> LLMTestResponse:
    """Verify configured LLM connectivity and schema check with a canned prompt (`admin`)."""
    return runtime.platform_settings_service.test_llm_connection(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.user_id,
    )


@router.get("/frameworks", response_model=FrameworkSettingsPayload)
def get_framework_settings(
    principal: AdminPrincipal,
    runtime: RuntimeDep,
) -> FrameworkSettingsPayload:
    """Read enabled modeling methodologies and weakness taxonomies (`admin`)."""
    return runtime.platform_settings_service.get_framework_settings(tenant_id=principal.tenant_id)


@router.put("/frameworks", response_model=FrameworkSettingsPayload)
def update_framework_settings(
    body: FrameworkSettingsPayload,
    principal: AdminPrincipal,
    runtime: RuntimeDep,
) -> FrameworkSettingsPayload:
    """Update enabled modeling methodologies and weakness taxonomies (`admin`)."""
    return runtime.platform_settings_service.update_framework_settings(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.user_id,
        payload=body,
    )


@router.get("/retention", response_model=RetentionSettingsPayload)
def get_retention_settings(
    principal: AdminPrincipal,
    runtime: RuntimeDep,
) -> RetentionSettingsPayload:
    """Read tenant data retention windows (`admin`)."""
    return runtime.platform_settings_service.get_retention_settings(tenant_id=principal.tenant_id)


@router.put("/retention", response_model=RetentionSettingsPayload)
def update_retention_settings(
    body: RetentionSettingsPayload,
    principal: AdminPrincipal,
    runtime: RuntimeDep,
) -> RetentionSettingsPayload:
    """Update tenant data retention windows (`admin`)."""
    return runtime.platform_settings_service.update_retention_settings(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.user_id,
        inputs_days=body.inputs_days,
        llm_prompts_days=body.llm_prompts_days,
        audit_log_days=body.audit_log_days,
        exports_days=body.exports_days,
    )


@router.get("/adapters", response_model=AdaptersSettingsResponse)
def get_adapters_settings(
    principal: AdminPrincipal,
    runtime: RuntimeDep,
) -> AdaptersSettingsResponse:
    """Read optional external Jira/DefectDojo/SonarQube adapter configuration (`admin`)."""
    return runtime.platform_settings_service.get_adapters_settings(tenant_id=principal.tenant_id)


@router.put("/adapters", response_model=AdaptersSettingsResponse)
def update_adapters_settings(
    body: AdaptersSettingsUpdateRequest,
    principal: AdminPrincipal,
    runtime: RuntimeDep,
) -> AdaptersSettingsResponse:
    """Update optional adapter URLs and env-var credential references (`admin`)."""
    return runtime.platform_settings_service.update_adapters_settings(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.user_id,
        payload=body,
    )


@router.get("/branding", response_model=ReportBrandingSettingsPayload)
def get_branding_settings(
    principal: AdminPrincipal,
    runtime: RuntimeDep,
) -> ReportBrandingSettingsPayload:
    """Read tenant report template branding configuration (`FR-O-8`, `admin`)."""
    return runtime.platform_settings_service.get_branding_settings(tenant_id=principal.tenant_id)


@router.put("/branding", response_model=ReportBrandingSettingsPayload)
def update_branding_settings(
    body: ReportBrandingSettingsPayload,
    principal: AdminPrincipal,
    runtime: RuntimeDep,
) -> ReportBrandingSettingsPayload:
    """Update tenant report template branding configuration (`FR-O-8`, `admin`)."""
    return runtime.platform_settings_service.update_branding_settings(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.user_id,
        payload=body,
    )


@router.get("/keys", response_model=TenantKeyListResponse)
def list_tenant_keys(
    principal: AdminPrincipal,
    runtime: RuntimeDep,
) -> TenantKeyListResponse:
    """List non-secret metadata for the caller tenant's DEK versions (`FR-A-6`, `admin`)."""
    items = runtime.tenant_key_service.list_keys(tenant_id=principal.tenant_id)
    return TenantKeyListResponse(items=items)


@router.post("/keys/rotate", response_model=TenantKeyRotationResponse)
def rotate_tenant_key(
    principal: AdminPrincipal,
    runtime: RuntimeDep,
) -> TenantKeyRotationResponse:
    """Perform online per-tenant DEK rotation & re-encrypt user TOTP secrets (`FR-A-6`, `admin`)."""
    return runtime.tenant_key_service.rotate_key(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.user_id,
        reencrypt_user_totp=True,
        legacy_secret_key=runtime.secret_key,
    )


@router.post("/retention/sweep", response_model=RetentionSweepResponse)
def run_retention_sweep(
    body: RetentionSweepRequest,
    principal: AdminPrincipal,
    runtime: RuntimeDep,
) -> RetentionSweepResponse:
    """Execute or dry-run the caller tenant's data retention sweep (`FR-S-2`, `admin`)."""
    return runtime.platform_settings_service.apply_retention_policy(
        tenant_id=principal.tenant_id,
        actor_user_id=principal.user_id,
        dry_run=body.dry_run,
    )
