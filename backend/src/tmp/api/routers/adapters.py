"""Optional Jira, DefectDojo, and SonarQube integration routes (`FR-O-7`, `FR-X-15`).

Platform core workflows remain 100% standalone when adapters are unconfigured (`AGENTS.md` Rule 11).
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from typing import Annotated

from fastapi import APIRouter, Depends, Request

from tmp.adapters.defectdojo import DefectDojoAdapter, DefectDojoAdapterConfig
from tmp.adapters.http_base import (
    NormalizedExternalFinding,
    ThreatExportItem,
    normalized_findings_to_sarif_bytes,
)
from tmp.adapters.jira import JiraAdapter, JiraAdapterConfig
from tmp.adapters.sonarqube import SonarQubeAdapter, SonarQubeAdapterConfig
from tmp.api.deps.audit import audited, set_audit_context
from tmp.api.deps.auth import RuntimeDep, require_roles
from tmp.api.deps.container import AppRuntime
from tmp.api.schemas.adapters import (
    DefectDojoSyncRequest,
    DefectDojoSyncResponse,
    JiraSyncRequest,
    JiraSyncResponse,
    SonarQubePullRequest,
    SonarQubePullResponse,
)
from tmp.core.common.exceptions import ValidationError
from tmp.core.model.auth_service import Principal
from tmp.core.model.enums import Role

router = APIRouter(prefix="/adapters", tags=["adapters"])

WriterPrincipal = Annotated[
    Principal,
    Depends(require_roles(Role.ADMIN, Role.SECURITY_LEAD, Role.ANALYST)),
]


def _load_version_export_threats(
    *,
    runtime: AppRuntime,
    tenant_id: uuid.UUID,
    version_id: uuid.UUID,
) -> list[ThreatExportItem]:
    page = runtime.review_service.list_version_threats(
        tenant_id=tenant_id,
        version_id=version_id,
        limit=200,
    )
    return [
        ThreatExportItem(
            id=str(t.id),
            threat_key=t.threat_key,
            title=t.title,
            scenario=t.scenario,
            risk_level=t.risk_level.value if t.risk_level else "medium",
            state=t.state.value,
            weakness_class=t.weakness_class,
        )
        for t in page.items
    ]


def _import_normalized_to_vuln(
    *,
    runtime: AppRuntime,
    principal: Principal,
    tool_name: str,
    findings: Sequence[NormalizedExternalFinding],
    snapshot_id: uuid.UUID | None,
    import_to_vuln: bool,
) -> tuple[uuid.UUID | None, int]:
    if not import_to_vuln or not findings:
        return None, 0
    if not runtime.settings.features.vuln_context:
        raise ValidationError(
            "Vulnerability Context feature flag must be enabled when import_to_vuln=true"
        )
    sarif_bytes = normalized_findings_to_sarif_bytes(tool_name=tool_name, findings=findings)
    batch = runtime.vuln_service.import_findings(
        tenant_id=principal.tenant_id,
        files=[(f"{tool_name}-pull.sarif.json", sarif_bytes)],
        snapshot_id=snapshot_id,
        format_hint="sarif",
        tool_override=tool_name,
        imported_by=principal.user_id,
    )
    return batch.import_id, batch.total_findings


@router.post("/jira/sync", response_model=JiraSyncResponse)
@audited(action="adapter.jira.synced", target_kind="model_version")
def sync_jira_threats(
    request: Request,
    body: JiraSyncRequest,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> JiraSyncResponse:
    """Push unlinked threats to Jira and apply two-way Jira status updates (`FR-O-7`)."""
    cfg_view = runtime.platform_settings_service.get_adapters_settings(
        tenant_id=principal.tenant_id
    ).jira
    if not cfg_view.enabled or not cfg_view.base_url or not cfg_view.project_key:
        raise ValidationError("Jira adapter is not enabled or configured")
    if not cfg_view.email_env or not cfg_view.token_env:
        raise ValidationError("Jira credential env vars are missing")

    adapter = JiraAdapter(
        JiraAdapterConfig(
            enabled=True,
            base_url=cfg_view.base_url,
            project_key=cfg_view.project_key,
            email_env=cfg_view.email_env,
            token_env=cfg_view.token_env,
            issue_type=cfg_view.issue_type,
        ),
        transport=runtime.adapter_transport_override,
    )
    threats = _load_version_export_threats(
        runtime=runtime, tenant_id=principal.tenant_id, version_id=body.version_id
    )
    sync_res = adapter.reconcile_two_way(
        threats,
        linked_keys=body.linked_keys,
        local_updated_ids=set(body.local_updated_ids),
        push_missing=body.push_missing,
    )

    applied_count = 0
    if body.apply_pull_updates:
        for upd in sync_res.pull_updates:
            runtime.review_service.bulk_update_threats(
                tenant_id=principal.tenant_id,
                threat_ids=[uuid.UUID(upd.threat_id)],
                action="set_state",
                value=upd.to_state,
                reason=f"Two-way Jira status sync ({upd.issue_key}: {upd.jira_status})",
                expires_on=None,
                actor_user_id=principal.user_id,
                actor_role=principal.role,
            )
            applied_count += 1

    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=body.version_id,
        summary={
            "created": len(sync_res.created),
            "applied_pull_updates": applied_count,
            "pushed_transitions": len(sync_res.pushed_transitions),
        },
    )
    return JiraSyncResponse(
        created_keys={c.threat_id: c.issue_key for c in sync_res.created},
        pushed_transitions_count=len(sync_res.pushed_transitions),
        applied_state_updates=applied_count,
        pull_updates=[
            {
                "threat_id": p.threat_id,
                "issue_key": p.issue_key,
                "from_state": p.from_state,
                "to_state": p.to_state,
            }
            for p in sync_res.pull_updates
        ],
        unchanged_count=sync_res.unchanged_count,
    )


@router.post("/defectdojo/sync", response_model=DefectDojoSyncResponse)
@audited(action="adapter.defectdojo.synced", target_kind="adapter")
def sync_defectdojo(
    request: Request,
    body: DefectDojoSyncRequest,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> DefectDojoSyncResponse:
    """Push modeled threats to DefectDojo or pull active findings into VC (`FR-O-7`, `FR-X-15`)."""
    cfg_view = runtime.platform_settings_service.get_adapters_settings(
        tenant_id=principal.tenant_id
    ).defectdojo
    eng_id = body.engagement_id or cfg_view.engagement_id
    if not cfg_view.enabled or not cfg_view.base_url or not eng_id or not cfg_view.token_env:
        raise ValidationError("DefectDojo adapter is not enabled or configured")

    adapter = DefectDojoAdapter(
        DefectDojoAdapterConfig(
            enabled=True,
            base_url=cfg_view.base_url,
            engagement_id=eng_id,
            token_env=cfg_view.token_env,
            product_id=cfg_view.product_id,
        ),
        transport=runtime.adapter_transport_override,
    )

    if body.mode == "push":
        if body.version_id is None:
            raise ValidationError("version_id is required when mode='push'")
        threats = _load_version_export_threats(
            runtime=runtime, tenant_id=principal.tenant_id, version_id=body.version_id
        )
        push_res = adapter.push_threats(engagement_id=eng_id, threats=threats)
        set_audit_context(
            request,
            tenant_id=principal.tenant_id,
            actor=principal.user_id,
            target_id=body.version_id,
            summary={"mode": "push", "engagement_id": eng_id, "count": push_res.pushed_count},
        )
        return DefectDojoSyncResponse(
            mode="push",
            engagement_id=eng_id,
            pushed_test_id=push_res.test_id,
            pushed_count=push_res.pushed_count,
        )

    findings = adapter.pull_findings(engagement_id=eng_id, active_only=body.active_only)
    imp_id, imp_count = _import_normalized_to_vuln(
        runtime=runtime,
        principal=principal,
        tool_name="defectdojo",
        findings=findings,
        snapshot_id=body.snapshot_id,
        import_to_vuln=body.import_to_vuln,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=imp_id,
        summary={"mode": "pull", "engagement_id": eng_id, "findings": len(findings)},
    )
    return DefectDojoSyncResponse(
        mode="pull",
        engagement_id=eng_id,
        findings=findings,
        vuln_import_id=imp_id,
        imported_findings_count=imp_count,
    )


@router.post("/sonarqube/pull", response_model=SonarQubePullResponse)
@audited(action="adapter.sonarqube.pulled", target_kind="vuln_import")
def pull_sonarqube_issues(
    request: Request,
    body: SonarQubePullRequest,
    principal: WriterPrincipal,
    runtime: RuntimeDep,
) -> SonarQubePullResponse:
    """Pull live SonarQube issues cleanly into Vulnerability Context findings (`FR-X-15`)."""
    cfg_view = runtime.platform_settings_service.get_adapters_settings(
        tenant_id=principal.tenant_id
    ).sonarqube
    if (
        not cfg_view.enabled
        or not cfg_view.base_url
        or not cfg_view.project_key
        or not cfg_view.token_env
    ):
        raise ValidationError("SonarQube adapter is not enabled or configured")

    adapter = SonarQubeAdapter(
        SonarQubeAdapterConfig(
            enabled=True,
            base_url=cfg_view.base_url,
            project_key=cfg_view.project_key,
            token_env=cfg_view.token_env,
            organization=cfg_view.organization,
        ),
        transport=runtime.adapter_transport_override,
    )
    findings = adapter.pull_issues(types=body.types, page_size=body.page_size)
    imp_id, imp_count = _import_normalized_to_vuln(
        runtime=runtime,
        principal=principal,
        tool_name="sonarqube",
        findings=findings,
        snapshot_id=body.snapshot_id,
        import_to_vuln=body.import_to_vuln,
    )
    set_audit_context(
        request,
        tenant_id=principal.tenant_id,
        actor=principal.user_id,
        target_id=imp_id,
        summary={"project_key": cfg_view.project_key, "findings": len(findings)},
    )
    return SonarQubePullResponse(
        project_key=cfg_view.project_key,
        findings=findings,
        vuln_import_id=imp_id,
        imported_findings_count=imp_count,
    )
