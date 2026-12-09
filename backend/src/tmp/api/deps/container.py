"""API application runtime container wiring core services without exposing SQLAlchemy to API.

Requirements: FR-A-1, FR-A-3, FR-A-5, FR-S-3.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from tmp.core.common.capabilities import merge_llm_settings
from tmp.core.common.config import (
    AppSettings,
    load_settings,
    resolve_secret_key,
)
from tmp.core.common.db import create_db_engine, create_session_factory
from tmp.core.common.exceptions import ServiceUnavailableError
from tmp.core.common.storage import ArtifactStore, FilesystemArtifactStore
from tmp.core.kb.service import KBQueryService
from tmp.core.llm.gateway import GatewayRequest, LLMGateway
from tmp.core.llm.prompts import DataBlock
from tmp.core.llm.providers import LLMProvider
from tmp.core.llm.repositories import LLMCallRepository
from tmp.core.model.auth import FixedWindowRateLimiter, SessionRevocationStore
from tmp.core.model.auth_service import (
    AuditService,
    AuthService,
    TokenService,
    UserService,
)
from tmp.core.model.gate_service import GateService
from tmp.core.model.notifications import (
    HttpxWebhookDispatcher,
    NoopWebhookDispatcher,
    NotificationService,
    WebhookDispatcher,
)
from tmp.core.model.platform_settings import PlatformSettingsService
from tmp.core.model.project_service import ProjectService
from tmp.core.model.risk import RiskService
from tmp.core.model.run_service import RunService
from tmp.core.model.tenant_keys import TenantKeyService
from tmp.engine.rule_learning import RuleLearningService
from tmp.estate.service import EstateService
from tmp.outputs.service import OutputsService
from tmp.review.service import ReviewService
from tmp.vuln.service import VulnService
from tmp.workers.dispatcher import CeleryRunDispatcher


@dataclass
class AppRuntime:
    """Container attached to app.state holding configured services."""

    settings: AppSettings
    engine: Any
    secret_key: bytes
    revocation_store: SessionRevocationStore
    login_limiter: FixedWindowRateLimiter
    upload_limiter: FixedWindowRateLimiter
    artifact_store: ArtifactStore
    auth_service: AuthService
    user_service: UserService
    token_service: TokenService
    audit_service: AuditService
    project_service: ProjectService
    run_service: RunService
    gate_service: GateService
    kb_service: KBQueryService
    rule_learning_service: RuleLearningService
    risk_service: RiskService
    review_service: ReviewService
    outputs_service: OutputsService
    vuln_service: VulnService
    estate_service: EstateService
    platform_settings_service: PlatformSettingsService
    notification_service: NotificationService
    webhook_dispatcher: WebhookDispatcher
    tenant_key_service: TenantKeyService
    llm_provider_override: LLMProvider | None = None
    adapter_transport_override: Any | None = None


def build_runtime(settings: AppSettings | None = None) -> AppRuntime:
    """Build service container from validated configuration."""
    cfg = settings or load_settings()
    secret_key = resolve_secret_key(cfg)
    engine = create_db_engine(cfg.database_url) if cfg.database_url else None
    session_factory = create_session_factory(engine) if engine is not None else None
    revocations = SessionRevocationStore()
    limiter = FixedWindowRateLimiter(
        max_requests=cfg.rate_limits.login_max_attempts,
        window_seconds=cfg.rate_limits.login_window_seconds,
    )
    upload_limiter = FixedWindowRateLimiter(
        max_requests=cfg.rate_limits.upload_max_requests,
        window_seconds=cfg.rate_limits.login_window_seconds,
    )
    artifact_store = FilesystemArtifactStore(artifact_uri=cfg.artifact_uri)
    dispatcher = CeleryRunDispatcher()
    webhook_dispatcher: WebhookDispatcher = (
        NoopWebhookDispatcher() if cfg.environment == "test" else HttpxWebhookDispatcher()
    )
    run_service = RunService(
        session_factory=session_factory,
        settings=cfg,
        dispatcher=dispatcher,
        webhook_dispatcher=webhook_dispatcher,
    )
    gate_service = GateService(
        session_factory=session_factory,
        settings=cfg,
        dispatcher_provider=run_service.get_dispatcher,
    )
    kb_service = KBQueryService(session_factory=session_factory)
    notification_service = NotificationService(
        session_factory=session_factory,
        dispatcher=webhook_dispatcher,
    )
    runtime_box: list[AppRuntime] = []

    def _run_canned_llm_test(
        app_cfg: AppSettings,
        db_llm_cfg: dict[str, Any],
    ) -> tuple[bool, str, str, str, str | None, str]:
        eff_settings = merge_llm_settings(app_cfg, db_llm_cfg)
        providers_raw = eff_settings.llm.providers
        job_classes = eff_settings.llm.job_classes
        provider_override = runtime_box[0].llm_provider_override if runtime_box else None
        gw = LLMGateway(settings=eff_settings, provider=provider_override)
        verify_job = job_classes.get("reasoning") or next(iter(job_classes.values()), None)
        prov_name = (
            verify_job.provider
            if verify_job is not None
            else (str(providers_raw[0].get("name", "primary")) if providers_raw else "primary")
        )
        model_name = verify_job.model if verify_job is not None else "configured-in-settings"
        if not model_name or model_name == "configured-in-settings":
            return (
                False,
                "configuration_error",
                prov_name,
                model_name or "unconfigured",
                "llm_model_not_configured",
                "Configure a model name under LLM Settings job classes before testing.",
            )
        try:
            outcome = gw.invoke(
                GatewayRequest(
                    prompt_id="P-VERIFY-THREAT",
                    prompt_version="v1",
                    variables={
                        "threat": '{"threat_key":"llm-ping","title":"Ping"}',
                        "conditions": '["Health check passes"]',
                    },
                    data_blocks=[
                        DataBlock(
                            kind="file",
                            ref="ping.txt",
                            start_line=1,
                            end_line=1,
                            content="healthcheck ping line",
                        )
                    ],
                )
            )
        except ServiceUnavailableError as exc:
            return False, "provider_error", prov_name, model_name, "llm_unavailable", exc.message
        if outcome.status != "ok":
            return (
                False,
                "validation_failed",
                prov_name,
                model_name,
                outcome.reason or "validation_failed",
                "Provider response failed schema validation.",
            )
        return (
            True,
            "ok",
            prov_name,
            model_name,
            None,
            "LLM gateway connectivity & schema check passed.",
        )

    platform_settings_service = PlatformSettingsService(
        session_factory=session_factory,
        settings=cfg,
        artifact_store=artifact_store,
        llm_pruner=lambda sess, cutoff, dry: (
            LLMCallRepository(sess).count_older_than(cutoff)
            if dry
            else LLMCallRepository(sess).delete_older_than(cutoff)
        ),
        llm_test_runner=_run_canned_llm_test,
    )

    project_service = ProjectService(
        session_factory=session_factory,
        artifact_store=artifact_store,
        settings=cfg,
    )
    tenant_key_service = TenantKeyService(
        session_factory=session_factory,
        master_secret=secret_key,
    )

    runtime = AppRuntime(
        settings=cfg,
        engine=engine,
        secret_key=secret_key,
        revocation_store=revocations,
        login_limiter=limiter,
        upload_limiter=upload_limiter,
        artifact_store=artifact_store,
        auth_service=AuthService(
            session_factory=session_factory,
            auth_settings=cfg.auth,
            secret_key=secret_key,
            revocation_store=revocations,
            tenant_key_service=tenant_key_service,
        ),
        user_service=UserService(session_factory),
        token_service=TokenService(session_factory),
        audit_service=AuditService(session_factory),
        project_service=project_service,
        run_service=run_service,
        gate_service=gate_service,
        kb_service=kb_service,
        rule_learning_service=RuleLearningService(
            session_factory=session_factory,
            settings=cfg,
        ),
        risk_service=RiskService(session_factory=session_factory, settings=cfg),
        review_service=ReviewService(
            session_factory=session_factory,
            settings=cfg,
            webhook_dispatcher=webhook_dispatcher,
        ),
        outputs_service=OutputsService(
            session_factory=session_factory,
            artifact_store=artifact_store,
            settings=cfg,
        ),
        vuln_service=VulnService(
            session_factory=session_factory,
            artifact_store=artifact_store,
            settings=cfg,
            provider_getter=lambda: runtime_box[0].llm_provider_override if runtime_box else None,
            llm_settings_getter=platform_settings_service.get_raw_llm_setting,
        ),
        estate_service=EstateService(
            session_factory=session_factory,
            artifact_store=artifact_store,
            settings=cfg,
            project_service=project_service,
        ),
        platform_settings_service=platform_settings_service,
        notification_service=notification_service,
        webhook_dispatcher=webhook_dispatcher,
        tenant_key_service=tenant_key_service,
    )
    runtime_box.append(runtime)
    return runtime
