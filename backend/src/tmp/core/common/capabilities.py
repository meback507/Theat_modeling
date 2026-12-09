"""Rules-only capability detection helpers shared across core, API, and stages (FR-L-8).

Requirements: FR-L-8.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from tmp.core.common.config import AppSettings, BudgetSettings, LLMJobClassConfig, LLMSettings

UNAVAILABLE_CAPABILITIES_WHEN_RULES_ONLY: tuple[str, ...] = (
    "llm_threat_context_generation",
    "llm_abuse_case_generation",
    "llm_diagram_and_doc_extraction",
    "llm_evidence_verification",
    "llm_report_executive_summary",
    "llm_requirement_and_test_enrichment",
)


class RulesOnlyCapabilities(BaseModel):
    """Indicates whether rules-only mode is active and lists disabled LLM features."""

    rules_only_mode: bool
    reason: str
    unavailable_capabilities: list[str] = Field(default_factory=list)


def compute_rules_only_capabilities(
    settings: AppSettings,
    db_llm_config: dict[str, Any] | None = None,
    *,
    provider_override: object | None = None,
) -> RulesOnlyCapabilities:
    """Compute effective rules-only status from app settings, tenant config, and test overrides."""
    if provider_override is not None:
        return RulesOnlyCapabilities(
            rules_only_mode=False,
            reason="provider_override",
            unavailable_capabilities=[],
        )

    if db_llm_config is not None:
        if bool(db_llm_config.get("rules_only", False)):
            return RulesOnlyCapabilities(
                rules_only_mode=True,
                reason="admin_rules_only_enabled",
                unavailable_capabilities=list(UNAVAILABLE_CAPABILITIES_WHEN_RULES_ONLY),
            )
        providers = db_llm_config.get("providers")
        if isinstance(providers, list):
            has_providers = len(providers) > 0
        else:
            has_providers = bool(settings.llm.providers)
    else:
        has_providers = bool(settings.llm.providers)

    if not has_providers:
        return RulesOnlyCapabilities(
            rules_only_mode=True,
            reason="no_llm_provider_configured",
            unavailable_capabilities=list(UNAVAILABLE_CAPABILITIES_WHEN_RULES_ONLY),
        )

    return RulesOnlyCapabilities(
        rules_only_mode=False,
        reason="llm_enabled",
        unavailable_capabilities=[],
    )


def merge_llm_settings(
    settings: AppSettings,
    db_llm_config: dict[str, Any] | None,
) -> AppSettings:
    """Overlay persisted tenant LLM settings onto baseline AppSettings (FR-S-1, FR-L-8)."""
    if not db_llm_config:
        return settings

    raw_providers = db_llm_config.get("providers")
    if isinstance(raw_providers, list):
        providers = [dict(item) for item in raw_providers if isinstance(item, dict)]
    else:
        providers = [dict(item) for item in settings.llm.providers]

    job_classes: dict[str, LLMJobClassConfig] = dict(settings.llm.job_classes)
    raw_jobs = db_llm_config.get("job_classes")
    if isinstance(raw_jobs, dict):
        for j_key, j_val in raw_jobs.items():
            if isinstance(j_val, dict):
                job_classes[str(j_key)] = LLMJobClassConfig.model_validate(j_val)

    raw_budgets = db_llm_config.get("budgets")
    budgets = (
        BudgetSettings.model_validate(raw_budgets)
        if isinstance(raw_budgets, dict)
        else settings.budgets
    )

    eff_llm = LLMSettings(
        redaction_required=bool(
            db_llm_config.get("redaction_required", settings.llm.redaction_required)
        ),
        log_mode=str(db_llm_config.get("log_mode", settings.llm.log_mode)),
        llm_confidence_cap=settings.llm.llm_confidence_cap,
        vision_confidence_cap=settings.llm.vision_confidence_cap,
        rules_only=bool(db_llm_config.get("rules_only", settings.llm.rules_only)),
        stability_sample_size=int(
            db_llm_config.get("stability_sample_size", settings.llm.stability_sample_size)
        ),
        providers=providers,
        job_classes=job_classes,
    )
    return settings.model_copy(update={"llm": eff_llm, "budgets": budgets})
