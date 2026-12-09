"""Admin settings service for LLM, frameworks, retention, webhooks & rules-only state.

Requirements: FR-S-1, FR-S-2, FR-L-8.
"""

from __future__ import annotations

import datetime as dt
import logging
import os
import re
import time
import uuid
from collections.abc import Callable
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session, sessionmaker

from tmp.core.common.capabilities import compute_rules_only_capabilities, merge_llm_settings
from tmp.core.common.config import AppSettings
from tmp.core.common.db import require_tenant_id, tenant_session
from tmp.core.common.exceptions import ConfigurationError
from tmp.core.common.storage import ArtifactStore
from tmp.core.model.notifications import (
    WEBHOOK_SETTINGS_KEY,
    WebhookEndpointConfig,
    WebhookSettingsPayload,
)
from tmp.core.model.orm import (
    AuditLogORM,
    ExportORM,
    InputORM,
    ModelVersionORM,
    RunInputORM,
    RunORM,
)
from tmp.core.model.repos_identity import PlatformRepository

LLM_SETTINGS_KEY = "llm"
FRAMEWORK_SETTINGS_KEY = "frameworks"
RETENTION_SETTINGS_KEY = "retention"
ADAPTER_SETTINGS_KEY = "adapters"
BRANDING_SETTINGS_KEY = "branding"

SUPPORTED_METHODOLOGIES: tuple[str, ...] = ("stride", "pasta", "linddun")
SUPPORTED_TAXONOMIES: tuple[str, ...] = (
    "cwe",
    "capec",
    "attack",
    "owasp_api",
    "owasp_llm",
    "atlas",
)

_ENV_VAR_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,127}$")
_INLINE_SECRET_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{10,}|Bearer\s+[A-Za-z0-9._-]{8,})",
    re.IGNORECASE,
)

logger = logging.getLogger("tmp.core.model.platform_settings")


def _default_methodologies() -> list[Literal["stride", "pasta", "linddun"]]:
    return ["stride"]


def _default_taxonomies() -> list[
    Literal["cwe", "capec", "attack", "owasp_api", "owasp_llm", "atlas"]
]:
    return ["cwe", "capec", "attack", "owasp_api"]


def load_effective_llm_settings(
    session: Session,
    settings: AppSettings,
) -> tuple[AppSettings, dict[str, Any] | None]:
    """Load tenant LLM settings from Postgres and merge onto AppSettings (FR-S-1)."""
    row = PlatformRepository(session).get_setting(LLM_SETTINGS_KEY)
    db_cfg = dict(row.value) if row is not None and isinstance(row.value, dict) else None
    return merge_llm_settings(settings, db_cfg), db_cfg


LLMPruner = Callable[[Session, dt.datetime, bool], int]
LLMTestRunner = Callable[[AppSettings, dict[str, Any]], tuple[bool, str, str, str, str | None, str]]


def _assert_no_inline_secret(value: str | None, field_name: str) -> None:
    if value and _INLINE_SECRET_RE.search(value):
        raise ValueError(f"{field_name} must reference an env var name, never an inline secret")


class LLMProviderSetting(BaseModel):
    """Provider definition storing env var name only, never plaintext credentials (FR-S-1)."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=64)
    kind: Literal["anthropic", "openai", "gemini", "openai_compatible", "mock"]
    api_base: str | None = Field(default=None, max_length=512)
    api_key_env: str | None = Field(default=None, max_length=128)
    redaction_required: bool = True

    @field_validator("api_base")
    @classmethod
    def _check_api_base(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        clean = value.strip()
        if not (clean.startswith("https://") or clean.startswith("http://")):
            raise ValueError("api_base must use http:// or https://")
        _assert_no_inline_secret(clean, "api_base")
        return clean

    @field_validator("api_key_env")
    @classmethod
    def _check_api_key_env(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        clean = value.strip()
        _assert_no_inline_secret(clean, "api_key_env")
        if not _ENV_VAR_RE.match(clean):
            raise ValueError("api_key_env must match ^[A-Z][A-Z0-9_]{1,127}$")
        return clean


class LLMJobClassSetting(BaseModel):
    """Per-job-class model routing parameters (FR-L-2)."""

    model_config = ConfigDict(extra="forbid")

    provider: str = Field(min_length=1, max_length=64)
    model: str = Field(min_length=1, max_length=128)
    max_tokens: int = Field(default=4000, ge=128, le=128000)
    temperature: float = Field(default=0.2, ge=0.0, le=1.0)


class LLMBudgetSetting(BaseModel):
    """Tenant default per-run LLM token and cost caps."""

    model_config = ConfigDict(extra="forbid")

    run_token_budget: int = Field(default=200000, ge=1000, le=10_000_000)
    run_cost_budget_usd: float = Field(default=5.0, ge=0.01, le=5000.0)


class LLMSettingsUpdateInput(BaseModel):
    """Admin payload updating tenant LLM settings (FR-S-1, FR-L-8)."""

    model_config = ConfigDict(extra="forbid")

    providers: list[LLMProviderSetting] = Field(default_factory=list)
    job_classes: dict[str, LLMJobClassSetting] = Field(default_factory=dict)
    budgets: LLMBudgetSetting = Field(default_factory=LLMBudgetSetting)
    log_mode: Literal["metadata_only", "full"] = "metadata_only"
    redaction_required: bool = True
    rules_only: bool = False
    stability_sample_size: int = Field(default=0, ge=0, le=50)

    @field_validator("job_classes")
    @classmethod
    def _check_job_class_names(
        cls, value: dict[str, LLMJobClassSetting]
    ) -> dict[str, LLMJobClassSetting]:
        allowed = {"extraction", "reasoning", "vision", "reporting"}
        for key in value:
            if key not in allowed:
                raise ValueError(f"Unsupported LLM job class '{key}'")
        return value


class LLMProviderView(BaseModel):
    """Read-only view exposing configured status without ever exposing secrets."""

    name: str
    kind: str
    api_base: str | None = None
    api_key_env: str | None = None
    redaction_required: bool = True
    configured: bool = False


class LLMSettingsViewDTO(BaseModel):
    """Effective tenant LLM configuration plus computed rules-only capability indicators."""

    providers: list[LLMProviderView] = Field(default_factory=list)
    job_classes: dict[str, LLMJobClassSetting] = Field(default_factory=dict)
    budgets: LLMBudgetSetting = Field(default_factory=LLMBudgetSetting)
    log_mode: Literal["metadata_only", "full"] = "metadata_only"
    redaction_required: bool = True
    rules_only: bool = False
    stability_sample_size: int = 0
    rules_only_mode: bool = True
    rules_only_reason: str = "no_llm_provider_configured"
    unavailable_capabilities: list[str] = Field(default_factory=list)


class _EnvSecretRefMixin:
    @staticmethod
    def _validate_optional_env_ref(value: str | None, field_name: str) -> str | None:
        if value is None or not value.strip():
            return None
        clean = value.strip()
        _assert_no_inline_secret(clean, field_name)
        if not _ENV_VAR_RE.match(clean):
            raise ValueError(f"{field_name} must match ^[A-Z][A-Z0-9_]{{1,127}}$")
        return clean

    @staticmethod
    def _validate_optional_http_url(value: str | None, field_name: str) -> str | None:
        if value is None or not value.strip():
            return None
        clean = value.strip().rstrip("/")
        if not (clean.startswith("https://") or clean.startswith("http://")):
            raise ValueError(f"{field_name} must use http:// or https://")
        _assert_no_inline_secret(clean, field_name)
        return clean


class AdapterJiraSetting(BaseModel):
    """Optional Jira Cloud/Data Center integration configuration (`FR-O-7`)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    base_url: str | None = Field(default=None, max_length=512)
    project_key: str | None = Field(default=None, max_length=64)
    email_env: str | None = Field(default=None, max_length=128)
    token_env: str | None = Field(default=None, max_length=128)
    issue_type: str = Field(default="Task", max_length=64)

    @field_validator("base_url")
    @classmethod
    def _check_url(cls, v: str | None) -> str | None:
        return _EnvSecretRefMixin._validate_optional_http_url(v, "jira.base_url")

    @field_validator("email_env", "token_env")
    @classmethod
    def _check_env(cls, v: str | None) -> str | None:
        return _EnvSecretRefMixin._validate_optional_env_ref(v, "jira.credential_env")


class AdapterDefectDojoSetting(BaseModel):
    """Optional DefectDojo integration configuration (`FR-O-7`, `FR-X-15`)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    base_url: str | None = Field(default=None, max_length=512)
    engagement_id: int | None = Field(default=None, ge=1)
    token_env: str | None = Field(default=None, max_length=128)
    product_id: int | None = Field(default=None, ge=1)

    @field_validator("base_url")
    @classmethod
    def _check_url(cls, v: str | None) -> str | None:
        return _EnvSecretRefMixin._validate_optional_http_url(v, "defectdojo.base_url")

    @field_validator("token_env")
    @classmethod
    def _check_env(cls, v: str | None) -> str | None:
        return _EnvSecretRefMixin._validate_optional_env_ref(v, "defectdojo.token_env")


class AdapterSonarQubeSetting(BaseModel):
    """Optional SonarQube integration configuration (`FR-X-15`)."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    base_url: str | None = Field(default=None, max_length=512)
    project_key: str | None = Field(default=None, max_length=128)
    token_env: str | None = Field(default=None, max_length=128)
    organization: str | None = Field(default=None, max_length=128)

    @field_validator("base_url")
    @classmethod
    def _check_url(cls, v: str | None) -> str | None:
        return _EnvSecretRefMixin._validate_optional_http_url(v, "sonarqube.base_url")

    @field_validator("token_env")
    @classmethod
    def _check_env(cls, v: str | None) -> str | None:
        return _EnvSecretRefMixin._validate_optional_env_ref(v, "sonarqube.token_env")


class AdaptersSettingsUpdateInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    jira: AdapterJiraSetting = Field(default_factory=AdapterJiraSetting)
    defectdojo: AdapterDefectDojoSetting = Field(default_factory=AdapterDefectDojoSetting)
    sonarqube: AdapterSonarQubeSetting = Field(default_factory=AdapterSonarQubeSetting)


class AdapterJiraView(AdapterJiraSetting):
    configured: bool = False


class AdapterDefectDojoView(AdapterDefectDojoSetting):
    configured: bool = False


class AdapterSonarQubeView(AdapterSonarQubeSetting):
    configured: bool = False


class AdaptersSettingsViewDTO(BaseModel):
    jira: AdapterJiraView = Field(default_factory=AdapterJiraView)
    defectdojo: AdapterDefectDojoView = Field(default_factory=AdapterDefectDojoView)
    sonarqube: AdapterSonarQubeView = Field(default_factory=AdapterSonarQubeView)


class LLMTestResultDTO(BaseModel):
    """Outcome of testing configured LLM provider using a canned prompt."""

    ok: bool
    status: str
    provider: str
    model: str
    validation: str
    latency_ms: int
    error_code: str | None = None
    message: str


class FrameworkSettingsPayload(BaseModel):
    """Enabled modeling methodologies and weakness taxonomies (FR-S-1)."""

    model_config = ConfigDict(extra="forbid")

    enabled_methodologies: list[Literal["stride", "pasta", "linddun"]] = Field(
        default_factory=_default_methodologies, min_length=1
    )
    default_methodology: Literal["stride", "pasta", "linddun"] = "stride"
    enabled_taxonomies: list[
        Literal["cwe", "capec", "attack", "owasp_api", "owasp_llm", "atlas"]
    ] = Field(
        default_factory=_default_taxonomies,
        min_length=1,
    )

    @model_validator(mode="after")
    def _validate_default_in_enabled(self) -> FrameworkSettingsPayload:
        if self.default_methodology not in self.enabled_methodologies:
            raise ValueError("default_methodology must be included in enabled_methodologies")
        self.enabled_methodologies = list(dict.fromkeys(self.enabled_methodologies))
        self.enabled_taxonomies = list(dict.fromkeys(self.enabled_taxonomies))
        return self


class RetentionSettingsPayload(BaseModel):
    """Configurable tenant retention windows in days (FR-S-2)."""

    model_config = ConfigDict(extra="forbid")

    inputs_days: int = Field(default=90, ge=1, le=3650)
    llm_prompts_days: int = Field(default=30, ge=1, le=3650)
    audit_log_days: int = Field(default=365, ge=30, le=3650)
    exports_days: int = Field(default=90, ge=1, le=3650)


def _strip_ctrl_chars(value: str) -> str:
    return "".join(ch for ch in value if ch == " " or (ch >= " " and ch != "\x7f")).strip()


class ReportBrandingSettingsPayload(BaseModel):
    """Tenant output report branding & header/footer template settings (`FR-O-8`)."""

    model_config = ConfigDict(extra="forbid")

    organization_name: str = Field(default="Threat Modeling Platform", min_length=1, max_length=120)
    report_title_prefix: str = Field(default="", max_length=80)
    header_text: str = Field(default="", max_length=200)
    footer_text: str = Field(default="", max_length=200)
    classification_label: str = Field(default="", max_length=60)
    accent_color: str = Field(default="#1F4E79", pattern=r"^#[0-9A-Fa-f]{6}$")

    @field_validator(
        "organization_name",
        "report_title_prefix",
        "header_text",
        "footer_text",
        "classification_label",
    )
    @classmethod
    def _sanitize_text(cls, value: str) -> str:
        clean = _strip_ctrl_chars(value)
        if "<script" in clean.lower():
            raise ValueError("Unsafe markup is not allowed in report branding text")
        return clean


class RetentionSweepDTO(BaseModel):
    """Counts removed (or previewed in dry_run) during retention sweep (FR-S-2)."""

    dry_run: bool
    inputs_deleted: int
    llm_calls_deleted: int
    exports_deleted: int
    audit_deleted: int
    ran_at: dt.datetime


class PlatformSettingsService:
    """Manages tenant settings (`llm`, `frameworks`, `retention`, `webhooks`) cleanly."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session] | None,
        settings: AppSettings,
        artifact_store: ArtifactStore | None = None,
        llm_pruner: LLMPruner | None = None,
        llm_test_runner: LLMTestRunner | None = None,
    ) -> None:
        self._factory = session_factory
        self._settings = settings
        self._artifact_store = artifact_store
        self._llm_pruner = llm_pruner
        self._llm_test_runner = llm_test_runner

    def _require_factory(self) -> sessionmaker[Session]:
        if self._factory is None:
            raise ConfigurationError("Database connection URL is not configured")
        return self._factory

    def _default_llm_dict(self) -> dict[str, Any]:
        return {
            "providers": list(self._settings.llm.providers),
            "job_classes": {k: v.model_dump() for k, v in self._settings.llm.job_classes.items()},
            "budgets": self._settings.budgets.model_dump(),
            "log_mode": self._settings.llm.log_mode,
            "redaction_required": self._settings.llm.redaction_required,
            "rules_only": self._settings.llm.rules_only,
            "stability_sample_size": self._settings.llm.stability_sample_size,
        }

    def _to_llm_view(self, raw: dict[str, Any]) -> LLMSettingsViewDTO:
        cap = compute_rules_only_capabilities(self._settings, db_llm_config=raw)
        providers_view: list[LLMProviderView] = []
        for item in raw.get("providers") or []:
            if not isinstance(item, dict):
                continue
            env_name = item.get("api_key_env")
            configured = bool(env_name and os.environ.get(str(env_name))) or (
                str(item.get("kind")) == "mock"
            )
            providers_view.append(
                LLMProviderView(
                    name=str(item.get("name", "primary")),
                    kind=str(item.get("kind", "openai_compatible")),
                    api_base=str(item["api_base"]) if item.get("api_base") else None,
                    api_key_env=str(env_name) if env_name else None,
                    redaction_required=bool(item.get("redaction_required", True)),
                    configured=configured,
                )
            )
        job_classes: dict[str, LLMJobClassSetting] = {}
        for j_key, j_val in (raw.get("job_classes") or {}).items():
            if isinstance(j_val, dict):
                job_classes[str(j_key)] = LLMJobClassSetting.model_validate(j_val)
        budgets_raw = raw.get("budgets") or self._settings.budgets.model_dump()
        budgets = LLMBudgetSetting.model_validate(budgets_raw)
        log_mode: Literal["metadata_only", "full"] = (
            "full" if raw.get("log_mode") == "full" else "metadata_only"
        )
        return LLMSettingsViewDTO(
            providers=providers_view,
            job_classes=job_classes,
            budgets=budgets,
            log_mode=log_mode,
            redaction_required=bool(raw.get("redaction_required", True)),
            rules_only=bool(raw.get("rules_only", False)),
            stability_sample_size=int(raw.get("stability_sample_size", 0)),
            rules_only_mode=cap.rules_only_mode,
            rules_only_reason=cap.reason,
            unavailable_capabilities=cap.unavailable_capabilities,
        )

    def get_llm_settings(self, *, tenant_id: uuid.UUID) -> LLMSettingsViewDTO:
        with tenant_session(self._require_factory(), tenant_id) as session:
            row = PlatformRepository(session).get_setting(LLM_SETTINGS_KEY)
            merged = self._default_llm_dict()
            if row is not None and isinstance(row.value, dict):
                merged.update(row.value)
            return self._to_llm_view(merged)

    def get_raw_llm_setting(self, tenant_id: uuid.UUID) -> dict[str, Any] | None:
        """Read raw persisted tenant LLM config dict under tenant RLS."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            row = PlatformRepository(session).get_setting(LLM_SETTINGS_KEY)
            return dict(row.value) if row is not None and isinstance(row.value, dict) else None

    def update_llm_settings(
        self,
        *,
        tenant_id: uuid.UUID,
        actor_user_id: uuid.UUID,
        payload: LLMSettingsUpdateInput,
    ) -> LLMSettingsViewDTO:
        with tenant_session(self._require_factory(), tenant_id) as session:
            tid = require_tenant_id(session)
            serialized = payload.model_dump(mode="json")
            PlatformRepository(session).set_setting(key=LLM_SETTINGS_KEY, value=serialized)
            session.add(
                AuditLogORM(
                    tenant_id=tid,
                    actor=actor_user_id,
                    action="settings.llm.updated",
                    target_kind="settings",
                    target_id=tid,
                    summary={
                        "provider_names": [p.name for p in payload.providers],
                        "log_mode": payload.log_mode,
                        "rules_only": payload.rules_only,
                        "stability_sample_size": payload.stability_sample_size,
                    },
                )
            )
            session.commit()
            return self._to_llm_view(serialized)

    def test_llm_connection(
        self,
        *,
        tenant_id: uuid.UUID,
        actor_user_id: uuid.UUID,
    ) -> LLMTestResultDTO:
        start = time.monotonic()
        with tenant_session(self._require_factory(), tenant_id) as session:
            tid = require_tenant_id(session)
            row = PlatformRepository(session).get_setting(LLM_SETTINGS_KEY)
            merged = self._default_llm_dict()
            if row is not None and isinstance(row.value, dict):
                merged.update(row.value)

        view = self._to_llm_view(merged)
        if view.rules_only_mode:
            result = LLMTestResultDTO(
                ok=False,
                status="rules_only",
                provider="none",
                model="none",
                validation="skipped",
                latency_ms=int((time.monotonic() - start) * 1000),
                error_code="rules_only_mode",
                message="LLM disabled or unconfigured; platform runs in rules-only mode.",
            )
        elif self._llm_test_runner is None:
            result = LLMTestResultDTO(
                ok=False,
                status="unavailable",
                provider=view.providers[0].name if view.providers else "none",
                model="unconfigured",
                validation="skipped",
                latency_ms=int((time.monotonic() - start) * 1000),
                error_code="llm_runner_missing",
                message="LLM test runner is not wired.",
            )
        else:
            ok, status, prov_name, model_name, err_code, msg = self._llm_test_runner(
                self._settings, merged
            )
            result = LLMTestResultDTO(
                ok=ok,
                status=status,
                provider=prov_name,
                model=model_name,
                validation="passed" if ok else "failed",
                latency_ms=int((time.monotonic() - start) * 1000),
                error_code=err_code,
                message=msg,
            )

        with tenant_session(self._require_factory(), tenant_id) as session:
            tid = require_tenant_id(session)
            session.add(
                AuditLogORM(
                    tenant_id=tid,
                    actor=actor_user_id,
                    action="settings.llm.tested",
                    target_kind="settings",
                    target_id=tid,
                    summary={
                        "ok": result.ok,
                        "status": result.status,
                        "provider": result.provider,
                        "model": result.model,
                    },
                )
            )
            session.commit()
        return result

    def get_framework_settings(self, *, tenant_id: uuid.UUID) -> FrameworkSettingsPayload:
        with tenant_session(self._require_factory(), tenant_id) as session:
            row = PlatformRepository(session).get_setting(FRAMEWORK_SETTINGS_KEY)
            if row is None or not isinstance(row.value, dict):
                return FrameworkSettingsPayload()
            return FrameworkSettingsPayload.model_validate(row.value)

    def update_framework_settings(
        self,
        *,
        tenant_id: uuid.UUID,
        actor_user_id: uuid.UUID,
        payload: FrameworkSettingsPayload,
    ) -> FrameworkSettingsPayload:
        with tenant_session(self._require_factory(), tenant_id) as session:
            tid = require_tenant_id(session)
            data = payload.model_dump(mode="json")
            PlatformRepository(session).set_setting(key=FRAMEWORK_SETTINGS_KEY, value=data)
            session.add(
                AuditLogORM(
                    tenant_id=tid,
                    actor=actor_user_id,
                    action="settings.frameworks.updated",
                    target_kind="settings",
                    target_id=tid,
                    summary=data,
                )
            )
            session.commit()
            return payload

    def get_retention_settings(self, *, tenant_id: uuid.UUID) -> RetentionSettingsPayload:
        with tenant_session(self._require_factory(), tenant_id) as session:
            row = PlatformRepository(session).get_setting(RETENTION_SETTINGS_KEY)
            if row is None or not isinstance(row.value, dict):
                return RetentionSettingsPayload(inputs_days=self._settings.retention_days)
            return RetentionSettingsPayload.model_validate(row.value)

    def update_retention_settings(
        self,
        *,
        tenant_id: uuid.UUID,
        actor_user_id: uuid.UUID,
        inputs_days: int,
        llm_prompts_days: int,
        audit_log_days: int,
        exports_days: int,
    ) -> RetentionSettingsPayload:
        payload = RetentionSettingsPayload(
            inputs_days=inputs_days,
            llm_prompts_days=llm_prompts_days,
            audit_log_days=audit_log_days,
            exports_days=exports_days,
        )
        with tenant_session(self._require_factory(), tenant_id) as session:
            tid = require_tenant_id(session)
            data = payload.model_dump(mode="json")
            PlatformRepository(session).set_setting(key=RETENTION_SETTINGS_KEY, value=data)
            session.add(
                AuditLogORM(
                    tenant_id=tid,
                    actor=actor_user_id,
                    action="settings.retention.updated",
                    target_kind="settings",
                    target_id=tid,
                    summary=data,
                )
            )
            session.commit()
            return payload

    @staticmethod
    def _env_ready(env_name: str | None) -> bool:
        return bool(env_name and os.environ.get(env_name, "").strip())

    def _build_adapters_view(self, raw: dict[str, Any] | None) -> AdaptersSettingsViewDTO:
        parsed = AdaptersSettingsUpdateInput.model_validate(raw or {})
        return AdaptersSettingsViewDTO(
            jira=AdapterJiraView(
                **parsed.jira.model_dump(),
                configured=bool(
                    parsed.jira.enabled
                    and parsed.jira.base_url
                    and parsed.jira.project_key
                    and self._env_ready(parsed.jira.email_env)
                    and self._env_ready(parsed.jira.token_env)
                ),
            ),
            defectdojo=AdapterDefectDojoView(
                **parsed.defectdojo.model_dump(),
                configured=bool(
                    parsed.defectdojo.enabled
                    and parsed.defectdojo.base_url
                    and parsed.defectdojo.engagement_id
                    and self._env_ready(parsed.defectdojo.token_env)
                ),
            ),
            sonarqube=AdapterSonarQubeView(
                **parsed.sonarqube.model_dump(),
                configured=bool(
                    parsed.sonarqube.enabled
                    and parsed.sonarqube.base_url
                    and parsed.sonarqube.project_key
                    and self._env_ready(parsed.sonarqube.token_env)
                ),
            ),
        )

    def get_adapters_settings(self, *, tenant_id: uuid.UUID) -> AdaptersSettingsViewDTO:
        """Read optional Jira/DefectDojo/SonarQube adapter settings without leaking secrets."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            row = PlatformRepository(session).get_setting(ADAPTER_SETTINGS_KEY)
            raw = row.value if row is not None and isinstance(row.value, dict) else {}
            return self._build_adapters_view(raw)

    def update_adapters_settings(
        self,
        *,
        tenant_id: uuid.UUID,
        actor_user_id: uuid.UUID,
        payload: AdaptersSettingsUpdateInput,
    ) -> AdaptersSettingsViewDTO:
        """Persist optional adapter settings storing env-var refs cleanly (`FR-O-7`, `FR-X-15`)."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            tid = require_tenant_id(session)
            data = payload.model_dump(mode="json")
            PlatformRepository(session).set_setting(key=ADAPTER_SETTINGS_KEY, value=data)
            session.add(
                AuditLogORM(
                    tenant_id=tid,
                    actor=actor_user_id,
                    action="settings.adapters.updated",
                    target_kind="settings",
                    target_id=tid,
                    summary={
                        "jira_enabled": payload.jira.enabled,
                        "defectdojo_enabled": payload.defectdojo.enabled,
                        "sonarqube_enabled": payload.sonarqube.enabled,
                    },
                )
            )
            session.commit()
            return self._build_adapters_view(data)

    def update_webhook_settings(
        self,
        *,
        tenant_id: uuid.UUID,
        actor_user_id: uuid.UUID,
        enabled: bool,
        endpoints: list[dict[str, Any]],
    ) -> WebhookSettingsPayload:
        parsed_eps = [WebhookEndpointConfig.model_validate(ep) for ep in endpoints]
        payload = WebhookSettingsPayload(enabled=enabled, endpoints=parsed_eps)
        with tenant_session(self._require_factory(), tenant_id) as session:
            tid = require_tenant_id(session)
            PlatformRepository(session).set_setting(
                key=WEBHOOK_SETTINGS_KEY,
                value=payload.model_dump(mode="json"),
            )
            session.add(
                AuditLogORM(
                    tenant_id=tid,
                    actor=actor_user_id,
                    action="settings.webhooks.updated",
                    target_kind="settings",
                    target_id=tid,
                    summary={"enabled": enabled, "endpoint_count": len(parsed_eps)},
                )
            )
            session.commit()
            return payload

    def apply_retention_policy(
        self,
        *,
        tenant_id: uuid.UUID,
        actor_user_id: uuid.UUID | None = None,
        dry_run: bool = False,
        now: dt.datetime | None = None,
    ) -> RetentionSweepDTO:
        """Delete expired inputs, LLM logs, exports, and aged audit rows per policy (FR-S-2)."""
        ref_now = now or dt.datetime.now(dt.UTC)
        policy = self.get_retention_settings(tenant_id=tenant_id)
        inputs_cutoff = ref_now - dt.timedelta(days=policy.inputs_days)
        llm_cutoff = ref_now - dt.timedelta(days=policy.llm_prompts_days)
        exports_cutoff = ref_now - dt.timedelta(days=policy.exports_days)
        audit_cutoff = ref_now - dt.timedelta(days=policy.audit_log_days)

        with tenant_session(self._require_factory(), tenant_id) as session:
            tid = require_tenant_id(session)

            # Protect inputs attached to runs producing confirmed model versions
            protected_input_ids = list(
                session.scalars(
                    select(RunInputORM.input_id)
                    .join(RunORM, RunORM.id == RunInputORM.run_id)
                    .join(ModelVersionORM, ModelVersionORM.id == RunORM.result_version_id)
                    .where(ModelVersionORM.is_confirmed.is_(True))
                ).all()
            )
            inp_stmt = select(InputORM).where(InputORM.created_at < inputs_cutoff)
            if protected_input_ids:
                inp_stmt = inp_stmt.where(InputORM.id.notin_(protected_input_ids))
            expired_inputs = list(session.scalars(inp_stmt).all())

            expired_exports = list(
                session.scalars(
                    select(ExportORM).where(ExportORM.created_at < exports_cutoff)
                ).all()
            )
            audit_count = int(
                session.scalar(
                    select(func.count())
                    .select_from(AuditLogORM)
                    .where(AuditLogORM.at < audit_cutoff)
                )
                or 0
            )
            llm_count = (
                self._llm_pruner(session, llm_cutoff, True) if self._llm_pruner is not None else 0
            )

            if not dry_run:
                for inp_row in expired_inputs:
                    session.delete(inp_row)
                for exp_row in expired_exports:
                    session.delete(exp_row)
                if self._llm_pruner is not None:
                    llm_count = self._llm_pruner(session, llm_cutoff, False)
                if audit_count > 0:
                    session.execute(delete(AuditLogORM).where(AuditLogORM.at < audit_cutoff))
                session.add(
                    AuditLogORM(
                        tenant_id=tid,
                        actor=actor_user_id,
                        action="retention.sweep.completed",
                        target_kind="settings",
                        target_id=tid,
                        summary={
                            "inputs_deleted": len(expired_inputs),
                            "llm_calls_deleted": llm_count,
                            "exports_deleted": len(expired_exports),
                            "audit_deleted": audit_count,
                        },
                    )
                )
                session.commit()

                if self._artifact_store is not None:
                    for row_uri in [
                        *(r.storage_uri for r in expired_inputs),
                        *(e.storage_uri for e in expired_exports),
                    ]:
                        try:
                            still_referenced = (
                                session.scalar(
                                    select(func.count())
                                    .select_from(InputORM)
                                    .where(InputORM.storage_uri == row_uri)
                                )
                                or 0
                            ) + (
                                session.scalar(
                                    select(func.count())
                                    .select_from(ExportORM)
                                    .where(ExportORM.storage_uri == row_uri)
                                )
                                or 0
                            )
                            if still_referenced == 0 and self._artifact_store.exists(row_uri):
                                self._artifact_store.delete(row_uri)
                        except Exception as exc:
                            logger.warning(
                                "retention_artifact_delete_failed",
                                extra={"error": type(exc).__name__},
                            )

        return RetentionSweepDTO(
            dry_run=dry_run,
            inputs_deleted=len(expired_inputs),
            llm_calls_deleted=llm_count,
            exports_deleted=len(expired_exports),
            audit_deleted=audit_count,
            ran_at=ref_now,
        )

    def get_branding_settings(self, *, tenant_id: uuid.UUID) -> ReportBrandingSettingsPayload:
        """Read tenant output report branding template configuration (`FR-O-8`)."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            row = PlatformRepository(session).get_setting(BRANDING_SETTINGS_KEY)
            if row is None or not isinstance(row.value, dict):
                return ReportBrandingSettingsPayload()
            return ReportBrandingSettingsPayload.model_validate(row.value)

    def update_branding_settings(
        self,
        *,
        tenant_id: uuid.UUID,
        actor_user_id: uuid.UUID,
        payload: ReportBrandingSettingsPayload,
    ) -> ReportBrandingSettingsPayload:
        """Persist tenant output branding template configuration with audit log (`FR-O-8`)."""
        clean = ReportBrandingSettingsPayload.model_validate(payload.model_dump())
        with tenant_session(self._require_factory(), tenant_id) as session:
            tid = require_tenant_id(session)
            PlatformRepository(session).set_setting(
                key=BRANDING_SETTINGS_KEY,
                value=clean.model_dump(mode="json"),
            )
            session.add(
                AuditLogORM(
                    tenant_id=tid,
                    actor=actor_user_id,
                    action="settings.branding.updated",
                    target_kind="settings",
                    target_id=tid,
                    summary={
                        "organization_name": clean.organization_name,
                        "classification_label": clean.classification_label,
                    },
                )
            )
            session.commit()
            return clean
