"""Typed configuration loader reading defaults.yaml and TMP_* environment variables.

Requirements: FR-A-1, NFR-12.
"""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from tmp.core.common.exceptions import ConfigurationError

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parents[4] / "config" / "defaults.yaml"


class LLMJobClassConfig(BaseModel):
    """Settings for a single LLM job class."""

    provider: str
    model: str
    max_tokens: int
    temperature: float


class LLMSettings(BaseModel):
    """LLM gateway defaults."""

    redaction_required: bool = True
    log_mode: str = "metadata_only"
    llm_confidence_cap: float = 0.8
    vision_confidence_cap: float = 0.5
    rules_only: bool = False
    stability_sample_size: int = 0
    providers: list[dict[str, Any]] = Field(default_factory=list)
    job_classes: dict[str, LLMJobClassConfig] = Field(default_factory=dict)


class BudgetSettings(BaseModel):
    """Token and USD budgets."""

    run_token_budget: int = 200000
    run_cost_budget_usd: float = 5.0


class IngestLimits(BaseModel):
    """Repository ingestion resource limits (FR-C-2)."""

    max_size_mb: int = 100
    max_files: int = 20000
    max_depth: int = 20
    timeout_seconds: int = 300
    max_binary_blob_bytes: int = 1048576
    max_zip_compression_ratio: int = 100
    allowed_local_roots: list[str] = Field(default_factory=list)
    workspace_root: str = ""


class SandboxSettings(BaseModel):
    """Sandboxed ingestion worker profile defaults (FR-C-4, 05-TECH-STACK section 4)."""

    non_root_uid: int = 10001
    non_root_gid: int = 10001
    read_only_root_fs: bool = True
    memory_limit: str = "2g"
    cpus_limit: str = "2.0"
    pids_limit: int = 128
    tmpfs_size_mb: int = 512
    network_mode: str = "git_allowlist_only"
    disable_git_hooks: bool = True


class FeatureFlags(BaseModel):
    """Platform feature toggles."""

    vuln_context: bool = False
    estate: bool = False
    vision_input: bool = False
    rule_learning: bool = False


class OidcSettings(BaseModel):
    """Generic OIDC SSO adapter configuration (FR-A-2, disabled by default)."""

    enabled: bool = False
    provider_name: str = "OIDC"
    issuer: str = ""
    client_id: str = ""
    client_secret_env: str = ""
    authorization_endpoint: str = ""
    token_endpoint: str = ""
    jwks_uri: str = ""
    redirect_uri: str = "http://localhost:5173/auth/oidc/callback"
    scopes: list[str] = Field(default_factory=lambda: ["openid", "email", "profile"])
    default_role: str = "analyst"
    jit_provision: bool = False
    shared_hs256_secret_env: str = ""


class AuthSettings(BaseModel):
    """Authentication and session cookie defaults."""

    cookie_secure: bool = True
    session_ttl_seconds: int = 3600
    secret_key: str | None = None
    oidc: OidcSettings = Field(default_factory=OidcSettings)


class RateLimitSettings(BaseModel):
    """Configurable rate limits for auth and upload endpoints."""

    login_max_attempts: int = 10
    login_window_seconds: int = 60
    upload_max_requests: int = 30


class ModelSettings(BaseModel):
    """Canonical model graph traversal and completeness calculation defaults."""

    graph_max_depth: int = 20
    default_layer_evidence_target: int = 3
    gate_undo_window_seconds: int = 600
    layer_evidence_targets: dict[str, int] = Field(default_factory=dict)


class InputRequirementSpec(BaseModel):
    """Configurable mandatory or recommended input rule for a modeling approach."""

    key: str
    label: str
    accepted_kinds: list[str] = Field(default_factory=list)


class ApproachInputPolicy(BaseModel):
    """Mandatory and recommended input checklist for one modeling approach."""

    mandatory: list[InputRequirementSpec] = Field(default_factory=list)
    recommended: list[InputRequirementSpec] = Field(default_factory=list)


class ProjectInputPolicySettings(BaseModel):
    """Project creation and input validation configuration (FR-P-2, FR-P-4)."""

    max_business_rules: int = 20
    approaches: dict[str, ApproachInputPolicy] = Field(default_factory=dict)


class WorkerSettings(BaseModel):
    """Celery worker timeouts, retry backoff, and SSE streaming defaults (NFR-6)."""

    stage_soft_time_limit_seconds: int = 300
    stage_time_limit_seconds: int = 360
    stage_max_retries: int = 3
    retry_backoff_seconds: int = 2
    retry_backoff_max_seconds: int = 60
    sse_poll_interval_seconds: float = 0.25
    sse_max_events: int = 120


class AppSettings(BaseModel):
    """Top-level validated platform configuration."""

    app_name: str
    environment: str
    database_url: str = ""
    redis_url: str = ""
    artifact_uri: str = "file:///data/artifacts"
    llm: LLMSettings = Field(default_factory=LLMSettings)
    budgets: BudgetSettings = Field(default_factory=BudgetSettings)
    git_allowlist: list[str] = Field(default_factory=list)
    ingest_limits: IngestLimits = Field(default_factory=IngestLimits)
    sandbox: SandboxSettings = Field(default_factory=SandboxSettings)
    features: FeatureFlags = Field(default_factory=FeatureFlags)
    auth: AuthSettings = Field(default_factory=AuthSettings)
    rate_limits: RateLimitSettings = Field(default_factory=RateLimitSettings)
    model: ModelSettings = Field(default_factory=ModelSettings)
    project_inputs: ProjectInputPolicySettings = Field(default_factory=ProjectInputPolicySettings)
    workers: WorkerSettings = Field(default_factory=WorkerSettings)
    retention_days: int = 90


def _read_yaml_defaults(config_path: Path) -> dict[str, Any]:
    raw = yaml.safe_load(config_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Configuration file {config_path} must contain a mapping")
    return dict(raw)


def _read_secret_from_env() -> str | None:
    key_file = os.environ.get("TMP_SECRET_KEY_FILE")
    if key_file:
        return Path(key_file).read_text(encoding="utf-8").strip()
    return os.environ.get("TMP_SECRET_KEY")


def _apply_env_overrides(data: dict[str, Any]) -> dict[str, Any]:
    env_map = {
        "TMP_ENV": "environment",
        "TMP_DATABASE_URL": "database_url",
        "TMP_REDIS_URL": "redis_url",
        "TMP_ARTIFACT_URI": "artifact_uri",
    }
    for env_key, field_name in env_map.items():
        val = os.environ.get(env_key)
        if val is not None:
            data[field_name] = val

    retention = os.environ.get("TMP_RETENTION_DAYS")
    if retention is not None:
        data["retention_days"] = int(retention)

    auth_section = dict(data.get("auth", {}))
    cookie_secure = os.environ.get("TMP_COOKIE_SECURE")
    if cookie_secure is not None:
        auth_section["cookie_secure"] = cookie_secure.lower() in {"1", "true", "yes"}
    secret = _read_secret_from_env()
    if secret is not None:
        auth_section["secret_key"] = secret
    data["auth"] = auth_section

    rate_section = dict(data.get("rate_limits", {}))
    login_max = os.environ.get("TMP_LOGIN_RATE_LIMIT")
    if login_max is not None:
        rate_section["login_max_attempts"] = int(login_max)
    data["rate_limits"] = rate_section

    feature_section = dict(data.get("features", {}))
    vuln_flag = os.environ.get("TMP_FEATURE_VULN_CONTEXT")
    if vuln_flag is not None:
        feature_section["vuln_context"] = vuln_flag.strip().lower() in {"1", "true", "yes"}
    data["features"] = feature_section

    git_allowlist_raw = os.environ.get("TMP_GIT_ALLOWLIST")
    if git_allowlist_raw is not None:
        data["git_allowlist"] = [
            item.strip().lower() for item in git_allowlist_raw.split(",") if item.strip()
        ]

    workspace_root = os.environ.get("TMP_WORKSPACE_ROOT")
    if workspace_root is not None and workspace_root.strip():
        ingest_section = dict(data.get("ingest_limits", {}))
        ingest_section["workspace_root"] = workspace_root.strip()
        data["ingest_limits"] = ingest_section
    return data


def resolve_secret_key(settings: AppSettings) -> bytes:
    """Resolve 32-byte signing/encryption key from settings or generate ephemeral dev key."""
    raw = settings.auth.secret_key or _read_secret_from_env()
    if not raw:
        if settings.environment == "production":
            raise ConfigurationError("TMP_SECRET_KEY or TMP_SECRET_KEY_FILE must be configured")
        return os.urandom(32)
    try:
        decoded = bytes.fromhex(raw)
        if len(decoded) >= 32:
            return decoded[:32]
    except ValueError:
        pass
    import hashlib

    return hashlib.sha256(raw.encode("utf-8")).digest()


@lru_cache(maxsize=4)
def load_settings(config_path: Path | None = None) -> AppSettings:
    """Load validated settings from YAML defaults and environment overrides."""
    path = config_path or Path(os.environ.get("TMP_CONFIG_FILE", str(DEFAULT_CONFIG_PATH)))
    data = _read_yaml_defaults(path)
    data = _apply_env_overrides(data)
    return AppSettings.model_validate(data)
