"""Unit tests for DB LLM settings merge, Gemini gateway routing, and Compose env forwarding.

Requirements: FR-S-1, FR-L-1, FR-L-2, FR-L-8.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any

import pytest
import yaml

from tmp.core.common.capabilities import compute_rules_only_capabilities, merge_llm_settings
from tmp.core.common.config import LLMJobClassConfig, load_settings
from tmp.core.common.exceptions import ValidationError
from tmp.core.common.storage import FilesystemArtifactStore
from tmp.core.llm.gateway import GatewayRequest, LLMGateway
from tmp.core.llm.prompts import DataBlock, PromptRegistry
from tmp.core.llm.providers import ProviderRequest, ProviderResponse
from tmp.ingestion.code.acquire import _create_askpass_script, acquire_git
from tmp.ingestion.code.stage import resolve_repo_https_token

REPO_ROOT = Path(__file__).resolve().parents[3]


class _CapturingProvider:
    """Fake provider capturing outgoing ProviderRequest metadata for assertions."""

    def __init__(self, content: str) -> None:
        self._content = content
        self.calls: list[ProviderRequest] = []

    def complete(self, request: ProviderRequest) -> ProviderResponse:
        self.calls.append(request)
        return ProviderResponse(content=self._content, tokens_in=10, tokens_out=10, cost_usd=0.0)


def test_FR_S_1_merge_llm_settings_applies_db_providers_and_job_classes() -> None:
    """FR-S-1, FR-L-8: DB LLM settings override YAML providers, job_classes, and budgets."""
    base = load_settings()
    assert merge_llm_settings(base, None) is base

    db_cfg: dict[str, Any] = {
        "providers": [
            {
                "name": "primary",
                "kind": "openai_compatible",
                "api_base": "https://generativelanguage.googleapis.com/v1beta/openai/",
                "api_key_env": "GEMINI_API_KEY",
                "redaction_required": True,
            }
        ],
        "job_classes": {
            "extraction": {
                "provider": "primary",
                "model": "gemini-2.5-flash",
                "max_tokens": 2048,
                "temperature": 0.0,
            },
            "reasoning": {
                "provider": "primary",
                "model": "gemini-2.5-pro",
                "max_tokens": 8192,
                "temperature": 0.2,
            },
        },
        "budgets": {
            "run_token_budget": 150000,
            "run_cost_budget_usd": 3.5,
        },
        "log_mode": "full",
        "redaction_required": True,
        "rules_only": False,
        "stability_sample_size": 2,
    }
    merged = merge_llm_settings(base, db_cfg)
    assert len(merged.llm.providers) == 1
    assert merged.llm.providers[0]["api_key_env"] == "GEMINI_API_KEY"
    assert merged.llm.job_classes["extraction"].model == "gemini-2.5-flash"
    assert merged.llm.job_classes["reasoning"].model == "gemini-2.5-pro"
    assert merged.llm.job_classes["vision"].model == base.llm.job_classes["vision"].model
    assert merged.budgets.run_token_budget == 150000
    assert merged.budgets.run_cost_budget_usd == 3.5
    assert merged.llm.log_mode == "full"
    assert merged.llm.stability_sample_size == 2
    assert compute_rules_only_capabilities(merged, db_llm_config=db_cfg).rules_only_mode is False

    # Explicit empty DB providers list overrides any fallback providers
    with_yaml = merged
    cleared = merge_llm_settings(with_yaml, {"providers": [], "rules_only": False})
    assert cleared.llm.providers == []


def test_FR_L_1_gateway_normalizes_gemini_and_openai_compatible(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FR-L-1, FR-L-2: Gateway normalizes Gemini provider model prefix and v1beta base URL."""
    monkeypatch.setenv("TEST_GEMINI_SECRET", "gem-synthetic-test-token")
    base = load_settings()

    payload = (
        '{"fact_key": "authn.required", "value": true, '
        '"evidence_ids": ["E1"], "confidence": 0.8, "searched": ["routes"], "rationale": "ok"}'
    )

    # Native Gemini with /v1beta URL pasted -> strips redundant /v1beta and prefixes gemini/
    native_cfg = merge_llm_settings(
        base,
        {
            "providers": [
                {
                    "name": "primary",
                    "kind": "gemini",
                    "api_base": "https://generativelanguage.googleapis.com/v1beta",
                    "api_key_env": "TEST_GEMINI_SECRET",
                    "redaction_required": True,
                }
            ],
            "job_classes": {
                "extraction": LLMJobClassConfig(
                    provider="primary",
                    model="gemini-2.5-flash",
                    max_tokens=2048,
                    temperature=0.0,
                ).model_dump()
            },
        },
    )
    cap_native = _CapturingProvider(payload)
    gw_native = LLMGateway(settings=native_cfg, provider=cap_native)
    out = gw_native.invoke(
        GatewayRequest(
            prompt_id="P-EXTRACT-SLICE",
            prompt_version="v1",
            variables={
                "language": "python",
                "framework_hint": "fastapi",
                "question": "authn.required",
                "subject": "app.http_endpoint:GET /health",
            },
            data_blocks=[
                DataBlock(kind="file", ref="app.py", start_line=1, end_line=1, content="pass")
            ],
        )
    )
    assert out.status == "ok"
    assert cap_native.calls[0].model == "gemini/gemini-2.5-flash"
    assert cap_native.calls[0].api_base == "https://generativelanguage.googleapis.com"
    assert cap_native.calls[0].api_key == "gem-synthetic-test-token"

    # OpenAI-compatible Gemini endpoint preserves /v1beta/openai/ and prefixes openai/
    compat_cfg = merge_llm_settings(
        base,
        {
            "providers": [
                {
                    "name": "primary",
                    "kind": "openai_compatible",
                    "api_base": "https://generativelanguage.googleapis.com/v1beta/openai/",
                    "api_key_env": "TEST_GEMINI_SECRET",
                    "redaction_required": True,
                }
            ],
            "job_classes": {
                "extraction": {
                    "provider": "primary",
                    "model": "gemini-2.5-flash",
                    "max_tokens": 2048,
                    "temperature": 0.0,
                }
            },
        },
    )
    cap_compat = _CapturingProvider(payload)
    LLMGateway(settings=compat_cfg, provider=cap_compat).invoke(
        GatewayRequest(
            prompt_id="P-EXTRACT-SLICE",
            prompt_version="v1",
            variables={
                "language": "python",
                "framework_hint": "fastapi",
                "question": "authn.required",
                "subject": "app.http_endpoint:GET /health",
            },
            data_blocks=[
                DataBlock(kind="file", ref="app.py", start_line=1, end_line=1, content="pass")
            ],
        )
    )
    assert cap_compat.calls[0].model == "openai/gemini-2.5-flash"
    assert (
        cap_compat.calls[0].api_base == "https://generativelanguage.googleapis.com/v1beta/openai/"
    )
    assert cap_compat.calls[0].api_key == "gem-synthetic-test-token"


def test_FR_S_1_docker_compose_forwards_llm_key_envs() -> None:
    """FR-S-1: Docker Compose api and worker-engine forward configured LLM API key env vars."""
    compose = yaml.safe_load((REPO_ROOT / "deploy" / "docker-compose.yml").read_text("utf-8"))
    for svc_name in ("api", "worker-engine"):
        env = compose["services"][svc_name]["environment"]
        for key in ("GEMINI_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "LLM_API_KEY"):
            assert key in env, f"{svc_name} environment missing {key}"


def test_NFR_10_root_compose_delegates_to_deploy_stack() -> None:
    """NFR-10: Root compose.yaml allows plain `docker compose up` from repository root."""
    root_compose = yaml.safe_load((REPO_ROOT / "compose.yaml").read_text("utf-8"))
    assert root_compose["name"] == "deploy"
    assert "deploy/docker-compose.yml" in root_compose["include"]


def test_FR_V_1_verify_threat_prompt_clarifies_line_numbers_over_char_offsets() -> None:
    """FR-V-1, FR-L-3: P-VERIFY-THREAT states quote_location uses line numbers, not chars."""
    spec = PromptRegistry().load("P-VERIFY-THREAT", "v1")
    assert "line numbers" in spec.template.lower()
    assert "character offsets" in spec.template.lower()
    ql_prop = spec.output_schema["properties"]["conditions"]["items"]["properties"][
        "quote_location"
    ]
    assert "line numbers" in str(ql_prop.get("description", "")).lower()


def test_FR_C_1_config_reads_tmp_git_allowlist_and_workspace_root(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FR-C-1: TMP_GIT_ALLOWLIST and TMP_WORKSPACE_ROOT override defaults cleanly."""
    load_settings.cache_clear()
    try:
        monkeypatch.setenv("TMP_GIT_ALLOWLIST", "GitHub.com, gitlab.com , ")
        monkeypatch.setenv("TMP_WORKSPACE_ROOT", "/data/artifacts/workspaces")
        settings = load_settings()
        assert settings.git_allowlist == ["github.com", "gitlab.com"]
        assert settings.ingest_limits.workspace_root == "/data/artifacts/workspaces"

        load_settings.cache_clear()
        monkeypatch.setenv("TMP_GIT_ALLOWLIST", "")
        empty_settings = load_settings()
        assert empty_settings.git_allowlist == []
    finally:
        load_settings.cache_clear()


def test_FR_C_1_docker_compose_forwards_git_allowlist_and_tokens() -> None:
    """FR-C-1: Docker Compose forwards TMP_GIT_ALLOWLIST, TMP_WORKSPACE_ROOT, and Git tokens."""
    compose = yaml.safe_load((REPO_ROOT / "deploy" / "docker-compose.yml").read_text("utf-8"))
    services = compose["services"]
    for svc_name in ("api", "worker-ingest", "worker-engine"):
        env = services[svc_name]["environment"]
        assert "TMP_GIT_ALLOWLIST" in env, f"{svc_name} missing TMP_GIT_ALLOWLIST"
    for svc_name in ("worker-ingest", "worker-engine"):
        env = services[svc_name]["environment"]
        for key in ("TMP_WORKSPACE_ROOT", "GIT_TOKEN", "GITHUB_TOKEN"):
            assert key in env, f"{svc_name} missing {key}"


def test_FR_C_1_resolve_repo_https_token_reads_descriptor_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FR-C-1: resolve_repo_https_token resolves valid env var names from stored descriptors."""
    store = FilesystemArtifactStore(artifact_uri=(tmp_path / "artifacts").as_uri())
    tenant_id = uuid.uuid4()
    stored = store.put_bytes(
        tenant_id=tenant_id,
        content=(
            b'{"kind": "repo", "url": "https://github.com/org/repo",'
            b' "ref": "main", "token_ref": "GIT_TOKEN"}'
        ),
    )
    monkeypatch.setenv("GIT_TOKEN", "synthetic-test-pat-value")
    assert resolve_repo_https_token(store, stored.storage_uri) == "synthetic-test-pat-value"

    monkeypatch.delenv("GIT_TOKEN", raising=False)
    assert resolve_repo_https_token(store, stored.storage_uri) is None

    bad_stored = store.put_bytes(
        tenant_id=tenant_id,
        content=(
            b'{"kind": "repo", "url": "https://github.com/org/repo",'
            b' "ref": "main", "token_ref": "ghp_inline_secret"}'
        ),
    )
    assert resolve_repo_https_token(store, bad_stored.storage_uri) is None

    monkeypatch.setenv("GIT_TOKEN", "synthetic-test-pat-value")
    env_prefixed = store.put_bytes(
        tenant_id=tenant_id,
        content=(
            b'{"kind": "repo", "url": "https://github.com/org/repo",'
            b' "ref": "HEAD", "token_ref": "env:GIT_TOKEN"}'
        ),
    )
    assert resolve_repo_https_token(store, env_prefixed.storage_uri) == "synthetic-test-pat-value"


def test_FR_C_1_askpass_posix_handles_username_and_password_prompts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FR-C-1: POSIX GIT_ASKPASS replies with x-access-token for username prompts."""
    import tmp.ingestion.code.acquire as acquire_mod

    monkeypatch.setattr(acquire_mod.os, "name", "posix")
    script = _create_askpass_script(tmp_path)
    assert script.name == "askpass.sh"
    body = script.read_text("utf-8")
    assert "Username" in body
    assert "x-access-token" in body
    assert "$TMP_GIT_TOKEN" in body


def test_FR_C_1_acquire_git_head_omits_branch_and_surfaces_sanitized_stderr(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """FR-C-1: ref='HEAD' omits --branch and clone errors surface redacted stderr detail."""
    import subprocess

    load_settings.cache_clear()
    try:
        monkeypatch.setenv("TMP_GIT_ALLOWLIST", "github.com")
        settings = load_settings()
    finally:
        load_settings.cache_clear()

    seen_cmds: list[list[str]] = []

    def fake_ok_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen_cmds.append(cmd)
        if "clone" in cmd:
            target = Path(cmd[-1])
            target.mkdir(parents=True, exist_ok=True)
            (target / "README.md").write_text("hi\n", encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout=("a" * 40) + "\n", stderr="")

    monkeypatch.setattr("subprocess.run", fake_ok_run)
    ws = acquire_git(
        "https://github.com/org/repo",
        work_dir=tmp_path / "wd_ok",
        settings=settings,
        ref="HEAD",
        resolve_dns=False,
    )
    assert "--branch" not in seen_cmds[0]
    assert ws.file_count == 1

    synthetic_token = "-".join(["pat", "super", "secret"])

    def fake_fail_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            cmd,
            128,
            stdout="",
            stderr=(
                "Cloning into '/tmp/repo'...\n"
                "warning: Could not find remote branch missing to clone.\n"
                "fatal: Remote branch missing not found in upstream origin "
                f"using {synthetic_token}\n"
            ),
        )

    monkeypatch.setattr("subprocess.run", fake_fail_run)
    with pytest.raises(ValidationError) as exc_info:
        acquire_git(
            "https://github.com/org/repo",
            work_dir=tmp_path / "wd_err",
            settings=settings,
            ref="missing",
            https_token=synthetic_token,
            resolve_dns=False,
        )
    msg = str(exc_info.value)
    assert "clone failed" in msg.lower()
    assert "Remote branch missing not found in upstream origin" in msg
    assert synthetic_token not in msg
