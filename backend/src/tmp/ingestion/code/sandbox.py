"""Sandboxed worker profile and subprocess environment isolation helpers.

Requirements: FR-C-4, 05-TECH-STACK section 4, 02-ARCHITECTURE section 11.
"""

from __future__ import annotations

import os
from pathlib import Path

from pydantic import BaseModel, ConfigDict

from tmp.core.common.config import AppSettings
from tmp.core.common.exceptions import ConfigurationError

_SAFE_ENV_KEYS = ("PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "LANG", "LC_ALL")


class WorkerSandboxProfile(BaseModel):
    """Typed sandbox constraints applied to ingestion workers and git fetches."""

    model_config = ConfigDict(frozen=True)

    non_root_uid: int
    non_root_gid: int
    read_only_root_fs: bool
    memory_limit: str
    cpus_limit: str
    pids_limit: int
    tmpfs_size_mb: int
    network_mode: str
    disable_git_hooks: bool
    allowed_git_hosts: list[str]


def build_worker_sandbox_profile(settings: AppSettings) -> WorkerSandboxProfile:
    """Construct the immutable worker sandbox profile from validated configuration."""
    sb = settings.sandbox
    return WorkerSandboxProfile(
        non_root_uid=sb.non_root_uid,
        non_root_gid=sb.non_root_gid,
        read_only_root_fs=sb.read_only_root_fs,
        memory_limit=sb.memory_limit,
        cpus_limit=sb.cpus_limit,
        pids_limit=sb.pids_limit,
        tmpfs_size_mb=sb.tmpfs_size_mb,
        network_mode=sb.network_mode,
        disable_git_hooks=sb.disable_git_hooks,
        allowed_git_hosts=list(settings.git_allowlist),
    )


def validate_sandbox_profile(profile: WorkerSandboxProfile) -> None:
    """Verify sandbox hardening invariants required before running untrusted ingestion."""
    if profile.non_root_uid <= 0 or profile.non_root_gid <= 0:
        raise ConfigurationError("Ingestion sandbox worker must run as a non-root UID/GID")
    if not profile.read_only_root_fs:
        raise ConfigurationError("Ingestion sandbox worker requires read_only_root_fs=true")
    if profile.pids_limit <= 0 or profile.tmpfs_size_mb <= 0:
        raise ConfigurationError("Ingestion sandbox worker requires positive PID and tmpfs limits")
    if not profile.disable_git_hooks:
        raise ConfigurationError("Ingestion sandbox worker must neutralize git hooks")
    if profile.network_mode != "git_allowlist_only":
        raise ConfigurationError("Ingestion sandbox worker must restrict network to git allowlist")


def sandboxed_git_env(
    *,
    empty_dir: Path,
    extra_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Return minimal stripped env preventing secret leakage and hook/config execution."""
    empty_cfg = empty_dir / "empty_gitconfig"
    empty_cfg.touch(exist_ok=True)
    empty_tpl = empty_dir / "empty_template"
    empty_tpl.mkdir(parents=True, exist_ok=True)

    env: dict[str, str] = {}
    for key in _SAFE_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val

    env["HOME"] = str(empty_dir)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = str(empty_cfg)
    env["GIT_TEMPLATE_DIR"] = str(empty_tpl)
    env["GIT_ALLOW_PROTOCOL"] = "https:ssh"
    if extra_env:
        env.update(extra_env)
    return env
