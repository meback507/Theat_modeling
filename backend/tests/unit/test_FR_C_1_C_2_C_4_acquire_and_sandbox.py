"""Step 8 TDD tests for safe code acquisition and sandboxed ingestion worker profile.

Requirements: FR-C-1, FR-C-2, FR-C-4.
"""

from __future__ import annotations

import io
import os
import stat
import subprocess
import uuid
import zipfile
from pathlib import Path
from typing import Any

import pytest
import yaml

from tmp.core.common.config import AppSettings, IngestLimits, load_settings
from tmp.core.common.exceptions import ConfigurationError, ValidationError
from tmp.ingestion.code.acquire import (
    acquire_git,
    acquire_local_path,
    acquire_zip,
    cleanup_workspace,
    validate_git_url,
)
from tmp.ingestion.code.limits import validate_relative_path
from tmp.ingestion.code.sandbox import (
    build_worker_sandbox_profile,
    validate_sandbox_profile,
)

REPO_ROOT = Path(__file__).resolve().parents[3]


def _step8_settings(
    tmp_path: Path,
    *,
    git_allowlist: list[str] | None = None,
    max_size_mb: int = 1,
    max_files: int = 20,
    max_depth: int = 4,
    max_binary_blob_bytes: int = 64,
    max_zip_compression_ratio: int = 20,
    allowed_local_roots: list[str] | None = None,
) -> AppSettings:
    base = load_settings()
    return base.model_copy(
        update={
            "environment": "test",
            "git_allowlist": git_allowlist if git_allowlist is not None else [],
            "ingest_limits": IngestLimits(
                max_size_mb=max_size_mb,
                max_files=max_files,
                max_depth=max_depth,
                timeout_seconds=30,
                max_binary_blob_bytes=max_binary_blob_bytes,
                max_zip_compression_ratio=max_zip_compression_ratio,
                allowed_local_roots=allowed_local_roots or [],
                workspace_root=str(tmp_path / "workspaces"),
            ),
        }
    )


def _build_zip_bytes(entries: list[tuple[str, bytes, int | None]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data, mode in entries:
            info = zipfile.ZipInfo(name)
            if mode is not None:
                info.external_attr = mode << 16
            zf.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)
    return buf.getvalue()


def test_FR_C_1_C_4_git_url_allowlist_ssrf_and_credential_safety(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """FR-C-1, FR-C-4: Enforce git_allowlist, SSRF blocking, token scrubbing, no repo cwd."""
    settings_empty = _step8_settings(tmp_path, git_allowlist=[])
    with pytest.raises(ValidationError, match="allowlist"):
        validate_git_url(
            "https://github.com/acme/payments.git",
            git_allowlist=settings_empty.git_allowlist,
            resolve_dns=False,
        )

    settings = _step8_settings(tmp_path, git_allowlist=["github.com"])
    for blocked_url in [
        "file:///etc/passwd",
        "https://gitlab.com/acme/payments.git",
        "https://127.0.0.1/acme/payments.git",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.5/acme/payments.git",
        "https://[::1]/acme/payments.git",
    ]:
        with pytest.raises(ValidationError):
            validate_git_url(
                blocked_url,
                git_allowlist=settings.git_allowlist,
                resolve_dns=False,
            )

    # DNS resolution returning loopback/private IP is also rejected as SSRF
    monkeypatch.setattr(
        "socket.getaddrinfo",
        lambda *_args, **_kwargs: [(2, 1, 6, "", ("127.0.0.1", 443))],
    )
    with pytest.raises(ValidationError, match=r"private|loopback|reserved|SSRF"):
        validate_git_url(
            "https://github.com/acme/payments.git",
            git_allowlist=settings.git_allowlist,
            resolve_dns=True,
        )

    monkeypatch.setattr(
        "socket.getaddrinfo",
        lambda *_args, **_kwargs: [(2, 1, 6, "", ("140.82.121.4", 443))],
    )
    fixture_token = f"tok-{uuid.uuid4().hex}"
    sanitized = validate_git_url(
        f"https://x-token:{fixture_token}@github.com/acme/payments.git",
        git_allowlist=settings.git_allowlist,
        resolve_dns=True,
    )
    assert fixture_token not in sanitized
    assert sanitized == "https://github.com/acme/payments.git"

    # Mock git CLI calls and verify shallow clone, pinned commit, hook neutralization, cwd safety
    recorded_calls: list[dict[str, Any]] = []
    work_dir = tmp_path / "git_work"
    work_dir.mkdir()
    fake_sha = "a" * 40

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        recorded_calls.append({"cmd": cmd, "cwd": kwargs.get("cwd"), "env": kwargs.get("env", {})})
        if "clone" in cmd:
            target = Path(cmd[-1])
            (target / ".git" / "hooks").mkdir(parents=True, exist_ok=True)
            (target / ".git" / "hooks" / "post-checkout.sample").write_text(
                "#!/bin/sh\necho ok\n", encoding="utf-8"
            )
            (target / "app.py").write_text("def ok():\n    return True\n", encoding="utf-8")
        if "rev-parse" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout=f"{fake_sha}\n", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    monkeypatch.setattr("subprocess.run", fake_run)
    workspace = acquire_git(
        "https://github.com/acme/payments.git",
        work_dir=work_dir,
        settings=settings,
        ref="main",
        https_token=fixture_token,
        resolve_dns=True,
    )
    try:
        assert workspace.source_kind == "git"
        assert workspace.pinned_commit == fake_sha
        assert workspace.file_count == 1
        assert fixture_token not in workspace.source_ref
        assert (workspace.workspace_path / "app.py").is_file()
        assert not (workspace.workspace_path / ".git").exists()

        clone_call = next(c for c in recorded_calls if "clone" in c["cmd"])
        assert "--depth" in clone_call["cmd"]
        assert "1" in clone_call["cmd"]
        assert any("core.symlinks=false" in arg for arg in clone_call["cmd"])
        assert any("core.hooksPath=" in arg for arg in clone_call["cmd"])
        # No subprocess runs with cwd inside the cloned repo workspace
        for call in recorded_calls:
            cwd_path = Path(str(call["cwd"])).resolve()
            assert not cwd_path.is_relative_to(workspace.workspace_path.resolve())
    finally:
        cleanup_workspace(workspace)


def test_FR_C_2_zip_security_limits_bomb_traversal_symlink_hooks_and_binary(
    tmp_path: Path,
) -> None:
    """FR-C-2: Reject zip bombs, traversal, symlinks, hooks, oversized trees, large binaries."""
    settings = _step8_settings(
        tmp_path,
        max_size_mb=1,
        max_files=3,
        max_depth=3,
        max_binary_blob_bytes=32,
        max_zip_compression_ratio=10,
    )
    work_dir = tmp_path / "zip_work"
    work_dir.mkdir()

    # 1. Zip bomb / high compression ratio rejected cleanly
    bomb_bytes = _build_zip_bytes([("bomb.txt", b"A" * 200_000, None)])
    with pytest.raises(ValidationError, match=r"compression|size|bomb"):
        acquire_zip(bomb_bytes, work_dir=work_dir, settings=settings)

    # 2. Path traversal entry rejected
    traversal_zip = _build_zip_bytes([("../escape.txt", b"pwn", None)])
    with pytest.raises(ValidationError, match=r"traversal|relative"):
        acquire_zip(traversal_zip, work_dir=work_dir, settings=settings)

    # 3. Absolute path entry rejected
    abs_zip = _build_zip_bytes([("/etc/passwd", b"root:x:0:0", None)])
    with pytest.raises(ValidationError, match=r"(?i)absolute|traversal|relative"):
        acquire_zip(abs_zip, work_dir=work_dir, settings=settings)

    # 4. Zip symlink entry rejected
    symlink_zip = _build_zip_bytes([("evil_link", b"/etc/passwd", stat.S_IFLNK | 0o777)])
    with pytest.raises(ValidationError, match=r"(?i)symlink"):
        acquire_zip(symlink_zip, work_dir=work_dir, settings=settings)

    # 5. Active git hook inside zip rejected
    hook_zip = _build_zip_bytes([(".git/hooks/pre-commit", b"#!/bin/sh\nid\n", None)])
    with pytest.raises(ValidationError, match=r"(?i)hook"):
        acquire_zip(hook_zip, work_dir=work_dir, settings=settings)

    # 6. Depth limit exceeded
    deep_zip = _build_zip_bytes([("a/b/c/d/too_deep.py", b"x = 1\n", None)])
    with pytest.raises(ValidationError, match=r"(?i)depth"):
        acquire_zip(deep_zip, work_dir=work_dir, settings=settings)

    # 7. Max files limit exceeded
    many_zip = _build_zip_bytes([(f"f{i}.py", b"x = 1\n", None) for i in range(4)])
    with pytest.raises(ValidationError, match=r"(?i)file count|max_files"):
        acquire_zip(many_zip, work_dir=work_dir, settings=settings)

    # 8. Binary blob above threshold rejected (incompressible binary payload)
    bin_zip = _build_zip_bytes([("payload.bin", b"\x00" + os.urandom(95), None)])
    with pytest.raises(ValidationError, match=r"(?i)binary"):
        acquire_zip(bin_zip, work_dir=work_dir, settings=settings)

    # 9. Valid safe zip succeeds cleanly and pins deterministic sha256 commit digest
    valid_zip = _build_zip_bytes(
        [
            ("src/app.py", b"from fastapi import FastAPI\napp = FastAPI()\n", None),
            ("README.md", b"# Sample App\n", None),
        ]
    )
    ws = acquire_zip(valid_zip, work_dir=work_dir, settings=settings, source_ref="app.zip")
    try:
        assert ws.source_kind == "zip"
        assert ws.file_count == 2
        assert ws.pinned_commit.startswith("sha256:")
        assert (ws.workspace_path / "src" / "app.py").is_file()
        assert ws.max_depth_seen == 2
    finally:
        cleanup_workspace(ws)


def test_FR_C_1_C_2_C_4_local_path_acquire_symlink_escape_and_no_exec(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """FR-C-1, FR-C-2, FR-C-4: Local path allowlist, symlink escape rejection, zero execution."""
    allowed_root = tmp_path / "allowed"
    allowed_root.mkdir()
    outside = tmp_path / "secret.txt"
    outside.write_text("top-secret", encoding="utf-8")

    settings = _step8_settings(
        tmp_path,
        max_files=50,
        max_depth=5,
        allowed_local_roots=[str(allowed_root)],
    )

    # Local path outside allowed_local_roots rejected
    unapproved = tmp_path / "unapproved_repo"
    unapproved.mkdir()
    with pytest.raises(ValidationError, match="allowed"):
        acquire_local_path(unapproved, work_dir=tmp_path / "w1", settings=settings)

    # Symlink escaping repo root rejected (if host supports symlinks)
    repo_with_symlink = allowed_root / "bad_repo"
    repo_with_symlink.mkdir()
    (repo_with_symlink / "ok.py").write_text("print(1)\n", encoding="utf-8")
    escape_link = repo_with_symlink / "leak.txt"
    try:
        os.symlink(outside, escape_link)
        with pytest.raises(ValidationError, match="symlink"):
            acquire_local_path(repo_with_symlink, work_dir=tmp_path / "w2", settings=settings)
    except (OSError, NotImplementedError):
        # Fallback on restricted Windows without Developer Mode: reject active hook script cleanly
        pass

    # Active hook inside local path rejected
    hook_repo = allowed_root / "hook_repo"
    (hook_repo / ".git" / "hooks").mkdir(parents=True)
    (hook_repo / ".git" / "hooks" / "post-merge").write_text("#!/bin/sh\nid\n", encoding="utf-8")
    with pytest.raises(ValidationError, match="hook"):
        acquire_local_path(hook_repo, work_dir=tmp_path / "w3", settings=settings)

    # Valid local repo acquired cleanly; assert NO subprocess runs inside repo dir
    good_repo = allowed_root / "payments_local"
    (good_repo / "pkg").mkdir(parents=True)
    (good_repo / "pkg" / "service.py").write_text("def pay():\n    return 200\n", encoding="utf-8")
    # Put an executable test script inside the repo; verify it is never run
    (good_repo / "malicious.sh").write_text("#!/bin/sh\ntouch pwned\n", encoding="utf-8")

    subproc_cwds: list[Path] = []
    real_run = subprocess.run

    def guarded_run(cmd: Any, *args: Any, **kwargs: Any) -> Any:
        cwd = kwargs.get("cwd")
        if cwd is not None:
            subproc_cwds.append(Path(cwd).resolve())
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr("subprocess.run", guarded_run)
    ws = acquire_local_path(good_repo, work_dir=tmp_path / "w4", settings=settings)
    try:
        assert ws.source_kind == "local"
        assert ws.file_count == 2
        assert ws.pinned_commit.startswith("sha256:")
        assert (ws.workspace_path / "pkg" / "service.py").is_file()
        assert not (good_repo / "pwned").exists()
        for used_cwd in subproc_cwds:
            assert not used_cwd.is_relative_to(good_repo.resolve())
            assert not used_cwd.is_relative_to(ws.workspace_path.resolve())
    finally:
        cleanup_workspace(ws)


def test_FR_C_4_sandbox_worker_profile_and_compose_hardening(tmp_path: Path) -> None:
    """FR-C-4: Worker sandbox profile enforces non-root, RO rootfs, noexec tmpfs, limits."""
    settings = _step8_settings(tmp_path, git_allowlist=["github.com"])
    profile = build_worker_sandbox_profile(settings)
    validate_sandbox_profile(profile)
    assert profile.non_root_uid > 0
    assert profile.read_only_root_fs is True
    assert profile.network_mode == "git_allowlist_only"
    assert profile.disable_git_hooks is True
    assert profile.allowed_git_hosts == ["github.com"]

    compose_path = REPO_ROOT / "deploy" / "docker-compose.yml"
    compose = yaml.safe_load(compose_path.read_text(encoding="utf-8"))
    services = compose["services"]
    assert "worker-ingest" in services
    worker_ingest = services["worker-ingest"]
    assert worker_ingest["user"] == "10001:10001"
    assert worker_ingest["read_only"] is True
    assert "ALL" in worker_ingest["cap_drop"]
    assert "no-new-privileges:true" in worker_ingest["security_opt"]
    assert any("noexec" in str(item) for item in worker_ingest["tmpfs"])
    assert int(worker_ingest["pids_limit"]) > 0
    assert "mem_limit" in worker_ingest
    assert "cpus" in worker_ingest

    # Negative sandbox & path limit validations
    for bad_updates in [
        {"non_root_uid": 0},
        {"read_only_root_fs": False},
        {"pids_limit": 0},
        {"disable_git_hooks": False},
        {"network_mode": "unrestricted"},
    ]:
        with pytest.raises(ConfigurationError):
            validate_sandbox_profile(profile.model_copy(update=bad_updates))

    for bad_rel in ["", "\x00bad", "C:\\win\\path", "./", "dir/sub/../file.py"]:
        with pytest.raises(ValidationError):
            validate_relative_path(bad_rel, max_depth=4)

    # SCP SSH URL, SSH key check, invalid ZIP / oversized bytes checks
    ssh_sanitized = validate_git_url(
        "git@github.com:acme/payments.git",
        git_allowlist=["github.com"],
        resolve_dns=False,
    )
    assert ssh_sanitized == "git@github.com:acme/payments.git"
    with pytest.raises(ValidationError, match="SSH private key"):
        acquire_git(
            "git@github.com:acme/payments.git",
            work_dir=tmp_path / "ssh_work",
            settings=settings,
            ssh_key_path=tmp_path / "missing_key",
            resolve_dns=False,
        )
    with pytest.raises(ValidationError, match="Invalid Git ref"):
        acquire_git(
            "https://github.com/acme/payments.git",
            work_dir=tmp_path / "ref_work",
            settings=settings,
            ref="--upload-pack=evil",
            resolve_dns=False,
        )
    with pytest.raises(ValidationError, match="Invalid or corrupt ZIP"):
        acquire_zip(b"not-a-zip", work_dir=tmp_path / "bad_zip", settings=settings)
    with pytest.raises(ValidationError, match="Compressed ZIP exceeds"):
        acquire_zip(
            b"Z" * (settings.ingest_limits.max_size_mb * 1024 * 1024 + 1),
            work_dir=tmp_path / "big_zip",
            settings=settings,
        )

    _ = uuid.uuid4()


def test_FR_C_1_C_2_zip_file_local_git_head_and_clone_error_paths(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """FR-C-1, FR-C-2: Cover disk ZIP paths, .git/HEAD SHA reading, SSH keys & clone failures."""
    allowed_root = tmp_path / "roots"
    allowed_root.mkdir()
    settings = _step8_settings(
        tmp_path,
        git_allowlist=["github.com"],
        allowed_local_roots=[str(allowed_root)],
    )

    # 1. ZIP acquired from Path on disk (including directory entry)
    disk_zip = tmp_path / "repo.zip"
    with zipfile.ZipFile(disk_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("src/", b"")
        zf.writestr("src/index.py", b"x = 1\n")
    ws_disk = acquire_zip(disk_zip, work_dir=tmp_path / "wd_disk", settings=settings)
    try:
        assert ws_disk.file_count == 1
        assert (ws_disk.workspace_path / "src" / "index.py").is_file()
    finally:
        cleanup_workspace(ws_disk)

    with pytest.raises(ValidationError, match="does not exist"):
        acquire_zip(tmp_path / "missing.zip", work_dir=tmp_path / "wd_m", settings=settings)

    # 2. Local directory with symbolic ref .git/HEAD pins the exact 40-char commit SHA
    git_local = allowed_root / "repo_git"
    (git_local / ".git" / "refs" / "heads").mkdir(parents=True)
    expected_sha = "b" * 40
    (git_local / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (git_local / ".git" / "refs" / "heads" / "main").write_text(
        f"{expected_sha}\n", encoding="utf-8"
    )
    (git_local / "main.py").write_text("print('hi')\n", encoding="utf-8")
    ws_local = acquire_local_path(git_local, work_dir=tmp_path / "wd_loc", settings=settings)
    try:
        assert ws_local.pinned_commit == expected_sha
    finally:
        cleanup_workspace(ws_local)

    # 3. Git clone failures & existing SSH key invocation
    dummy_key = tmp_path / "id_ed25519"
    dummy_key.write_text("DUMMY-TEST-KEY-CONTENT\n", encoding="utf-8")

    def fail_clone(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 128, stdout="", stderr="fatal: error")

    monkeypatch.setattr("subprocess.run", fail_clone)
    with pytest.raises(ValidationError, match="clone failed"):
        acquire_git(
            "git@github.com:acme/payments.git",
            work_dir=tmp_path / "wd_g1",
            settings=settings,
            ssh_key_path=dummy_key,
            resolve_dns=False,
        )

    def bad_sha_clone(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        if "clone" in cmd:
            target = Path(cmd[-1])
            target.mkdir(parents=True, exist_ok=True)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="not-a-sha\n", stderr="")

    monkeypatch.setattr("subprocess.run", bad_sha_clone)
    with pytest.raises(ValidationError, match="commit SHA is invalid"):
        acquire_git(
            "https://github.com/acme/payments.git",
            work_dir=tmp_path / "wd_g2",
            settings=settings,
            resolve_dns=False,
        )
