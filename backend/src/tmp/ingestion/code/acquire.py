"""Safe code acquisition from Git (HTTPS/SSH), ZIP uploads, and approved local paths.

Requirements: FR-C-1, FR-C-2, FR-C-4, AGENTS.md Rule 5.
Never runs, builds, imports, or executes any file from an acquired repository.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import shutil
import socket
import stat

# Git CLI is invoked strictly with shell=False, '--', and cwd outside repo
import subprocess  # nosec B404
import tempfile
import zipfile
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Any, Literal
from urllib.parse import urlparse, urlunparse

from pydantic import BaseModel, Field

from tmp.core.common.config import AppSettings
from tmp.core.common.exceptions import ServiceUnavailableError, ValidationError
from tmp.ingestion.code.limits import (
    AcquisitionLimits,
    is_binary_content,
    is_git_hook_path,
    validate_relative_path,
)
from tmp.ingestion.code.sandbox import sandboxed_git_env

_SCP_RE = re.compile(r"^(?:[A-Za-z0-9._-]+@)?([A-Za-z0-9.-]+):([^\s]+)$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_READ_CHUNK_BYTES = 65536


class AcquiredFile(BaseModel):
    """Metadata for a validated source file inside an acquired workspace."""

    rel_path: str
    size_bytes: int
    sha256: str
    is_binary: bool


class AcquiredWorkspace(BaseModel):
    """Validated read-only workspace snapshot produced by Step 8 acquisition."""

    workspace_path: Path
    source_kind: Literal["git", "zip", "local"]
    source_ref: str
    pinned_commit: str
    file_count: int
    total_bytes: int
    max_depth_seen: int
    files: list[AcquiredFile] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


def _handle_remove_readonly(
    func: Callable[..., Any],
    path: str,
    _exc_info: object,
) -> None:
    """Restore write permission when cleaning up read-only sandbox files."""
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        func(path)
    except OSError:
        return


def cleanup_workspace(workspace: AcquiredWorkspace | Path) -> None:
    """Delete an acquired workspace directory safely, including read-only files."""
    target = workspace.workspace_path if isinstance(workspace, AcquiredWorkspace) else workspace
    if target.exists():
        shutil.rmtree(target, onexc=_handle_remove_readonly)


def _check_ip_not_restricted(ip_str: str) -> None:
    try:
        ip_obj = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError:
        return
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        raise ValidationError(
            f"Blocked SSRF target IP address '{ip_str}' (private/loopback/reserved)"
        )


def _parse_git_target(url: str) -> tuple[str, str, str]:
    """Return (scheme, hostname, sanitized_url) for HTTPS or SSH Git URLs."""
    trimmed = url.strip()
    if not trimmed or any(c.isspace() for c in trimmed):
        raise ValidationError("Git URL must be non-empty without whitespace")
    if trimmed.startswith("-"):
        raise ValidationError("Git URL cannot begin with '-'")

    if "://" not in trimmed:
        scp_match = _SCP_RE.match(trimmed)
        if scp_match is None:
            raise ValidationError("Git URL must use https:// or ssh:// (or SCP git@host:path)")
        host = scp_match.group(1).lower()
        repo_path = scp_match.group(2)
        user_prefix = "git@" if "@" in trimmed.split(":", 1)[0] else ""
        return "ssh", host, f"{user_prefix}{host}:{repo_path}"

    parsed = urlparse(trimmed)
    scheme = parsed.scheme.lower()
    if scheme not in {"https", "ssh"}:
        raise ValidationError(f"Unsupported Git URL scheme '{scheme}'; only https/ssh allowed")
    if not parsed.hostname or not parsed.path or parsed.path == "/":
        raise ValidationError("Git URL must include host and repository path")

    netloc = parsed.hostname.lower()
    if parsed.port is not None:
        netloc = f"{netloc}:{parsed.port}"
    sanitized = urlunparse((scheme, netloc, parsed.path, "", "", ""))
    return scheme, parsed.hostname.lower(), sanitized


def validate_git_url(
    url: str,
    *,
    git_allowlist: list[str],
    resolve_dns: bool = True,
) -> str:
    """Validate Git URL scheme, configured host allowlist, and non-SSRF IP targets."""
    if not git_allowlist:
        raise ValidationError("git_allowlist must be configured before fetching repositories")

    _scheme, host, sanitized = _parse_git_target(url)
    allowed_hosts = {h.strip().lower() for h in git_allowlist if h.strip()}
    if host not in allowed_hosts:
        raise ValidationError(f"Git host '{host}' is not present in configured git_allowlist")

    _check_ip_not_restricted(host)
    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise ValidationError(f"Unable to resolve allowlisted Git host '{host}'") from exc
        for info in infos:
            sockaddr = info[4]
            if sockaddr:
                _check_ip_not_restricted(str(sockaddr[0]))

    return sanitized


def _sanitize_git_ref(ref: str) -> str:
    trimmed = ref.strip()
    if not trimmed or trimmed.startswith("-") or any(ord(c) < 32 for c in trimmed):
        raise ValidationError("Invalid Git ref")
    return trimmed


def _sanitize_git_clone_error(stderr: str, https_token: str | None) -> str:
    """Extract a concise, secret-redacted error line from failed git clone stderr."""
    cleaned = stderr
    if https_token:
        cleaned = cleaned.replace(https_token, "***")
    cleaned = re.sub(r"://[^/@\s]+@", "://***@", cleaned)
    lines = [line.strip() for line in cleaned.splitlines() if line.strip()]
    if not lines:
        return ""
    for line in reversed(lines):
        if line.lower().startswith(("fatal:", "error:")):
            return line[:180]
    return lines[-1][:180]


def _compute_tree_pin(files: list[AcquiredFile]) -> str:
    hasher = hashlib.sha256()
    for item in sorted(files, key=lambda f: f.rel_path):
        hasher.update(f"{item.rel_path}:{item.sha256}:{item.size_bytes}\n".encode())
    return f"sha256:{hasher.hexdigest()}"


def _mark_tree_readonly(root: Path) -> None:
    """Clear write/execute bits cleanly on extracted files."""
    for current, _dirs, filenames in os.walk(root):
        for fname in filenames:
            fpath = Path(current) / fname
            try:
                fpath.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
            except OSError:
                continue


def _finalize_extracted_file(
    *,
    rel: PurePosixPath,
    size_bytes: int,
    digest: str,
    first_chunk: bytes,
    limits: AcquisitionLimits,
) -> AcquiredFile:
    binary = is_binary_content(first_chunk)
    if binary and size_bytes > limits.max_binary_blob_bytes:
        raise ValidationError(
            f"File '{rel}' is binary ({size_bytes} bytes) exceeding threshold "
            f"{limits.max_binary_blob_bytes}"
        )
    return AcquiredFile(
        rel_path=rel.as_posix(),
        size_bytes=size_bytes,
        sha256=digest,
        is_binary=binary,
    )


def _scan_directory_tree(
    *,
    root: Path,
    limits: AcquisitionLimits,
    ignore_git_dir: bool,
) -> tuple[list[AcquiredFile], int, int]:
    """Walk directory with followlinks=False validating limits, symlinks, hooks, binaries."""
    root_resolved = root.resolve()
    acquired: list[AcquiredFile] = []
    total_bytes = 0
    max_depth_seen = 0

    for current, dirs, files in os.walk(root, followlinks=False):
        cur_path = Path(current)
        if ignore_git_dir and ".git" in dirs:
            hooks_dir = cur_path / ".git" / "hooks"
            if hooks_dir.is_dir():
                for hook_entry in hooks_dir.iterdir():
                    if hook_entry.is_symlink():
                        raise ValidationError("Symlink inside .git/hooks rejected")
                    if is_git_hook_path(hook_entry.relative_to(root)):
                        raise ValidationError(
                            f"Git hook '{hook_entry.relative_to(root).as_posix()}' rejected"
                        )
            dirs.remove(".git")

        for dname in dirs:
            dpath = cur_path / dname
            if dpath.is_symlink():
                _validate_symlink_not_escaping(link_path=dpath, repo_root=root_resolved)
                raise ValidationError(
                    f"Symlink directory '{dpath.relative_to(root).as_posix()}' rejected"
                )

        for fname in files:
            fpath = cur_path / fname
            if fpath.is_symlink():
                _validate_symlink_not_escaping(link_path=fpath, repo_root=root_resolved)
                raise ValidationError(
                    f"Symlink file '{fpath.relative_to(root).as_posix()}' rejected"
                )

            rel_str = fpath.relative_to(root).as_posix()
            rel = validate_relative_path(rel_str, max_depth=limits.max_depth)
            if is_git_hook_path(rel):
                raise ValidationError(f"Git hook '{rel.as_posix()}' rejected")

            if len(acquired) + 1 > limits.max_files:
                raise ValidationError(f"Repository exceeds max_files={limits.max_files}")

            file_size = fpath.stat().st_size
            total_bytes += file_size
            if total_bytes > limits.max_size_bytes:
                raise ValidationError(f"Repository exceeds max_size_bytes={limits.max_size_bytes}")

            hasher = hashlib.sha256()
            first_chunk = b""
            with fpath.open("rb") as fh:
                while chunk := fh.read(_READ_CHUNK_BYTES):
                    if not first_chunk:
                        first_chunk = chunk
                    hasher.update(chunk)

            acquired.append(
                _finalize_extracted_file(
                    rel=rel,
                    size_bytes=file_size,
                    digest=hasher.hexdigest(),
                    first_chunk=first_chunk,
                    limits=limits,
                )
            )
            max_depth_seen = max(max_depth_seen, len(rel.parts))

    return acquired, total_bytes, max_depth_seen


def _validate_symlink_not_escaping(*, link_path: Path, repo_root: Path) -> None:
    try:
        raw_target = Path(os.readlink(link_path))
    except OSError as exc:
        raise ValidationError("Unreadable symlink rejected") from exc

    resolved_target = (
        raw_target.resolve()
        if raw_target.is_absolute()
        else (link_path.parent / raw_target).resolve()
    )
    if not resolved_target.is_relative_to(repo_root):
        raise ValidationError(
            f"Symlink '{link_path.name}' escapes repository root and was rejected"
        )


def acquire_zip(
    zip_source: Path | bytes,
    *,
    work_dir: Path,
    settings: AppSettings,
    source_ref: str = "upload.zip",
) -> AcquiredWorkspace:
    """Safely extract a ZIP archive enforcing size, file count, depth, symlink & bomb guards."""
    limits = AcquisitionLimits.from_settings(settings)
    raw_bytes: bytes | None = None
    zip_path: Path | None = None

    if isinstance(zip_source, bytes):
        if len(zip_source) > limits.max_size_bytes:
            raise ValidationError(f"Compressed ZIP exceeds max_size_bytes={limits.max_size_bytes}")
        raw_bytes = zip_source
    else:
        zip_path = zip_source.resolve()
        if not zip_path.is_file():
            raise ValidationError("ZIP source file does not exist")
        if zip_path.stat().st_size > limits.max_size_bytes:
            raise ValidationError(f"Compressed ZIP exceeds max_size_bytes={limits.max_size_bytes}")

    work_dir.mkdir(parents=True, exist_ok=True)
    extract_root = Path(tempfile.mkdtemp(prefix="zip_", dir=work_dir)).resolve()

    try:
        archive_file: Any = _open_zip_handle(raw_bytes=raw_bytes, zip_path=zip_path)
        with archive_file as zf:
            acquired, total_bytes, max_depth_seen = _extract_zip_entries(
                zf=zf,
                extract_root=extract_root,
                limits=limits,
            )
    except Exception:
        cleanup_workspace(extract_root)
        raise

    _mark_tree_readonly(extract_root)
    return AcquiredWorkspace(
        workspace_path=extract_root,
        source_kind="zip",
        source_ref=source_ref,
        pinned_commit=_compute_tree_pin(acquired),
        file_count=len(acquired),
        total_bytes=total_bytes,
        max_depth_seen=max_depth_seen,
        files=acquired,
        warnings=[],
    )


def _open_zip_handle(*, raw_bytes: bytes | None, zip_path: Path | None) -> zipfile.ZipFile:
    import io

    try:
        if raw_bytes is not None:
            return zipfile.ZipFile(io.BytesIO(raw_bytes), "r")
        if zip_path is None:
            raise ValidationError("ZIP source path is required")
        return zipfile.ZipFile(zip_path, "r")
    except zipfile.BadZipFile as exc:
        raise ValidationError("Invalid or corrupt ZIP archive") from exc


def _extract_zip_entries(
    *,
    zf: zipfile.ZipFile,
    extract_root: Path,
    limits: AcquisitionLimits,
) -> tuple[list[AcquiredFile], int, int]:
    acquired: list[AcquiredFile] = []
    total_bytes = 0
    max_depth_seen = 0

    for info in zf.infolist():
        unix_mode = (info.external_attr >> 16) & 0o170000
        if unix_mode == stat.S_IFLNK:
            raise ValidationError(f"Symlink entry '{info.filename}' rejected in ZIP")
        if unix_mode not in {0, stat.S_IFREG, stat.S_IFDIR}:
            raise ValidationError(f"Unsupported special file entry '{info.filename}' in ZIP")

        if info.is_dir():
            if info.filename.strip("/"):
                validate_relative_path(info.filename, max_depth=limits.max_depth)
            continue

        rel = validate_relative_path(info.filename, max_depth=limits.max_depth)
        if is_git_hook_path(rel):
            raise ValidationError(f"Git hook entry '{rel.as_posix()}' rejected in ZIP")
        if rel.parts and rel.parts[0].lower() == ".git":
            continue

        if len(acquired) + 1 > limits.max_files:
            raise ValidationError(f"Archive exceeds max_files={limits.max_files}")

        if info.file_size > limits.max_size_bytes:
            raise ValidationError(
                f"Archive entry '{rel}' exceeds max_size_bytes={limits.max_size_bytes}"
            )
        if info.compress_size > 0:
            declared_ratio = info.file_size / info.compress_size
            if declared_ratio > limits.max_zip_compression_ratio:
                raise ValidationError(
                    f"Archive entry '{rel}' exceeds compression ratio bomb threshold"
                )
        elif info.file_size > limits.max_zip_compression_ratio:
            raise ValidationError(f"Archive entry '{rel}' has suspicious zero compressed size")

        dest_path = (extract_root / Path(*rel.parts)).resolve()
        if not dest_path.is_relative_to(extract_root):
            raise ValidationError(f"Extracted entry '{rel}' escapes target workspace")
        dest_path.parent.mkdir(parents=True, exist_ok=True)

        written, digest, first_chunk, total_bytes = _stream_zip_entry(
            zf=zf,
            info=info,
            rel=rel,
            dest_path=dest_path,
            running_total=total_bytes,
            limits=limits,
        )
        acquired.append(
            _finalize_extracted_file(
                rel=rel,
                size_bytes=written,
                digest=digest,
                first_chunk=first_chunk,
                limits=limits,
            )
        )
        max_depth_seen = max(max_depth_seen, len(rel.parts))

    return acquired, total_bytes, max_depth_seen


def _stream_zip_entry(
    *,
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    rel: PurePosixPath,
    dest_path: Path,
    running_total: int,
    limits: AcquisitionLimits,
) -> tuple[int, str, bytes, int]:
    hasher = hashlib.sha256()
    written = 0
    first_chunk = b""

    with zf.open(info, "r") as src, dest_path.open("wb") as dst:
        while chunk := src.read(_READ_CHUNK_BYTES):
            if not first_chunk:
                first_chunk = chunk
            written += len(chunk)
            running_total += len(chunk)
            if running_total > limits.max_size_bytes:
                raise ValidationError(
                    f"Decompressed archive size exceeds max_size_bytes={limits.max_size_bytes}"
                )
            if info.compress_size > 0:
                actual_ratio = written / info.compress_size
                if actual_ratio > limits.max_zip_compression_ratio:
                    raise ValidationError(f"Archive bomb detected while decompressing '{rel}'")
            hasher.update(chunk)
            dst.write(chunk)

    return written, hasher.hexdigest(), first_chunk, running_total


def _read_local_git_head_sha(repo_root: Path) -> str | None:
    """Safely inspect .git/HEAD in pure Python without executing git against untrusted dir."""
    head_file = repo_root / ".git" / "HEAD"
    if not head_file.is_file() or head_file.is_symlink():
        return None
    raw = head_file.read_text(encoding="utf-8", errors="ignore").strip()
    if _COMMIT_SHA_RE.match(raw):
        return raw
    if raw.startswith("ref: "):
        ref_rel = raw[5:].strip()
        try:
            ref_pure = validate_relative_path(ref_rel, max_depth=16)
        except ValidationError:
            return None
        ref_file = (repo_root / ".git" / Path(*ref_pure.parts)).resolve()
        git_dir = (repo_root / ".git").resolve()
        if ref_file.is_relative_to(git_dir) and ref_file.is_file() and not ref_file.is_symlink():
            target = ref_file.read_text(encoding="utf-8", errors="ignore").strip()
            if _COMMIT_SHA_RE.match(target):
                return target
    return None


def acquire_local_path(
    source_path: Path,
    *,
    work_dir: Path,
    settings: AppSettings,
    allowed_roots: list[Path] | None = None,
) -> AcquiredWorkspace:
    """Acquire an approved local repository directory into a read-only workspace."""
    limits = AcquisitionLimits.from_settings(settings)
    roots = (
        tuple(r.resolve() for r in allowed_roots) if allowed_roots else limits.allowed_local_roots
    )
    if not roots:
        raise ValidationError("No allowed_local_roots configured for local repository acquisition")

    if source_path.is_symlink():
        raise ValidationError("Local repository root symlink rejected")
    source_resolved = source_path.resolve()
    if not any(source_resolved.is_relative_to(root) for root in roots):
        raise ValidationError("Local path is outside configured allowed_local_roots")
    if not source_resolved.is_dir():
        raise ValidationError("Local repository path is not a directory")

    acquired, total_bytes, max_depth_seen = _scan_directory_tree(
        root=source_resolved,
        limits=limits,
        ignore_git_dir=True,
    )
    pinned_commit = _read_local_git_head_sha(source_resolved) or _compute_tree_pin(acquired)

    work_dir.mkdir(parents=True, exist_ok=True)
    dest_root = Path(tempfile.mkdtemp(prefix="local_", dir=work_dir)).resolve()
    try:
        for item in acquired:
            src_file = source_resolved / Path(item.rel_path)
            dst_file = dest_root / Path(item.rel_path)
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src_file, dst_file)
    except Exception:
        cleanup_workspace(dest_root)
        raise

    _mark_tree_readonly(dest_root)
    return AcquiredWorkspace(
        workspace_path=dest_root,
        source_kind="local",
        source_ref=source_resolved.name,
        pinned_commit=pinned_commit,
        file_count=len(acquired),
        total_bytes=total_bytes,
        max_depth_seen=max_depth_seen,
        files=acquired,
        warnings=[],
    )


def _create_askpass_script(scratch_dir: Path) -> Path:
    """Create a temporary askpass script outside repo dir that echoes TMP_GIT_TOKEN."""
    if os.name == "nt":
        script = scratch_dir / "askpass.bat"
        script.write_text("@echo off\necho %TMP_GIT_TOKEN%\n", encoding="utf-8")
        return script
    script = scratch_dir / "askpass.sh"
    script.write_text(
        "#!/bin/sh\n"
        'case "${1:-}" in\n'
        "  *Username*|*username*) printf '%s\\n' \"x-access-token\" ;;\n"
        "  *) printf '%s\\n' \"$TMP_GIT_TOKEN\" ;;\n"
        "esac\n",
        encoding="utf-8",
    )
    script.chmod(0o700)
    return script


def acquire_git(
    url: str,
    *,
    work_dir: Path,
    settings: AppSettings,
    ref: str = "main",
    https_token: str | None = None,
    ssh_key_path: Path | None = None,
    resolve_dns: bool = True,
) -> AcquiredWorkspace:
    """Shallow-clone a repository from an allowlisted Git host and pin exact commit SHA."""
    limits = AcquisitionLimits.from_settings(settings)
    sanitized_url = validate_git_url(
        url,
        git_allowlist=settings.git_allowlist,
        resolve_dns=resolve_dns,
    )
    clean_ref = _sanitize_git_ref(ref)
    git_bin = shutil.which("git")
    if not git_bin:
        raise ServiceUnavailableError("git executable is required for Git acquisition")

    work_dir.mkdir(parents=True, exist_ok=True)
    scratch_parent = Path(tempfile.mkdtemp(prefix="git_sandbox_", dir=work_dir)).resolve()
    clone_target = (Path(tempfile.mkdtemp(prefix="git_repo_", dir=work_dir))).resolve()
    # Remove empty placeholder dir so git clone can create it cleanly
    clone_target.rmdir()

    try:
        empty_hooks = scratch_parent / "empty_hooks"
        empty_hooks.mkdir(parents=True, exist_ok=True)
        empty_tpl = scratch_parent / "empty_template"
        empty_tpl.mkdir(parents=True, exist_ok=True)

        extra_env: dict[str, str] = {}
        if https_token:
            askpass = _create_askpass_script(scratch_parent)
            extra_env["GIT_ASKPASS"] = str(askpass)
            extra_env["TMP_GIT_TOKEN"] = https_token
        if ssh_key_path is not None:
            resolved_key = ssh_key_path.resolve()
            if not resolved_key.is_file():
                raise ValidationError("Configured SSH private key path does not exist")
            extra_env["GIT_SSH_COMMAND"] = (
                f"ssh -i {resolved_key} -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes"
            )

        env = sandboxed_git_env(empty_dir=scratch_parent, extra_env=extra_env)
        clone_cmd = [
            git_bin,
            "-c",
            f"core.hooksPath={empty_hooks}",
            "-c",
            f"init.templateDir={empty_tpl}",
            "-c",
            "core.symlinks=false",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "submodule.recurse=false",
            "clone",
            "--depth",
            "1",
            "--no-tags",
        ]
        if clean_ref != "HEAD":
            clone_cmd.extend(["--branch", clean_ref])
        clone_cmd.extend(["--", sanitized_url, str(clone_target)])
        # Never execute subprocess inside repo dir: cwd stays in scratch_parent
        clone_proc = subprocess.run(  # noqa: S603  # nosec B603
            clone_cmd,
            cwd=str(scratch_parent),
            env=env,
            capture_output=True,
            text=True,
            timeout=limits.timeout_seconds,
            shell=False,
            check=False,
        )
        if clone_proc.returncode != 0:
            detail = _sanitize_git_clone_error(clone_proc.stderr, https_token)
            raise ValidationError(
                f"Git repository clone failed: {detail}"
                if detail
                else "Git repository clone failed or ref was not found"
            )

        rev_cmd = [git_bin, "-C", str(clone_target), "rev-parse", "HEAD"]
        rev_proc = subprocess.run(  # noqa: S603  # nosec B603
            rev_cmd,
            cwd=str(scratch_parent),
            env=env,
            capture_output=True,
            text=True,
            timeout=limits.timeout_seconds,
            shell=False,
            check=False,
        )
        if rev_proc.returncode != 0:
            raise ValidationError("Unable to pin Git commit SHA after clone")
        pinned_commit = rev_proc.stdout.strip()
        if not _COMMIT_SHA_RE.match(pinned_commit):
            raise ValidationError("Pinned Git commit SHA is invalid")

        acquired, total_bytes, max_depth_seen = _scan_directory_tree(
            root=clone_target,
            limits=limits,
            ignore_git_dir=True,
        )
        git_meta = clone_target / ".git"
        if git_meta.exists():
            shutil.rmtree(git_meta, onexc=_handle_remove_readonly)

    except Exception:
        cleanup_workspace(clone_target)
        raise
    finally:
        cleanup_workspace(scratch_parent)

    _mark_tree_readonly(clone_target)
    return AcquiredWorkspace(
        workspace_path=clone_target,
        source_kind="git",
        source_ref=sanitized_url,
        pinned_commit=pinned_commit,
        file_count=len(acquired),
        total_bytes=total_bytes,
        max_depth_seen=max_depth_seen,
        files=acquired,
        warnings=[],
    )
