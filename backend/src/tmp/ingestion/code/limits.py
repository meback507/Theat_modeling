"""Safety limits, path validation, git-hook detection, and binary checks for code acquisition.

Requirements: FR-C-2, AGENTS.md Rule 5.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from tmp.core.common.config import AppSettings
from tmp.core.common.exceptions import ValidationError


@dataclass(frozen=True)
class AcquisitionLimits:
    """Resolved resource and security limits governing repository ingestion."""

    max_size_bytes: int
    max_files: int
    max_depth: int
    timeout_seconds: int
    max_binary_blob_bytes: int
    max_zip_compression_ratio: int
    allowed_local_roots: tuple[Path, ...]
    workspace_root: Path | None

    @classmethod
    def from_settings(cls, settings: AppSettings) -> AcquisitionLimits:
        """Build acquisition limits directly from validated AppSettings."""
        cfg = settings.ingest_limits
        roots = tuple(Path(r).resolve() for r in cfg.allowed_local_roots if r.strip())
        ws_root = Path(cfg.workspace_root).resolve() if cfg.workspace_root.strip() else None
        return cls(
            max_size_bytes=max(1, cfg.max_size_mb) * 1024 * 1024,
            max_files=max(1, cfg.max_files),
            max_depth=max(1, cfg.max_depth),
            timeout_seconds=max(1, cfg.timeout_seconds),
            max_binary_blob_bytes=max(0, cfg.max_binary_blob_bytes),
            max_zip_compression_ratio=max(1, cfg.max_zip_compression_ratio),
            allowed_local_roots=roots,
            workspace_root=ws_root,
        )


def validate_relative_path(raw_path: str, *, max_depth: int) -> PurePosixPath:
    """Validate and normalize an untrusted archive or repo relative path (FR-C-2)."""
    if "\x00" in raw_path:
        raise ValidationError("Path contains NUL byte")

    normalized = raw_path.replace("\\", "/").strip("/")
    if raw_path.startswith(("/", "\\")):
        raise ValidationError(f"Absolute path entry '{raw_path}' rejected")
    if not normalized:
        raise ValidationError("Empty relative path entry rejected")

    raw_parts = normalized.split("/")
    while raw_parts and raw_parts[0] == ".":
        raw_parts.pop(0)
    if not raw_parts:
        raise ValidationError("Root-only path entry rejected")

    first = raw_parts[0]
    if ":" in first:
        raise ValidationError(f"Drive-prefixed or scheme path '{raw_path}' rejected")

    for part in raw_parts:
        if part in {"", ".", ".."}:
            raise ValidationError(f"Path traversal segment in '{raw_path}' rejected")

    if len(raw_parts) > max_depth:
        raise ValidationError(
            f"Path '{raw_path}' exceeds configured max_depth={max_depth} ({len(raw_parts)})"
        )
    return PurePosixPath(*raw_parts)


def is_git_hook_path(rel_path: PurePosixPath | Path | str) -> bool:
    """Return True if path targets an active git hook inside .git/hooks (non-.sample)."""
    parts = [p.lower() for p in PurePosixPath(str(rel_path).replace("\\", "/")).parts]
    for idx in range(len(parts) - 2):
        if parts[idx] == ".git" and parts[idx + 1] == "hooks":
            filename = parts[-1]
            if not filename.endswith(".sample"):
                return True
    return False


def is_binary_content(data: bytes) -> bool:
    """Return True when sample bytes appear binary rather than valid UTF-8 source text."""
    sample = data[:8192]
    if b"\x00" in sample:
        return True
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError:
        return True
    return False
