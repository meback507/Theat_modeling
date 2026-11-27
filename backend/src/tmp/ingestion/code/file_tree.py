"""Immutable file-tree snapshot abstraction ensuring adapters stay pure functions.

Requirements: FR-C-3, FR-C-5, AGENTS.md Rule 5.
"""

from __future__ import annotations

import hashlib
import os
from collections.abc import Mapping
from pathlib import Path

from pydantic import BaseModel, ConfigDict


class FileEntry(BaseModel):
    """Immutable snapshot of one repository text file."""

    model_config = ConfigDict(frozen=True)

    rel_path: str
    content: str
    line_count: int
    sha256: str

    def line_excerpt(self, start_line: int, end_line: int, *, max_chars: int = 300) -> str:
        """Return bounded redacted line slice excerpt between 1-based line numbers."""
        lines = self.content.splitlines()
        if not lines:
            return ""
        s_idx = max(0, start_line - 1)
        e_idx = min(len(lines), max(start_line, end_line))
        snippet = "\n".join(lines[s_idx:e_idx]).strip()
        if len(snippet) > max_chars:
            return snippet[: max_chars - 3] + "..."
        return snippet


class FileTree:
    """Deterministic in-memory snapshot of repository text files (FR-C-5)."""

    def __init__(self, entries: Mapping[str, FileEntry]) -> None:
        self._entries: dict[str, FileEntry] = {k: entries[k] for k in sorted(entries)}

    @classmethod
    def from_dict(cls, files: Mapping[str, str]) -> FileTree:
        """Construct an immutable FileTree purely from relative path -> content text."""
        entries: dict[str, FileEntry] = {}
        for raw_path, text in sorted(files.items()):
            norm = raw_path.replace("\\", "/").lstrip("/")
            lines = text.splitlines()
            digest = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()
            entries[norm] = FileEntry(
                rel_path=norm,
                content=text,
                line_count=max(1, len(lines)) if text else 0,
                sha256=digest,
            )
        return cls(entries)

    @classmethod
    def from_directory(cls, root: Path, *, max_file_bytes: int = 1_048_576) -> FileTree:
        """Load regular text files from an acquired workspace directory deterministically."""
        files: dict[str, str] = {}
        resolved_root = root.resolve()
        for current, dirs, filenames in os.walk(resolved_root, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d != ".git")
            cur = Path(current)
            for fname in sorted(filenames):
                fpath = cur / fname
                if fpath.is_symlink() or not fpath.is_file():
                    continue
                if fpath.stat().st_size > max_file_bytes:
                    continue
                raw = fpath.read_bytes()
                if b"\x00" in raw[:8192]:
                    continue
                rel = fpath.relative_to(resolved_root).as_posix()
                files[rel] = raw.decode("utf-8", errors="replace")
        return cls.from_dict(files)

    @classmethod
    def from_workspace_container(cls, work_dir: Path) -> FileTree:
        """Load repository trees stored inside a run's acquired workspace directory."""
        merged: dict[str, str] = {}
        if not work_dir.is_dir():
            return cls.from_dict(merged)
        subdirs = sorted(
            p for p in work_dir.iterdir() if p.is_dir() and not p.name.startswith("git_sandbox_")
        )
        targets = subdirs if subdirs else [work_dir]
        for target in targets:
            sub_tree = cls.from_directory(target)
            for entry in sub_tree.iter_files():
                merged.setdefault(entry.rel_path, entry.content)
        return cls.from_dict(merged)

    def iter_files(self, *, suffix: str | None = None) -> tuple[FileEntry, ...]:
        """Yield file entries in sorted path order, optionally filtered by suffix."""
        if suffix is None:
            return tuple(self._entries.values())
        lowered = suffix.lower()
        return tuple(e for path, e in self._entries.items() if path.lower().endswith(lowered))

    def paths(self) -> tuple[str, ...]:
        """Return sorted relative file paths."""
        return tuple(self._entries.keys())

    def get(self, rel_path: str) -> FileEntry | None:
        """Fetch an entry by normalized relative path."""
        return self._entries.get(rel_path.replace("\\", "/").lstrip("/"))

    def resolve_evidence(self, ref: str, start_line: int, end_line: int) -> bool:
        """Verify that a file:line-range evidence pointer resolves inside this FileTree."""
        entry = self.get(ref)
        if entry is None:
            return False
        if entry.line_count == 0:
            return start_line == 1 and end_line == 1
        return 1 <= start_line <= end_line <= entry.line_count
