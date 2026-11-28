"""Standalone evidence existence and line-range checker (FR-V-1).

Checks that cited files, line ranges, diagram elements, documents, and answers
exist cleanly without importing from `tmp.ingestion`.
Requirements: FR-V-1.
"""

from __future__ import annotations

import io
import os
import posixpath
import re
import stat
import uuid
import zipfile
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from tmp.core.llm.prompts import DataBlock
from tmp.core.model.orm import EvidenceORM
from tmp.core.model.provenance import EvidenceInput
from tmp.verification.sanitizer import sanitize_free_text

_REF_RANGE_RE = re.compile(r"^(?P<path>.+?):(?P<start>\d+)(?:-(?P<end>\d+))?$")
_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_MERMAID_NODE_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_.-]{1,64})\s*(?:\[|\(|\{|<--|-->|==>)")
_PLANTUML_NODE_RE = re.compile(
    r"(?:component|participant|actor|database|queue|node|cloud)\s+\"?([A-Za-z0-9_.:/-]{1,80})\"?",
    flags=re.IGNORECASE,
)
_MAX_EXCERPT_LINES = 60


@dataclass(frozen=True)
class EvidenceIssue:
    """Single validation issue discovered while resolving cited evidence."""

    evidence_id: uuid.UUID | None
    kind: str
    ref: str
    code: str
    detail: str


@dataclass(frozen=True)
class EvidenceCheckResult:
    """Aggregate result of verifying all evidence items cited by a threat."""

    valid: bool
    checked_count: int
    issues: list[EvidenceIssue] = field(default_factory=list)
    resolved_excerpts: list[DataBlock] = field(default_factory=list)


def _split_ref_and_lines(raw_ref: str) -> tuple[str, int | None, int | None]:
    trimmed = raw_ref.strip()
    if "#" in trimmed and ":" not in trimmed.split("#", 1)[1]:
        return trimmed, None, None
    match = _REF_RANGE_RE.match(trimmed)
    if match:
        path_part = match.group("path")
        start_val = int(match.group("start"))
        end_val = int(match.group("end") or match.group("start"))
        return path_part, start_val, end_val
    return trimmed, None, None


def _normalize_safe_path(raw_path: str) -> tuple[str | None, str | None]:
    """Return (normalized_posix_path, error_code) rejecting path traversal attempts."""
    if not raw_path or "\x00" in raw_path:
        return None, "invalid_ref"
    unix_like = raw_path.replace("\\", "/").strip()
    if unix_like.startswith("//") or _DRIVE_RE.match(unix_like):
        return None, "path_traversal"
    parts = [p for p in unix_like.split("/") if p not in {"", "."}]
    if any(part == ".." for part in parts):
        return None, "path_traversal"
    if unix_like.startswith("/"):
        return None, "path_traversal"
    normalized = posixpath.normpath("/".join(parts)) if parts else ""
    if not normalized or normalized == "." or normalized.startswith("../"):
        return None, "invalid_ref"
    return normalized, None


def _parse_range_bounds(
    *,
    range_dict: dict[str, Any] | None,
    ref_start: int | None,
    ref_end: int | None,
) -> tuple[int | None, int | None, str | None]:
    if range_dict:
        raw_start = range_dict.get("start_line", range_dict.get("start", range_dict.get("line")))
        raw_end = range_dict.get("end_line", range_dict.get("end", raw_start))
        if raw_start is not None:
            if not isinstance(raw_start, int) or isinstance(raw_start, bool):
                return None, None, "invalid_line_range"
            if raw_end is None:
                raw_end = raw_start
            if not isinstance(raw_end, int) or isinstance(raw_end, bool):
                return None, None, "invalid_line_range"
            if raw_start < 1 or raw_end < raw_start:
                return None, None, "invalid_line_range"
            return raw_start, raw_end, None
    if ref_start is not None:
        end_val = ref_end if ref_end is not None else ref_start
        if ref_start < 1 or end_val < ref_start:
            return None, None, "invalid_line_range"
        return ref_start, end_val, None
    return None, None, None


def extract_diagram_identifiers(text: str) -> set[str]:
    """Extract candidate component/node identifiers from Mermaid or PlantUML text."""
    ids: set[str] = set()
    for match in _MERMAID_NODE_RE.finditer(text):
        ids.add(match.group(1))
    for match in _PLANTUML_NODE_RE.finditer(text):
        ids.add(match.group(1))
    return ids


@dataclass
class EvidenceSourceIndex:
    """In-memory index of verified files, line counts, diagram elements, docs, and answers."""

    file_lines: dict[str, list[str]] = field(default_factory=dict)
    file_line_counts: dict[str, int] = field(default_factory=dict)
    diagram_elements: set[str] = field(default_factory=set)
    diagram_texts: dict[str, str] = field(default_factory=dict)
    document_refs: set[str] = field(default_factory=set)
    answer_refs: set[str] = field(default_factory=set)
    input_ids: set[uuid.UUID] = field(default_factory=set)
    has_file_corpus: bool = False

    def add_text_file(self, rel_path: str, content: str) -> None:
        norm, err = _normalize_safe_path(rel_path)
        if err is not None or norm is None:
            return
        lines = content.splitlines()
        self.file_lines[norm] = lines
        self.file_line_counts[norm] = max(1, len(lines))
        self.has_file_corpus = True

    def add_zip_bytes(self, payload: bytes, *, max_bytes: int = 20 * 1024 * 1024) -> None:
        try:
            with zipfile.ZipFile(io.BytesIO(payload), "r") as zf:
                consumed = 0
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    mode = info.external_attr >> 16
                    if stat.S_ISLNK(mode):
                        continue
                    norm, err = _normalize_safe_path(info.filename)
                    if err is not None or norm is None:
                        continue
                    if consumed + info.file_size > max_bytes:
                        continue
                    raw = zf.read(info.filename)
                    consumed += len(raw)
                    if b"\x00" in raw[:4096]:
                        continue
                    text = raw.decode("utf-8", errors="replace")
                    self.add_text_file(norm, text)
                    if norm.endswith((".mmd", ".mermaid", ".puml", ".pu")):
                        self.diagram_texts[norm] = text
                        for ident in extract_diagram_identifiers(text):
                            self.diagram_elements.add(ident)
                            self.diagram_elements.add(f"{norm}#{ident}")
        except zipfile.BadZipFile:
            return

    @classmethod
    def from_workspace_and_elements(
        cls,
        *,
        workspace_dir: Path | None = None,
        file_line_counts: dict[str, int] | None = None,
        diagram_elements: Iterable[str] = (),
        document_refs: Iterable[str] = (),
        answer_refs: Iterable[str] = (),
        input_ids: Iterable[uuid.UUID] = (),
        has_file_corpus: bool | None = None,
    ) -> EvidenceSourceIndex:
        """Build an index safely from a workspace directory, explicit counts, and graph IDs."""
        index = cls(
            diagram_elements=set(diagram_elements),
            document_refs=set(document_refs),
            answer_refs=set(answer_refs),
            input_ids=set(input_ids),
        )
        if file_line_counts:
            for path, count in file_line_counts.items():
                norm, err = _normalize_safe_path(path)
                if err is None and norm is not None:
                    index.file_line_counts[norm] = count
                    index.has_file_corpus = True

        if workspace_dir is not None and workspace_dir.is_dir():
            root = workspace_dir.resolve()
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                dirnames[:] = [
                    d for d in dirnames if d != ".git" and not (Path(dirpath) / d).is_symlink()
                ]
                for fname in filenames:
                    candidate = Path(dirpath) / fname
                    if candidate.is_symlink():
                        continue
                    try:
                        resolved = candidate.resolve()
                        rel = resolved.relative_to(root).as_posix()
                    except ValueError:
                        continue
                    try:
                        raw = resolved.read_bytes()
                    except OSError:
                        continue
                    if b"\x00" in raw[:4096]:
                        continue
                    index.add_text_file(rel, raw.decode("utf-8", errors="replace"))

        if has_file_corpus is not None:
            index.has_file_corpus = has_file_corpus
        return index

    def line_slice_excerpt(
        self, norm_path: str, start: int | None, end: int | None
    ) -> tuple[int, int, str]:
        lines = self.file_lines.get(norm_path)
        if not lines:
            s = start or 1
            e = end or s
            return s, e, ""
        total = len(lines)
        s = max(1, start or 1)
        e = min(total, end or min(total, s + _MAX_EXCERPT_LINES - 1))
        if e - s + 1 > _MAX_EXCERPT_LINES:
            e = s + _MAX_EXCERPT_LINES - 1
        snippet = "\n".join(lines[s - 1 : e])
        return s, e, snippet


def check_threat_evidence(
    *,
    evidence: Sequence[EvidenceORM | EvidenceInput],
    source_index: EvidenceSourceIndex,
) -> EvidenceCheckResult:
    """Validate that every cited evidence record exists and has valid line/element bounds."""
    issues: list[EvidenceIssue] = []
    excerpts: list[DataBlock] = []

    if not evidence:
        issues.append(
            EvidenceIssue(
                evidence_id=None,
                kind="unknown",
                ref="",
                code="missing_evidence",
                detail="Threat has zero evidence records",
            )
        )
        return EvidenceCheckResult(
            valid=False, checked_count=0, issues=issues, resolved_excerpts=[]
        )

    for ev in evidence:
        ev_id = ev.id if isinstance(ev, EvidenceORM) else None
        kind = str(ev.kind)
        raw_ref = str(ev.ref or "").strip()
        range_dict = ev.range if isinstance(ev.range, dict) else None
        input_id = ev.input_id
        fallback_excerpt = sanitize_free_text(ev.excerpt_redacted, fallback="(excerpt unavailable)")

        if not raw_ref:
            issues.append(
                EvidenceIssue(
                    evidence_id=ev_id,
                    kind=kind,
                    ref=raw_ref,
                    code="invalid_ref",
                    detail="Evidence ref cannot be empty",
                )
            )
            continue

        if (
            input_id is not None
            and source_index.input_ids
            and input_id not in source_index.input_ids
        ):
            issues.append(
                EvidenceIssue(
                    evidence_id=ev_id,
                    kind=kind,
                    ref=raw_ref,
                    code="missing_input",
                    detail=f"Referenced input_id {input_id} does not exist in run/project inputs",
                )
            )
            continue

        if kind == "file":
            path_part, ref_start, ref_end = _split_ref_and_lines(raw_ref)
            norm_path, path_err = _normalize_safe_path(path_part)
            if path_err is not None or norm_path is None:
                issues.append(
                    EvidenceIssue(
                        evidence_id=ev_id,
                        kind=kind,
                        ref=raw_ref,
                        code=path_err or "invalid_ref",
                        detail=f"Rejected unsafe or invalid file evidence ref '{raw_ref}'",
                    )
                )
                continue

            start_line, end_line, range_err = _parse_range_bounds(
                range_dict=range_dict,
                ref_start=ref_start,
                ref_end=ref_end,
            )
            if range_err is not None:
                issues.append(
                    EvidenceIssue(
                        evidence_id=ev_id,
                        kind=kind,
                        ref=raw_ref,
                        code=range_err,
                        detail=f"Invalid line range on '{raw_ref}'",
                    )
                )
                continue

            line_count = source_index.file_line_counts.get(norm_path)
            if line_count is None:
                code = "missing_file" if source_index.has_file_corpus else "unresolvable_evidence"
                issues.append(
                    EvidenceIssue(
                        evidence_id=ev_id,
                        kind=kind,
                        ref=raw_ref,
                        code=code,
                        detail=(
                            f"Cited file '{norm_path}' could not be resolved in source artifacts"
                        ),
                    )
                )
                continue

            if end_line is not None and end_line > line_count:
                issues.append(
                    EvidenceIssue(
                        evidence_id=ev_id,
                        kind=kind,
                        ref=raw_ref,
                        code="line_out_of_range",
                        detail=(
                            f"Cited lines {start_line}-{end_line} exceed '{norm_path}' "
                            f"length ({line_count} lines)"
                        ),
                    )
                )
                continue

            s_line, e_line, resolved_text = source_index.line_slice_excerpt(
                norm_path, start_line, end_line
            )
            content = sanitize_free_text(resolved_text or fallback_excerpt, fallback=norm_path)
            excerpts.append(
                DataBlock(
                    kind="file",
                    ref=norm_path,
                    start_line=s_line,
                    end_line=max(s_line, e_line),
                    content=content,
                )
            )

        elif kind == "diagram":
            elem = raw_ref
            fragment = elem.split("#", 1)[1] if "#" in elem else elem
            known = source_index.diagram_elements
            if known and elem not in known and fragment not in known:
                issues.append(
                    EvidenceIssue(
                        evidence_id=ev_id,
                        kind=kind,
                        ref=raw_ref,
                        code="missing_diagram_element",
                        detail=f"Diagram element '{raw_ref}' does not exist in model/diagrams",
                    )
                )
                continue
            diagram_src = source_index.diagram_texts.get(elem.split("#", 1)[0], "")
            content = sanitize_free_text(
                diagram_src or fallback_excerpt,
                fallback=f"Diagram element: {elem}",
            )
            line_cnt = max(1, len(content.splitlines()))
            excerpts.append(
                DataBlock(
                    kind="diagram",
                    ref=elem,
                    start_line=1,
                    end_line=line_cnt,
                    content=content,
                )
            )

        elif kind == "document":
            path_part, ref_start, ref_end = _split_ref_and_lines(raw_ref)
            norm_doc, err = _normalize_safe_path(path_part)
            if err is not None:
                issues.append(
                    EvidenceIssue(
                        evidence_id=ev_id,
                        kind=kind,
                        ref=raw_ref,
                        code=err,
                        detail=f"Invalid document reference '{raw_ref}'",
                    )
                )
                continue
            doc_key = norm_doc or path_part
            start_line, end_line, range_err = _parse_range_bounds(
                range_dict=range_dict, ref_start=ref_start, ref_end=ref_end
            )
            if range_err is not None:
                issues.append(
                    EvidenceIssue(
                        evidence_id=ev_id,
                        kind=kind,
                        ref=raw_ref,
                        code=range_err,
                        detail=f"Invalid line range on document '{raw_ref}'",
                    )
                )
                continue
            known_docs = source_index.document_refs | set(source_index.file_line_counts.keys())
            if known_docs and doc_key not in known_docs and input_id not in source_index.input_ids:
                issues.append(
                    EvidenceIssue(
                        evidence_id=ev_id,
                        kind=kind,
                        ref=raw_ref,
                        code="missing_document",
                        detail=f"Cited document '{doc_key}' does not exist in project inputs",
                    )
                )
                continue
            max_lines = source_index.file_line_counts.get(doc_key)
            if max_lines is not None and end_line is not None and end_line > max_lines:
                issues.append(
                    EvidenceIssue(
                        evidence_id=ev_id,
                        kind=kind,
                        ref=raw_ref,
                        code="line_out_of_range",
                        detail=(
                            f"Document lines {start_line}-{end_line} exceed length ({max_lines})"
                        ),
                    )
                )
                continue
            content = sanitize_free_text(fallback_excerpt, fallback=doc_key)
            s_line = start_line or 1
            e_line = max(s_line, end_line or len(content.splitlines()))
            excerpts.append(
                DataBlock(
                    kind="document",
                    ref=doc_key,
                    start_line=s_line,
                    end_line=e_line,
                    content=content,
                )
            )

        elif kind == "answer":
            if source_index.answer_refs and raw_ref not in source_index.answer_refs:
                issues.append(
                    EvidenceIssue(
                        evidence_id=ev_id,
                        kind=kind,
                        ref=raw_ref,
                        code="missing_answer",
                        detail=f"Cited questionnaire answer '{raw_ref}' was not found",
                    )
                )
                continue
            content = sanitize_free_text(fallback_excerpt, fallback=f"Answer: {raw_ref}")
            excerpts.append(
                DataBlock(
                    kind="answer",
                    ref=raw_ref,
                    start_line=1,
                    end_line=max(1, len(content.splitlines())),
                    content=content,
                )
            )

        else:
            # scanner evidence or custom non-file evidence
            start_line, end_line, range_err = _parse_range_bounds(
                range_dict=range_dict, ref_start=None, ref_end=None
            )
            if range_err is not None:
                issues.append(
                    EvidenceIssue(
                        evidence_id=ev_id,
                        kind=kind,
                        ref=raw_ref,
                        code=range_err,
                        detail=f"Invalid range on scanner evidence '{raw_ref}'",
                    )
                )
                continue
            content = sanitize_free_text(fallback_excerpt, fallback=f"Scanner finding: {raw_ref}")
            s_line = start_line or 1
            e_line = max(s_line, end_line or len(content.splitlines()))
            excerpts.append(
                DataBlock(
                    kind=kind,
                    ref=raw_ref,
                    start_line=s_line,
                    end_line=e_line,
                    content=content,
                )
            )

    return EvidenceCheckResult(
        valid=len(issues) == 0 and len(excerpts) > 0,
        checked_count=len(evidence),
        issues=issues,
        resolved_excerpts=excerpts,
    )
