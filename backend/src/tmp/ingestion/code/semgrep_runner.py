"""Bundled Semgrep-style YAML rule engine mapping findings to catalog fact keys.

Requirements: FR-C-7, FR-M-2, DEC-0023.
Executes project-owned YAML rules in `backend/rules/semgrep/` purely and deterministically.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess  # nosec B404
import tempfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

from tmp.core.llm.redaction import Redactor
from tmp.core.model.enums import FactStatus, Layer
from tmp.ingestion.code.file_tree import FileEntry, FileTree
from tmp.ingestion.code.models import CodeEvidence, ExtractedEntryPoint, ExtractedFactSpec

DEFAULT_SEMGREP_RULES_DIR = Path(__file__).resolve().parents[4] / "rules" / "semgrep"

_EXTENSION_LANG: dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".java": "java",
    ".kt": "kotlin",
}


class SemgrepRule(BaseModel):
    """Validated project-owned Semgrep-style rule loaded from YAML."""

    model_config = ConfigDict(frozen=True)

    id: str
    pack: str = "semgrep"
    languages: tuple[str, ...]
    severity: str
    message: str
    fact_key: str
    layer: Layer
    sink_type: str | None = None
    value_mode: str = "static"
    static_value: Any = None
    confidence: float = 0.85
    searched: tuple[str, ...] | None = None
    match_regex: tuple[str, ...] = Field(default_factory=tuple)
    exclude_regex: tuple[str, ...] = Field(default_factory=tuple)


def load_semgrep_rules(rules_dir: Path | None = None) -> tuple[SemgrepRule, ...]:
    """Load all project-owned YAML rule definitions under `backend/rules/semgrep/`."""
    target_dir = (rules_dir or DEFAULT_SEMGREP_RULES_DIR).resolve()
    if not target_dir.is_dir():
        return ()

    loaded: list[SemgrepRule] = []
    for yaml_path in sorted([*target_dir.glob("*.yaml"), *target_dir.glob("*.yml")]):
        doc = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list):
            continue
        for raw_rule in doc["rules"]:
            if not isinstance(raw_rule, dict) or "id" not in raw_rule:
                continue
            meta = (
                raw_rule.get("metadata", {}) if isinstance(raw_rule.get("metadata"), dict) else {}
            )
            searched_raw = meta.get("searched")
            searched_tup = (
                tuple(str(s) for s in searched_raw) if isinstance(searched_raw, list) else None
            )
            loaded.append(
                SemgrepRule(
                    id=str(raw_rule["id"]),
                    pack=str(raw_rule.get("pack", "semgrep")),
                    languages=tuple(str(x).lower() for x in (raw_rule.get("languages") or ())),
                    severity=str(raw_rule.get("severity", "MEDIUM")),
                    message=str(raw_rule.get("message", "")),
                    fact_key=str(meta.get("fact_key", "")),
                    layer=Layer(str(meta.get("layer", "design_code"))),
                    sink_type=str(meta["sink_type"]) if meta.get("sink_type") else None,
                    value_mode=str(meta.get("value_mode", "static")),
                    static_value=meta.get("static_value"),
                    confidence=float(meta.get("confidence", 0.85)),
                    searched=searched_tup,
                    match_regex=tuple(str(p) for p in (raw_rule.get("match_regex") or ())),
                    exclude_regex=tuple(str(p) for p in (raw_rule.get("exclude_regex") or ())),
                )
            )
    return tuple(sorted(loaded, key=lambda r: r.id))


def _resolve_subject_for_line(
    rel_path: str,
    line_no: int,
    entry_points: Sequence[ExtractedEntryPoint],
) -> str:
    for ep in entry_points:
        ev = ep.evidence
        if ev.ref == rel_path and ev.start_line <= line_no <= ev.end_line:
            return ep.stable_key
    return "component:application"


def _evaluate_rule_value(
    rule: SemgrepRule,
    line: str,
    full_file_text: str,
) -> tuple[str, Any, FactStatus, tuple[str, ...] | None]:
    """Compute canonical fact key, value, status, and searched list from rule metadata."""
    mode = rule.value_mode
    if mode == "sink":
        return (
            rule.fact_key,
            {"sink_type": rule.sink_type or "unknown"},
            FactStatus.PROPOSED,
            None,
        )
    if mode == "cookie_flags":
        lowered = line.lower()
        flags = {
            "secure": "secure=true" in lowered or "secure(true)" in lowered,
            "httponly": "httponly=true" in lowered or "httponly(true)" in lowered,
            "samesite": "samesite=" in lowered or "samesite(" in lowered,
        }
        return (
            rule.fact_key,
            flags,
            FactStatus.PROPOSED,
            rule.searched or ("set_cookie_kwargs", "cookie_config"),
        )
    if mode == "password_hash":
        lowered = line.lower()
        if "argon2" in lowered or "passwordhasher" in lowered:
            alg = "argon2"
        elif "bcrypt" in lowered:
            alg = "bcrypt"
        elif "scrypt" in lowered:
            alg = "scrypt"
        elif "pbkdf2" in lowered:
            alg = "pbkdf2"
        else:
            alg = "weak"
        return rule.fact_key, alg, FactStatus.PROPOSED, None
    if mode == "security_headers":
        headers = {
            "csp": "content-security-policy" in full_file_text.lower(),
            "hsts": "strict-transport-security" in full_file_text.lower(),
            "x_content_type_options": "x-content-type-options" in full_file_text.lower(),
            "x_frame_options": "x-frame-options" in full_file_text.lower(),
        }
        return rule.fact_key, headers, FactStatus.PROPOSED, None

    if rule.fact_key == "authz.function_level_check" and "assert_owner" in line:
        return "authz.object_level_check", True, FactStatus.PROPOSED, None

    return rule.fact_key, rule.static_value, FactStatus.PROPOSED, rule.searched


def _line_context(lines: list[str], idx_zero: int, radius: int = 3) -> str:
    start = max(0, idx_zero - radius)
    end = min(len(lines), idx_zero + radius + 1)
    return "\n".join(lines[start:end])


def _run_optional_semgrep_cli(
    *,
    rules_dir: Path,
    repo_dir: Path,
) -> list[tuple[str, str, int]]:
    """Run external `semgrep` binary if installed (strictly with cwd outside repo)."""
    bin_path = shutil.which("semgrep")
    if not bin_path:
        return []
    with tempfile.TemporaryDirectory(prefix="semgrep_cwd_") as safe_cwd:
        proc = subprocess.run(  # noqa: S603  # nosec B603
            [
                bin_path,
                "--config",
                str(rules_dir),
                "--json",
                "--metrics=off",
                "--no-git-ignore",
                "--quiet",
                str(repo_dir),
            ],
            cwd=safe_cwd,
            capture_output=True,
            text=True,
            timeout=120,
            shell=False,
            check=False,
        )
        if not proc.stdout.strip():
            return []
        try:
            payload = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return []
        raw_results = payload.get("results", []) if isinstance(payload, dict) else []
        hits: list[tuple[str, str, int]] = []
        for item in raw_results:
            if not isinstance(item, dict):
                continue
            check_id = str(item.get("check_id", "")).rsplit(".", 1)[-1]
            path = str(item.get("path", ""))
            start = item.get("start", {})
            line = int(start.get("line", 1)) if isinstance(start, dict) else 1
            if check_id and path:
                hits.append((check_id, path, line))
        return hits


def run_semgrep_rules(
    tree: FileTree,
    *,
    rules: Sequence[SemgrepRule] | None = None,
    entry_points: Sequence[ExtractedEntryPoint] = (),
    repo_dir: Path | None = None,
    use_cli: bool = False,
) -> list[ExtractedFactSpec]:
    """Execute project-owned Semgrep-style rules purely over FileTree and emit facts."""
    active_rules = tuple(rules) if rules is not None else load_semgrep_rules()
    if not active_rules:
        return []

    redactor = Redactor()
    compiled_match: dict[str, tuple[re.Pattern[str], ...]] = {
        r.id: tuple(re.compile(pat) for pat in r.match_regex) for r in active_rules
    }
    compiled_exclude: dict[str, tuple[re.Pattern[str], ...]] = {
        r.id: tuple(re.compile(pat) for pat in r.exclude_regex) for r in active_rules
    }

    if use_cli and repo_dir is not None and repo_dir.is_dir():
        _ = _run_optional_semgrep_cli(rules_dir=DEFAULT_SEMGREP_RULES_DIR, repo_dir=repo_dir)

    sink_buckets: dict[str, list[dict[str, str]]] = {}
    sink_evidence: dict[str, list[CodeEvidence]] = {}
    other_facts: dict[tuple[str, str], ExtractedFactSpec] = {}

    for entry in tree.iter_files():
        ext = "." + entry.rel_path.rsplit(".", 1)[-1].lower() if "." in entry.rel_path else ""
        lang = _EXTENSION_LANG.get(ext)
        if lang is None:
            continue
        lines = entry.content.splitlines()
        _inspect_file_with_rules(
            entry=entry,
            lang=lang,
            lines=lines,
            rules=active_rules,
            compiled_match=compiled_match,
            compiled_exclude=compiled_exclude,
            entry_points=entry_points,
            redactor=redactor,
            sink_buckets=sink_buckets,
            sink_evidence=sink_evidence,
            other_facts=other_facts,
        )

    out_facts: list[ExtractedFactSpec] = []
    for subj, sink_items in sorted(sink_buckets.items()):
        deduped: list[dict[str, str]] = []
        seen_pairs: set[tuple[str, str]] = set()
        for item in sink_items:
            pair = (item["sink_type"], item["location"])
            if pair not in seen_pairs:
                seen_pairs.add(pair)
                deduped.append(item)
        out_facts.append(
            ExtractedFactSpec(
                subject_stable_key=subj,
                subject_kind="node",
                key="input.reaches_sink",
                value=deduped,
                status=FactStatus.PROPOSED,
                confidence=0.85,
                layer=Layer.DESIGN_CODE,
                extractor="semgrep:bundled",
                extractor_version="1.0",
                evidence=tuple(sink_evidence[subj][:20]),
            )
        )

    out_facts.extend(other_facts.values())
    return out_facts


def _inspect_file_with_rules(
    *,
    entry: FileEntry,
    lang: str,
    lines: list[str],
    rules: Sequence[SemgrepRule],
    compiled_match: dict[str, tuple[re.Pattern[str], ...]],
    compiled_exclude: dict[str, tuple[re.Pattern[str], ...]],
    entry_points: Sequence[ExtractedEntryPoint],
    redactor: Redactor,
    sink_buckets: dict[str, list[dict[str, str]]],
    sink_evidence: dict[str, list[CodeEvidence]],
    other_facts: dict[tuple[str, str], ExtractedFactSpec],
) -> None:
    for rule in rules:
        if rule.languages and lang not in rule.languages:
            continue
        matchers = compiled_match[rule.id]
        excludes = compiled_exclude[rule.id]
        if not matchers:
            continue

        for idx_zero, line in enumerate(lines):
            if not any(m.search(line) for m in matchers):
                continue
            window = _line_context(lines, idx_zero)
            if any(ex.search(line) or ex.search(window) for ex in excludes):
                continue

            line_no = idx_zero + 1
            subject = _resolve_subject_for_line(entry.rel_path, line_no, entry_points)
            safe_excerpt = redactor.redact(entry.line_excerpt(line_no, line_no)).text
            ev = CodeEvidence(
                ref=entry.rel_path,
                start_line=line_no,
                end_line=line_no,
                excerpt=safe_excerpt,
            )
            fact_key, val, status, searched = _evaluate_rule_value(rule, line, entry.content)
            if rule.value_mode == "sink":
                sink_type = str(val["sink_type"])
                sink_buckets.setdefault(subject, []).append(
                    {"sink_type": sink_type, "location": f"{entry.rel_path}:{line_no}"}
                )
                sink_evidence.setdefault(subject, []).append(ev)
            else:
                fkey = (subject, fact_key)
                if fkey not in other_facts:
                    other_facts[fkey] = ExtractedFactSpec(
                        subject_stable_key=subject,
                        subject_kind="node",
                        key=fact_key,
                        value=val,
                        status=status,
                        confidence=rule.confidence,
                        layer=rule.layer,
                        extractor=f"semgrep:{rule.id}",
                        extractor_version="1.0",
                        evidence=(ev,),
                        searched=searched,
                    )
