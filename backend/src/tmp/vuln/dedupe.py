"""Deterministic finding fingerprinting and cross-tool root-cause grouping (FR-X-2, FR-X-3).

Requirements: FR-X-2, FR-X-3.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import replace
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlparse

from tmp.vuln.models import NormalizedFinding

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
_GHSA_RE = re.compile(r"\bGHSA-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}\b", re.IGNORECASE)
_CWE_RE = re.compile(r"CWE[-_]?(\d+)", re.IGNORECASE)
_ARCHIVE_SUFFIX_RE = re.compile(
    r"[-_](\d+(?:\.\d+)+(?:[-_.A-Za-z0-9]+)?)\.(?:jar|tgz|tar\.gz|whl|zip|gem|nupkg)$",
    re.IGNORECASE,
)


def normalize_cwe_list(values: list[str | int] | None) -> list[str]:
    """Normalize CWE inputs (`79`, `external/cwe/cwe-89`, `CWE-89`) to sorted `CWE-NN` tags."""
    out: set[str] = set()
    for raw in values or []:
        if isinstance(raw, int):
            if raw > 0:
                out.add(f"CWE-{raw}")
            continue
        text = str(raw).strip()
        if not text:
            continue
        if text.isdigit():
            val = int(text)
            if val > 0:
                out.add(f"CWE-{val}")
            continue
        for match in _CWE_RE.finditer(text):
            out.add(f"CWE-{int(match.group(1))}")
    return sorted(out)


def extract_vuln_ids(*texts: str) -> list[str]:
    """Extract sorted uppercase CVE and GHSA identifiers from arbitrary finding strings."""
    ids: set[str] = set()
    for txt in texts:
        if not txt:
            continue
        for m in _CVE_RE.finditer(txt):
            ids.add(m.group(0).upper())
        for m in _GHSA_RE.finditer(txt):
            ids.add(m.group(0).upper())
    return sorted(ids)


def normalize_file_path(raw_path: str | None) -> str:
    """Normalize source/config paths cleanly across OS and tool formats."""
    if not raw_path:
        return ""
    cleaned = raw_path.strip().replace("\\", "/")
    cleaned = re.sub(r"^file://", "", cleaned, flags=re.IGNORECASE)
    parts = [p for p in PurePosixPath(cleaned).parts if p not in {".", "/", ""}]
    # Strip Windows drive letter prefix only if bare drive
    if parts and len(parts[0]) == 2 and parts[0].endswith(":"):
        parts = parts[1:]
    return "/".join(parts).lower()


def extract_package_coordinates(location: dict[str, Any]) -> tuple[str, str]:
    """Canonicalize package name (e.g. `log4j-core`) and version across PURL/Trivy/DepCheck."""
    purl = str(location.get("purl") or "").strip()
    raw_pkg = str(location.get("package") or "").strip()
    raw_ver = str(location.get("version") or "").strip()

    if purl.startswith("pkg:"):
        body = purl[4:].split("?", 1)[0].split("#", 1)[0]
        if "@" in body:
            coords, purl_ver = body.rsplit("@", 1)
            if not raw_ver:
                raw_ver = purl_ver
        else:
            coords = body
        # coords looks like `maven/org.apache.logging.log4j/log4j-core` or `npm/lodash`
        pkg_leaf = coords.rsplit("/", 1)[-1].strip().lower()
        return pkg_leaf, raw_ver.lower()

    candidate = raw_pkg.lower()
    if ":" in candidate:
        candidate = candidate.rsplit(":", 1)[-1]
    elif "/" in candidate and not candidate.startswith("@"):
        candidate = candidate.rsplit("/", 1)[-1]
    m_arc = _ARCHIVE_SUFFIX_RE.search(candidate)
    if m_arc:
        if not raw_ver:
            raw_ver = m_arc.group(1)
        candidate = candidate[: m_arc.start()]
    return candidate.strip(), raw_ver.strip().lower()


def _canonical_url_key(location: dict[str, Any]) -> tuple[str, str]:
    raw_url = str(location.get("url") or "").strip()
    method = str(location.get("method") or "GET").strip().upper() or "GET"
    if not raw_url:
        return method, "/"
    parsed = urlparse(raw_url)
    path = (parsed.path or "/").rstrip("/") or "/"
    return method, path.lower()


def _canonical_location_for_fingerprint(location: dict[str, Any]) -> dict[str, Any]:
    if location.get("package") or location.get("purl"):
        pkg, ver = extract_package_coordinates(location)
        return {"kind": "package", "package": pkg, "version": ver}
    if location.get("url"):
        method, path = _canonical_url_key(location)
        return {
            "kind": "url",
            "method": method,
            "path": path,
            "param": str(location.get("param") or "").lower(),
        }
    if location.get("resource"):
        return {
            "kind": "resource",
            "resource": str(location["resource"]).strip().lower(),
            "file": normalize_file_path(str(location.get("file") or "")),
            "line": int(location.get("line") or 0),
        }
    return {
        "kind": "file",
        "file": normalize_file_path(str(location.get("file") or "")),
        "line": int(location.get("line") or 0),
    }


def compute_finding_fingerprint(finding: NormalizedFinding) -> str:
    """Compute a deterministic per-finding SHA-256 fingerprint."""
    payload = {
        "tool": finding.tool.strip().lower(),
        "format": finding.source_format.strip().lower(),
        "rule_id": finding.rule_id.strip().lower(),
        "cwe": sorted(finding.cwe),
        "location": _canonical_location_for_fingerprint(finding.location),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _weakness_family(finding: NormalizedFinding) -> str:
    if finding.cve_ids:
        return finding.cve_ids[0].lower()
    if finding.cwe:
        return finding.cwe[0].lower()
    clean_rule = re.sub(r"[^a-z0-9_.-]+", "_", finding.rule_id.strip().lower()).strip("_")
    return clean_rule or "unknown"


def compute_base_root_cause_key(finding: NormalizedFinding) -> str:
    """Derive a cross-tool canonical root-cause key for grouping duplicates (FR-X-3)."""
    loc = finding.location
    if loc.get("package") or loc.get("purl"):
        pkg, ver = extract_package_coordinates(loc)
        vuln_id = (finding.cve_ids[0] if finding.cve_ids else _weakness_family(finding)).lower()
        return f"pkg:{vuln_id}|{pkg}|{ver or '*'}"

    if loc.get("url"):
        method, path = _canonical_url_key(loc)
        weakness = _weakness_family(finding)
        param = str(loc.get("param") or "").strip().lower()
        return f"url:{weakness}|{method}|{path}|{param or '*'}"

    if loc.get("resource"):
        res_id = str(loc["resource"]).strip().lower()
        rule_part = _weakness_family(finding)
        return f"res:{rule_part}|{res_id}"

    file_norm = normalize_file_path(str(loc.get("file") or ""))
    line_num = int(loc.get("line") or 0)
    weakness = _weakness_family(finding)
    return f"code:{weakness}|{file_norm}|{line_num}"


def code_group_prefix_and_line(root_cause_key: str) -> tuple[str, int] | None:
    """Extract `(code:weakness|file, line)` for near-line SAST duplicate merging."""
    if not root_cause_key.startswith("code:"):
        return None
    prefix, sep, tail = root_cause_key.rpartition("|")
    if not sep or not tail.isdigit():
        return None
    return prefix, int(tail)


def assign_root_cause_keys(
    findings: list[NormalizedFinding],
    *,
    line_tolerance: int = 3,
) -> list[NormalizedFinding]:
    """Populate `fingerprint` and canonical `root_cause_key`, collapsing nearby SAST hits."""
    updated: list[NormalizedFinding] = []
    # Map `(weakness|file)` -> sorted canonical anchor line numbers seen so far
    code_anchors: dict[str, list[int]] = {}

    # Sort code anchors deterministically by line first so 88 becomes anchor before 89
    staged: list[tuple[NormalizedFinding, str, str]] = []
    for f in findings:
        fp = f.fingerprint or compute_finding_fingerprint(f)
        base_rc = compute_base_root_cause_key(f)
        parsed = code_group_prefix_and_line(base_rc)
        if parsed is not None:
            prefix, line_num = parsed
            code_anchors.setdefault(prefix, []).append(line_num)
        staged.append((f, fp, base_rc))

    merged_line_map: dict[tuple[str, int], int] = {}
    for prefix, lines in code_anchors.items():
        unique_sorted = sorted(set(lines))
        anchor: int | None = None
        for ln in unique_sorted:
            if anchor is None or abs(ln - anchor) > line_tolerance:
                anchor = ln
            merged_line_map[(prefix, ln)] = anchor

    for f, fp, base_rc in staged:
        final_rc = base_rc
        parsed = code_group_prefix_and_line(base_rc)
        if parsed is not None:
            prefix, ln = parsed
            anchor_ln = merged_line_map.get((prefix, ln), ln)
            final_rc = f"{prefix}|{anchor_ln}"
        updated.append(replace(f, fingerprint=fp, root_cause_key=final_rc))
    return updated
