"""Pure deterministic manifest and lockfile dependency extractors.

Requirements: FR-C-8, FR-M-2.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import PurePosixPath

from tmp.ingestion.code.file_tree import FileEntry, FileTree
from tmp.ingestion.code.models import CodeEvidence, ExtractedDependency

_PEP508_SPLIT_RE = re.compile(r"^([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*(.*)$")
_PINNED_SPEC_RE = re.compile(r"(==|===)\s*[^\s,;]+")


def _find_line(entry: FileEntry, needle: str, default: int = 1) -> int:
    lowered = needle.lower()
    for idx, line in enumerate(entry.content.splitlines(), start=1):
        if lowered in line.lower():
            return idx
    return default


def _make_evidence(entry: FileEntry, line_no: int) -> CodeEvidence:
    safe_line = max(1, line_no)
    return CodeEvidence(
        ref=entry.rel_path,
        start_line=safe_line,
        end_line=safe_line,
        excerpt=entry.line_excerpt(safe_line, safe_line),
    )


def _parse_pep508(spec: str) -> tuple[str, str, bool] | None:
    cleaned = spec.split(";", 1)[0].strip()
    if not cleaned:
        return None
    match = _PEP508_SPLIT_RE.match(cleaned)
    if not match:
        return None
    pkg_name = match.group(1).lower().replace("_", "-")
    rest = match.group(2).strip()
    pinned = bool(_PINNED_SPEC_RE.search(rest))
    return pkg_name, rest or "*", pinned


def _parse_pyproject(entry: FileEntry) -> list[ExtractedDependency]:
    try:
        data = tomllib.loads(entry.content)
    except tomllib.TOMLDecodeError:
        return []

    deps: list[ExtractedDependency] = []
    project_tbl = data.get("project", {})
    if isinstance(project_tbl, dict):
        raw_deps = list(project_tbl.get("dependencies", []) or [])
        opt_deps = project_tbl.get("optional-dependencies", {})
        if isinstance(opt_deps, dict):
            for extra_list in opt_deps.values():
                if isinstance(extra_list, list):
                    raw_deps.extend(extra_list)
        for item in raw_deps:
            if not isinstance(item, str):
                continue
            parsed = _parse_pep508(item)
            if parsed is None:
                continue
            name, spec, pinned = parsed
            line_no = _find_line(entry, name)
            deps.append(
                ExtractedDependency(
                    ecosystem="pypi",
                    name=name,
                    version_spec=spec,
                    pinned=pinned,
                    source_file=entry.rel_path,
                    line_number=line_no,
                    evidence=_make_evidence(entry, line_no),
                )
            )

    poetry = data.get("tool", {}).get("poetry", {}) if isinstance(data.get("tool"), dict) else {}
    poetry_deps = poetry.get("dependencies", {}) if isinstance(poetry, dict) else {}
    if isinstance(poetry_deps, dict):
        for raw_name, raw_spec in poetry_deps.items():
            if not isinstance(raw_name, str) or raw_name.lower() == "python":
                continue
            name = raw_name.lower().replace("_", "-")
            spec_str = str(raw_spec)
            pinned = spec_str.startswith("==") or bool(re.match(r"^\d+\.\d+", spec_str))
            line_no = _find_line(entry, raw_name)
            deps.append(
                ExtractedDependency(
                    ecosystem="pypi",
                    name=name,
                    version_spec=spec_str,
                    pinned=pinned,
                    source_file=entry.rel_path,
                    line_number=line_no,
                    evidence=_make_evidence(entry, line_no),
                )
            )
    return deps


def _parse_requirements(entry: FileEntry) -> list[ExtractedDependency]:
    deps: list[ExtractedDependency] = []
    for idx, raw_line in enumerate(entry.content.splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        parsed = _parse_pep508(line.split("--hash", 1)[0].strip())
        if parsed is None:
            continue
        name, spec, pinned = parsed
        deps.append(
            ExtractedDependency(
                ecosystem="pypi",
                name=name,
                version_spec=spec,
                pinned=pinned,
                source_file=entry.rel_path,
                line_number=idx,
                evidence=_make_evidence(entry, idx),
            )
        )
    return deps


def _parse_toml_lockfile(entry: FileEntry) -> list[ExtractedDependency]:
    try:
        data = tomllib.loads(entry.content)
    except tomllib.TOMLDecodeError:
        return []
    packages = data.get("package", [])
    if not isinstance(packages, list):
        return []
    deps: list[ExtractedDependency] = []
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        raw_name = pkg.get("name")
        version = pkg.get("version")
        if not isinstance(raw_name, str) or not isinstance(version, str):
            continue
        name = raw_name.lower().replace("_", "-")
        line_no = _find_line(entry, raw_name)
        deps.append(
            ExtractedDependency(
                ecosystem="pypi",
                name=name,
                version_spec=f"=={version}",
                pinned=True,
                source_file=entry.rel_path,
                line_number=line_no,
                evidence=_make_evidence(entry, line_no),
            )
        )
    return deps


def _parse_pipfile_lock(entry: FileEntry) -> list[ExtractedDependency]:
    try:
        data = json.loads(entry.content)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, dict):
        return []
    deps: list[ExtractedDependency] = []
    for section in ("default", "develop"):
        block = data.get(section, {})
        if not isinstance(block, dict):
            continue
        for raw_name, meta in block.items():
            if not isinstance(raw_name, str) or not isinstance(meta, dict):
                continue
            version = str(meta.get("version", "*"))
            line_no = _find_line(entry, raw_name)
            deps.append(
                ExtractedDependency(
                    ecosystem="pypi",
                    name=raw_name.lower().replace("_", "-"),
                    version_spec=version,
                    pinned=version.startswith("=="),
                    source_file=entry.rel_path,
                    line_number=line_no,
                    evidence=_make_evidence(entry, line_no),
                )
            )
    return deps


def _parse_package_json(entry: FileEntry) -> list[ExtractedDependency]:
    try:
        data = json.loads(entry.content)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, dict):
        return []
    deps: list[ExtractedDependency] = []
    for section in ("dependencies", "devDependencies"):
        block = data.get(section, {})
        if not isinstance(block, dict):
            continue
        for pkg_name, spec in block.items():
            if not isinstance(pkg_name, str):
                continue
            spec_str = str(spec).strip()
            pinned = bool(re.match(r"^\d+\.\d+\.\d+", spec_str))
            line_no = _find_line(entry, pkg_name)
            deps.append(
                ExtractedDependency(
                    ecosystem="npm",
                    name=pkg_name,
                    version_spec=spec_str,
                    pinned=pinned,
                    source_file=entry.rel_path,
                    line_number=line_no,
                    evidence=_make_evidence(entry, line_no),
                )
            )
    return deps


def _parse_package_lock(entry: FileEntry) -> list[ExtractedDependency]:
    try:
        data = json.loads(entry.content)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, dict):
        return []
    packages = data.get("packages", {})
    if not isinstance(packages, dict):
        return []
    deps: list[ExtractedDependency] = []
    for pkg_path, meta in packages.items():
        if not isinstance(pkg_path, str) or not pkg_path or not isinstance(meta, dict):
            continue
        if "node_modules/" not in pkg_path:
            continue
        name = pkg_path.rsplit("node_modules/", 1)[-1]
        version = meta.get("version")
        if not name or not isinstance(version, str):
            continue
        line_no = _find_line(entry, name)
        deps.append(
            ExtractedDependency(
                ecosystem="npm",
                name=name,
                version_spec=version,
                pinned=True,
                source_file=entry.rel_path,
                line_number=line_no,
                evidence=_make_evidence(entry, line_no),
            )
        )
    return deps


def _parse_pom_xml(entry: FileEntry) -> list[ExtractedDependency]:
    """Extract Maven <dependency> entries via bounded line scanning without XML entity expansion."""
    deps: list[ExtractedDependency] = []
    block_lines: list[tuple[int, str]] = []
    inside = False

    for idx, line in enumerate(entry.content.splitlines(), start=1):
        lower = line.lower()
        if "<dependency>" in lower:
            inside = True
            block_lines = [(idx, line)]
            continue
        if inside:
            block_lines.append((idx, line))
            if "</dependency>" in lower:
                inside = False
                block = "\n".join(text for _, text in block_lines)
                g_match = re.search(r"<groupId>\s*([^<\s]+)\s*</groupId>", block)
                a_match = re.search(r"<artifactId>\s*([^<\s]+)\s*</artifactId>", block)
                v_match = re.search(r"<version>\s*([^<\s]+)\s*</version>", block)
                if g_match and a_match:
                    coord = f"{g_match.group(1)}:{a_match.group(1)}"
                    version_str = v_match.group(1) if v_match else "*"
                    pinned = (
                        bool(v_match)
                        and not version_str.startswith("${")
                        and "[" not in version_str
                        and "(" not in version_str
                    )
                    line_no = block_lines[0][0]
                    deps.append(
                        ExtractedDependency(
                            ecosystem="maven",
                            name=coord,
                            version_spec=version_str,
                            pinned=pinned,
                            source_file=entry.rel_path,
                            line_number=line_no,
                            evidence=_make_evidence(entry, line_no),
                        )
                    )
                block_lines = []
    return deps


def _parse_build_gradle(entry: FileEntry) -> list[ExtractedDependency]:
    """Extract Gradle implementation/api/runtime dependencies."""
    deps: list[ExtractedDependency] = []
    gradle_re = re.compile(
        r"""\b(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*\(?\s*['"]([^:'"]+):([^:'"]+)(?::([^'"]+))?['"]""",
    )
    for idx, line in enumerate(entry.content.splitlines(), start=1):
        match = gradle_re.search(line)
        if match is None:
            continue
        coord = f"{match.group(1)}:{match.group(2)}"
        version_str = match.group(3) or "*"
        pinned = bool(match.group(3)) and not version_str.startswith("$") and "+" not in version_str
        deps.append(
            ExtractedDependency(
                ecosystem="maven",
                name=coord,
                version_spec=version_str,
                pinned=pinned,
                source_file=entry.rel_path,
                line_number=idx,
                evidence=_make_evidence(entry, idx),
            )
        )
    return deps


def is_manifest_path(rel_path: str) -> bool:
    """Return True if path matches a known build manifest or lockfile."""
    name = PurePosixPath(rel_path).name.lower()
    if name in {
        "pyproject.toml",
        "poetry.lock",
        "uv.lock",
        "pipfile",
        "pipfile.lock",
        "setup.py",
        "setup.cfg",
        "package.json",
        "package-lock.json",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
    }:
        return True
    return name.startswith("requirements") and name.endswith(".txt")


def extract_dependencies(tree: FileTree) -> tuple[ExtractedDependency, ...]:
    """Parse supported manifests and lockfiles cleanly as a pure function of FileTree."""
    collected: dict[tuple[str, str], ExtractedDependency] = {}
    for entry in tree.iter_files():
        fname = PurePosixPath(entry.rel_path).name.lower()
        parsed: list[ExtractedDependency] = []
        if fname == "pyproject.toml":
            parsed = _parse_pyproject(entry)
        elif fname.startswith("requirements") and fname.endswith(".txt"):
            parsed = _parse_requirements(entry)
        elif fname in {"poetry.lock", "uv.lock"}:
            parsed = _parse_toml_lockfile(entry)
        elif fname == "pipfile.lock":
            parsed = _parse_pipfile_lock(entry)
        elif fname == "package.json":
            parsed = _parse_package_json(entry)
        elif fname == "package-lock.json":
            parsed = _parse_package_lock(entry)
        elif fname == "pom.xml":
            parsed = _parse_pom_xml(entry)
        elif fname in {"build.gradle", "build.gradle.kts"}:
            parsed = _parse_build_gradle(entry)

        for dep in parsed:
            key = (dep.ecosystem, dep.name)
            prev = collected.get(key)
            # Prefer lockfile pinned entry over unpinned manifest range
            if prev is None or (dep.pinned and not prev.pinned):
                collected[key] = dep

    return tuple(sorted(collected.values(), key=lambda d: (d.ecosystem, d.name)))
