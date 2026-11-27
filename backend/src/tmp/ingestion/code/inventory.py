"""Language, framework, and build-manifest inventory using heuristics and tree-sitter.

Requirements: FR-C-3, FR-C-8.
"""

from __future__ import annotations

from pathlib import PurePosixPath

import tree_sitter
import tree_sitter_java
import tree_sitter_python

from tmp.ingestion.code.file_tree import FileEntry, FileTree
from tmp.ingestion.code.manifests import extract_dependencies, is_manifest_path
from tmp.ingestion.code.models import CodeEvidence, FrameworkMatch, RepoInventory

_PY_LANGUAGE = tree_sitter.Language(tree_sitter_python.language())
_JAVA_LANGUAGE = tree_sitter.Language(tree_sitter_java.language())

_LANGUAGE_BY_EXTENSION: dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".java": "java",
    ".kt": "kotlin",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".rs": "rust",
    ".rb": "ruby",
    ".cs": "csharp",
    ".php": "php",
    ".sql": "sql",
    ".tf": "terraform",
    ".hcl": "terraform",
}

_FRAMEWORK_SIGNATURES: dict[str, str] = {
    "fastapi": "fastapi",
    "flask": "flask",
    "django": "django",
    "rest_framework": "django",
    "djangorestframework": "django",
    "starlette": "fastapi",
    "sqlalchemy": "sqlalchemy",
    "celery": "celery",
    "spring-boot": "spring_boot",
}


def _detect_language(rel_path: str) -> str | None:
    lower_name = PurePosixPath(rel_path).name.lower()
    if lower_name == "dockerfile" or lower_name.startswith("dockerfile."):
        return "dockerfile"
    suffix = PurePosixPath(rel_path).suffix.lower()
    if suffix == ".json" and lower_name in {"package.json", "package-lock.json"}:
        return "javascript"
    return _LANGUAGE_BY_EXTENSION.get(suffix)


def _walk_python_imports(node: tree_sitter.Node, out: list[tuple[str, int, int]]) -> None:
    if node.type in {"import_statement", "import_from_statement"}:
        raw_text = (node.text or b"").decode("utf-8", errors="ignore")
        start_line = node.start_point[0] + 1
        end_line = node.end_point[0] + 1
        for token in raw_text.replace(",", " ").replace("import", " ").replace("from", " ").split():
            root = token.split(".", 1)[0].strip()
            if root and root.isidentifier() and root != "as":
                out.append((root.lower(), start_line, end_line))
                break
        if "import_statement" == node.type or "import_from_statement" == node.type:
            # Capture subsequent module identifiers on multi-module import lines
            parts = raw_text.splitlines()[0].strip()
            if parts.startswith("from "):
                mod = parts[5:].split()[0].split(".", 1)[0].lower()
                out.append((mod, start_line, end_line))
            elif parts.startswith("import "):
                for chunk in parts[7:].split(","):
                    mod = chunk.strip().split()[0].split(".", 1)[0].lower()
                    if mod:
                        out.append((mod, start_line, end_line))
        return
    for child in node.children:
        _walk_python_imports(child, out)


def _inspect_python_file_tree_sitter(
    entry: FileEntry,
) -> tuple[bool, list[tuple[str, int, int]]]:
    parser = tree_sitter.Parser(_PY_LANGUAGE)
    tree = parser.parse(entry.content.encode("utf-8", errors="replace"))
    imports: list[tuple[str, int, int]] = []
    _walk_python_imports(tree.root_node, imports)
    return bool(tree.root_node.has_error), imports


def _walk_java_imports(node: tree_sitter.Node, out: list[tuple[str, int, int]]) -> None:
    if node.type == "import_declaration":
        raw_text = (node.text or b"").decode("utf-8", errors="ignore")
        start_line = node.start_point[0] + 1
        end_line = node.end_point[0] + 1
        if "org.springframework" in raw_text:
            out.append(("spring-boot", start_line, end_line))
        return
    for child in node.children:
        _walk_java_imports(child, out)


def _inspect_java_file_tree_sitter(
    entry: FileEntry,
) -> tuple[bool, list[tuple[str, int, int]]]:
    parser = tree_sitter.Parser(_JAVA_LANGUAGE)
    tree = parser.parse(entry.content.encode("utf-8", errors="replace"))
    imports: list[tuple[str, int, int]] = []
    _walk_java_imports(tree.root_node, imports)
    return bool(tree.root_node.has_error), imports


def inventory_repository(tree: FileTree) -> RepoInventory:
    """Compute language, manifest, dependency, and framework inventory purely over FileTree."""
    languages: dict[str, int] = {}
    loc_by_language: dict[str, int] = {}
    manifests: list[str] = []
    syntax_errors: list[str] = []
    ts_parsed = 0
    framework_ev: dict[str, list[CodeEvidence]] = {}

    for entry in tree.iter_files():
        if is_manifest_path(entry.rel_path):
            manifests.append(entry.rel_path)

        lang = _detect_language(entry.rel_path)
        if lang is not None:
            languages[lang] = languages.get(lang, 0) + 1
            loc_by_language[lang] = loc_by_language.get(lang, 0) + entry.line_count

        if lang in {"python", "java"}:
            ts_parsed += 1
            if lang == "python":
                has_err, imports = _inspect_python_file_tree_sitter(entry)
            else:
                has_err, imports = _inspect_java_file_tree_sitter(entry)
            if has_err:
                syntax_errors.append(entry.rel_path)
            for mod_name, start_l, end_l in imports:
                fw = _FRAMEWORK_SIGNATURES.get(mod_name)
                if fw is not None:
                    ev = CodeEvidence(
                        ref=entry.rel_path,
                        start_line=start_l,
                        end_line=end_l,
                        excerpt=entry.line_excerpt(start_l, end_l),
                    )
                    framework_ev.setdefault(fw, []).append(ev)

    dependencies = extract_dependencies(tree)
    for dep in dependencies:
        dep_key = dep.name.lower()
        fw = _FRAMEWORK_SIGNATURES.get(dep_key)
        if fw is None and "spring-boot" in dep_key:
            fw = "spring_boot"
        if fw is not None:
            framework_ev.setdefault(fw, []).append(dep.evidence)

    frameworks = tuple(
        FrameworkMatch(
            name=name,
            confidence=0.95 if len(evs) > 1 else 0.85,
            evidence=tuple(evs),
        )
        for name, evs in sorted(framework_ev.items())
    )

    return RepoInventory(
        languages=dict(sorted(languages.items())),
        loc_by_language=dict(sorted(loc_by_language.items())),
        frameworks=frameworks,
        manifests=tuple(sorted(manifests)),
        dependencies=dependencies,
        tree_sitter_parsed_files=ts_parsed,
        syntax_error_files=tuple(sorted(syntax_errors)),
    )
