"""Step 0 acceptance tests for repository layout, module boundaries, and dependency records.

Requirements: NFR-12, NFR-13.
"""

from __future__ import annotations

import importlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
BACKEND_ROOT = REPO_ROOT / "backend"

SPEC_FILES = [
    "README.md",
    "AGENTS.md",
    "01-SRS.md",
    "02-ARCHITECTURE.md",
    "03-DATA-MODEL.md",
    "04-DFD.md",
    "05-TECH-STACK.md",
    "06-UI-DESIGN-SYSTEM.md",
    "07-WIREFRAMES.md",
    "08-API-SPEC.md",
    "09-LLM-PROMPTS.md",
    "10-KNOWLEDGE-RULES.md",
    "11-BUILD-PLAN.md",
    "12-TEST-EVAL.md",
]

REQUIRED_ROOT_FILES = [
    "AGENTS.md",
    "DECISIONS.md",
    "CHANGELOG.md",
    "THIRD_PARTY.md",
    "README.md",
    "PROGRESS.md",
]

REQUIRED_CI_SCRIPTS = [
    "lint",
    "typecheck",
    "test",
    "boundaries",
    "eval-smoke",
    "all",
]

ARCHITECTURE_MODULES = [
    "tmp",
    "tmp.core",
    "tmp.core.common",
    "tmp.core.model",
    "tmp.core.llm",
    "tmp.core.kb",
    "tmp.ingestion",
    "tmp.ingestion.code",
    "tmp.ingestion.artifacts",
    "tmp.engine",
    "tmp.verification",
    "tmp.review",
    "tmp.outputs",
    "tmp.vuln",
    "tmp.estate",
    "tmp.adapters",
    "tmp.adapters.jira",
    "tmp.adapters.defectdojo",
    "tmp.adapters.sonarqube",
    "tmp.api",
    "tmp.api.routers",
    "tmp.api.deps",
    "tmp.api.schemas",
    "tmp.cli",
    "tmp.workers",
]


def _run_import_linter(workdir: Path) -> subprocess.CompletedProcess[str]:
    """Run import-linter with workdir/src placed first on PYTHONPATH."""
    env = os.environ.copy()
    src_dir = str(workdir / "src")
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing}" if existing else src_dir
    lint_imports_exe = Path(sys.executable).parent / (
        "lint-imports.exe" if os.name == "nt" else "lint-imports"
    )
    cmd = (
        [str(lint_imports_exe)]
        if lint_imports_exe.exists()
        else [sys.executable, "-m", "importlinter.cli"]
    )
    return subprocess.run(
        cmd,
        cwd=workdir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_NFR_12_repo_layout_exists() -> None:
    """NFR-12: Repository matches 05-TECH-STACK.md and Step 0 layout requirements."""
    for rel_path in REQUIRED_ROOT_FILES:
        assert (REPO_ROOT / rel_path).is_file(), f"Missing root file: {rel_path}"

    for spec in SPEC_FILES:
        assert (REPO_ROOT / "docs" / "spec" / spec).is_file(), f"Missing spec: docs/spec/{spec}"

    expected_paths = [
        BACKEND_ROOT / "pyproject.toml",
        BACKEND_ROOT / "config" / "defaults.yaml",
        BACKEND_ROOT / "alembic",
        BACKEND_ROOT / "rules" / "stride",
        BACKEND_ROOT / "rules" / "owasp_api",
        BACKEND_ROOT / "rules" / "cwe_patterns",
        BACKEND_ROOT / "rules" / "graph_queries",
        BACKEND_ROOT / "rules" / "semgrep",
        BACKEND_ROOT / "prompts",
        BACKEND_ROOT / "kb",
        REPO_ROOT / "frontend" / "package.json",
        REPO_ROOT / "frontend" / "tsconfig.json",
        REPO_ROOT / "frontend" / "e2e",
        REPO_ROOT / "deploy" / "docker-compose.yml",
        REPO_ROOT / "deploy" / "Caddyfile",
        REPO_ROOT / "eval" / "benchmarks",
        REPO_ROOT / "eval" / "gold",
        REPO_ROOT / "eval" / "metrics",
    ]
    for path in expected_paths:
        assert path.exists(), f"Missing required scaffold path: {path}"

    for script in REQUIRED_CI_SCRIPTS:
        assert (REPO_ROOT / "ci" / script).is_file(), f"Missing ci/{script}"


def test_NFR_12_module_packages_importable() -> None:
    """NFR-12: All architecture packages in 02-ARCHITECTURE.md are importable under tmp.*."""
    for module_name in ARCHITECTURE_MODULES:
        mod = importlib.import_module(module_name)
        assert mod is not None


def test_NFR_12_import_linter_passes_on_clean_app() -> None:
    """NFR-12: Clean scaffold passes all import-linter module boundary contracts."""
    result = _run_import_linter(BACKEND_ROOT)
    assert result.returncode == 0, f"import-linter failed:\n{result.stdout}\n{result.stderr}"


@pytest.mark.parametrize(
    ("source_pkg", "illegal_target"),
    [
        ("engine", "tmp.vuln"),
        ("vuln", "tmp.review"),
        ("core/model", "tmp.engine"),
        ("cli", "tmp.api"),
        ("api", "sqlalchemy"),
    ],
)
def test_NFR_12_illegal_cross_module_import_fails_boundary_check(
    tmp_path: Path,
    source_pkg: str,
    illegal_target: str,
) -> None:
    """NFR-12: Deliberate illegal imports (e.g., engine -> vuln) fail boundary check."""
    temp_backend = tmp_path / "backend"
    shutil.copytree(BACKEND_ROOT / "src", temp_backend / "src")
    shutil.copy2(BACKEND_ROOT / "pyproject.toml", temp_backend / "pyproject.toml")

    bad_file = temp_backend / "src" / "tmp" / source_pkg / "_illegal_boundary_probe.py"
    bad_file.write_text(f"import {illegal_target}\n", encoding="utf-8")

    result = _run_import_linter(temp_backend)
    assert result.returncode != 0, (
        f"Expected import-linter to fail for {source_pkg} -> {illegal_target}, "
        f"but got 0.\n{result.stdout}\n{result.stderr}"
    )


def test_NFR_13_third_party_records_dependencies() -> None:
    """NFR-13: THIRD_PARTY.md exists and records declared project dependencies."""
    third_party = (REPO_ROOT / "THIRD_PARTY.md").read_text(encoding="utf-8")
    for required_entry in ("fastapi", "pydantic", "react", "vite"):
        assert required_entry.lower() in third_party.lower(), (
            f"Dependency {required_entry} missing from THIRD_PARTY.md"
        )
