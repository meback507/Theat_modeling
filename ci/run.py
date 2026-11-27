"""Cross-platform CI runner for Threat Modeling Platform.

Commands: lint, typecheck, test, boundaries, eval-smoke, all.
Requirements: NFR-12, NFR-13.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = REPO_ROOT / "backend"
FRONTEND_DIR = REPO_ROOT / "frontend"


def _venv_bin(name: str) -> str:
    """Resolve executable inside backend/.venv when present, else PATH."""
    scripts_dir = BACKEND_DIR / ".venv" / ("Scripts" if os.name == "nt" else "bin")
    suffix = ".exe" if os.name == "nt" else ""
    candidate = scripts_dir / f"{name}{suffix}"
    if candidate.is_file():
        return str(candidate)
    found = shutil.which(name)
    return found or name


def _python_exe() -> str:
    return _venv_bin("python")


def _npm_exe() -> str:
    if os.name == "nt":
        found = shutil.which("npm.cmd") or shutil.which("npm")
        return found or "npm.cmd"
    return shutil.which("npm") or "npm"


def _npx_exe() -> str:
    if os.name == "nt":
        found = shutil.which("npx.cmd") or shutil.which("npx")
        return found or "npx.cmd"
    return shutil.which("npx") or "npx"


def _run(cmd: list[str], cwd: Path) -> None:
    print(f"==> [{cwd.relative_to(REPO_ROOT) if cwd != REPO_ROOT else '.'}] {' '.join(cmd)}")
    proc = subprocess.run(cmd, cwd=cwd, check=False)
    if proc.returncode != 0:
        raise SystemExit(proc.returncode)


def cmd_lint() -> None:
    python = _python_exe()
    _run([python, "-m", "ruff", "check", "src", "tests"], BACKEND_DIR)
    _run([python, "-m", "ruff", "format", "--check", "src", "tests"], BACKEND_DIR)
    _run([python, "-m", "bandit", "-q", "-c", "pyproject.toml", "-r", "src"], BACKEND_DIR)
    _run([_npm_exe(), "run", "lint"], FRONTEND_DIR)


def cmd_typecheck() -> None:
    python = _python_exe()
    _run([python, "-m", "mypy", "src"], BACKEND_DIR)
    _run([_npm_exe(), "run", "typecheck"], FRONTEND_DIR)


def cmd_boundaries() -> None:
    _run([_venv_bin("lint-imports")], BACKEND_DIR)


def cmd_test() -> None:
    python = _python_exe()
    _run(
        [
            python,
            "-m",
            "pytest",
            "--cov=src/tmp",
            "--cov-report=term-missing",
            "--cov-fail-under=80",
        ],
        BACKEND_DIR,
    )
    _run([_npm_exe(), "run", "test"], FRONTEND_DIR)
    _run([_npm_exe(), "run", "build"], FRONTEND_DIR)
    _run([_npx_exe(), "playwright", "test", "--list"], FRONTEND_DIR)


def cmd_eval_smoke() -> None:
    _run([_python_exe(), "eval/smoke.py"], REPO_ROOT)


def cmd_all() -> None:
    cmd_lint()
    cmd_typecheck()
    cmd_boundaries()
    cmd_test()
    cmd_eval_smoke()


COMMANDS = {
    "lint": cmd_lint,
    "typecheck": cmd_typecheck,
    "boundaries": cmd_boundaries,
    "test": cmd_test,
    "eval-smoke": cmd_eval_smoke,
    "all": cmd_all,
}


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in COMMANDS:
        opts = ", ".join(COMMANDS.keys())
        print(f"Usage: python ci/run.py <{opts}>", file=sys.stderr)
        return 2
    COMMANDS[sys.argv[1]]()
    print("CI PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

