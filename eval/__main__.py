"""Allow `python -m eval ...` CLI execution."""

from __future__ import annotations

from eval.runner import main

if __name__ == "__main__":
    raise SystemExit(main())
