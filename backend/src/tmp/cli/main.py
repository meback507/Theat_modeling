"""Minimal CLI skeleton for Step 0 (`tmp`).

Requirements: NFR-12.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level CLI parser."""
    parser = argparse.ArgumentParser(
        prog="tmp",
        description="Threat Modeling Platform CLI",
    )
    parser.add_argument("--version", action="version", version="tmp 0.1.0")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point for the `tmp` CLI."""
    parser = build_parser()
    parser.parse_args(argv)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
