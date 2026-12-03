"""Declarative CI verification helpers for nvd_nist_known_vulns."""

from __future__ import annotations

import argparse
import importlib.util
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]


def verify_ghi() -> int:
    """Load the vendored gh_identity module using stdlib only and verify capabilities."""
    path = ROOT / "vendor" / "gh_identity.py"
    spec = importlib.util.spec_from_file_location("enrolled_ghi", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load spec from {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if not hasattr(module, "capabilities"):
        raise AssertionError(f"{path} missing capabilities attribute")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("verify-ghi", help="Verify vendored gh_identity.py loads under stdlib.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "verify-ghi":
        return verify_ghi()
    return 1


if __name__ == "__main__":
    sys.exit(main())
