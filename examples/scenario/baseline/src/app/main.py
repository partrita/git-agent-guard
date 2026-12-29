"""Demo application entry point (baseline)."""

from __future__ import annotations

import argparse


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="demo-app", description="Process customer orders.")
    parser.add_argument("--dry-run", action="store_true", help="Print the planned actions only.")
    return parser


def run(dry_run: bool = False) -> int:
    if dry_run:
        print("dry run: nothing to do")
        return 0
    print("processing orders")
    return 0


def main() -> int:
    args = build_parser().parse_args()
    return run(dry_run=args.dry_run)


if __name__ == "__main__":
    raise SystemExit(main())
