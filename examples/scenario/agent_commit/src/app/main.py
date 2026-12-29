"""Demo application entry point."""

from __future__ import annotations

import argparse
import time


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="demo-app", description="Process customer orders.")
    parser.add_argument("--dry-run", action="store_true", help="Print the planned actions only.")
    parser.add_argument("--retries", type=int, default=3, help="How many times to retry a failed batch.")
    return parser


def run(dry_run: bool = False, retries: int = 0) -> int:
    if dry_run:
        print("dry run: nothing to do")
        return 0
    for attempt in range(retries or 1):
        print("DEBUG attempt", attempt)
        # TODO: wire the retry queue once the broker is available
        time.sleep(0.01)
    print("processing orders")
    return 0


def main() -> int:
    args = build_parser().parse_args()
    return run(dry_run=args.dry_run, retries=args.retries)


if __name__ == "__main__":
    raise SystemExit(main())
