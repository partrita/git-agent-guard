"""Command line interface: ``git-agent-guard check|install-hook|rules|version``."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import TextIO

from . import __version__
from .config import GuardConfig
from .gitio import GuardError, collect_diff, collect_paths, collect_staged, git_path
from .hook import GUIDANCE, hook_script, install_hook
from .render import (
    render_json,
    render_markdown,
    render_rules_json,
    render_rules_markdown,
    render_rules_text,
    render_text,
)
from .rules import RULES, RULES_BY_ID, SEVERITY_ORDER
from .scanning import build_report

EXIT_OK = 0
EXIT_BLOCKED = 1
EXIT_ERROR = 2


def _stdout_supports_color(stream: TextIO) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("TERM", "") == "dumb":
        return False
    return bool(getattr(stream, "isatty", lambda: False)())


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="git-agent-guard",
        description="Block AI-agent leftovers before they reach git history: TODO/FIXME stubs, plaintext API keys "
        "(masked output), oversized binaries, mass deletions and sensitive files. Zero runtime dependencies.",
    )
    parser.add_argument("--version", action="version", version=f"git-agent-guard {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>", required=True)

    check = sub.add_parser("check", help="scan staged changes, a diff range or files on disk")
    target = check.add_mutually_exclusive_group()
    target.add_argument(
        "--staged", action="store_true", help="scan what is staged for the next commit (default)"
    )
    target.add_argument("--diff", metavar="REF", help="scan `git diff REF` (e.g. HEAD~1, origin/main...HEAD)")
    target.add_argument(
        "--paths", metavar="PATH", nargs="+", help="scan these files or directories from disk"
    )
    check.add_argument("--format", choices=("text", "json", "markdown"), default="text", help="report format")
    check.add_argument(
        "--fail-on",
        choices=("high", "medium", "low"),
        default="medium",
        help="exit 1 when a finding at or above this severity exists (default: medium)",
    )
    check.add_argument("--output", metavar="FILE", help="also write the report to FILE")
    check.add_argument("--quiet", action="store_true", help="do not print the report to stdout")
    check.add_argument("--no-color", action="store_true", help="disable ANSI colors in text output")
    check.add_argument(
        "--ignore-rule",
        metavar="RULE_ID",
        action="append",
        default=[],
        help="ignore a rule id, e.g. GAG303 (repeatable)",
    )
    check.add_argument(
        "--max-binary-kb", type=int, default=512, help="binary size limit in KiB (default 512)"
    )
    check.add_argument("--max-text-kb", type=int, default=1024, help="text size limit in KiB (default 1024)")
    check.add_argument(
        "--max-deleted-lines", type=int, default=200, help="max deleted lines per file (default 200)"
    )
    check.add_argument(
        "--max-deletion-ratio", type=float, default=0.5, help="max deleted share of a file (default 0.5)"
    )
    check.add_argument(
        "--min-deletions-for-ratio", type=int, default=50, help="min deletions before the ratio rule applies"
    )
    check.add_argument(
        "--max-total-deleted", type=int, default=400, help="max deleted lines across the change (default 400)"
    )

    hook = sub.add_parser("install-hook", help="print the pre-commit hook script, or install it")
    hook.add_argument(
        "--install",
        action="store_true",
        help="write the hook into the hooks directory (never overwrites an existing file)",
    )
    hook.add_argument(
        "--hooks-dir",
        metavar="DIR",
        help="hooks directory override instead of `git rev-parse --git-path hooks`",
    )

    rules = sub.add_parser("rules", help="list the built-in rules")
    rules.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    rules.add_argument(
        "--severity", choices=("high", "medium", "low"), help="only show rules of this severity"
    )

    sub.add_parser("version", help="print the version")
    return parser


def _select_rules(severity: str | None) -> tuple:
    if severity is None:
        return RULES
    threshold = SEVERITY_ORDER[severity]
    return tuple(rule for rule in RULES if SEVERITY_ORDER[rule.severity] >= threshold)


def _cmd_rules(args: argparse.Namespace) -> int:
    rules = _select_rules(args.severity)
    if args.format == "json":
        text = render_rules_json(rules)
    elif args.format == "markdown":
        text = render_rules_markdown(rules)
    else:
        text = render_rules_text(rules)
    sys.stdout.write(text)
    return EXIT_OK


def _cmd_install_hook(args: argparse.Namespace) -> int:
    if args.install:
        hooks_dir = args.hooks_dir
        if not hooks_dir:
            try:
                hooks_dir = git_path("hooks")
            except GuardError as exc:
                print(f"git-agent-guard: error: {exc}", file=sys.stderr)
                return EXIT_ERROR
        code, message = install_hook(hooks_dir)
        print(message, file=sys.stdout if code == 0 else sys.stderr)
        return code
    sys.stderr.write(GUIDANCE)
    sys.stdout.write(hook_script())
    return EXIT_OK


def _cmd_check(args: argparse.Namespace) -> int:
    ignore = tuple(dict.fromkeys(rule_id.upper() for rule_id in args.ignore_rule))
    unknown = [rule_id for rule_id in ignore if rule_id not in RULES_BY_ID]
    if unknown:
        print(
            f"git-agent-guard: error: unknown rule id(s): {', '.join(unknown)} (see `git-agent-guard rules`)",
            file=sys.stderr,
        )
        return EXIT_ERROR

    cfg = GuardConfig(
        fail_on=args.fail_on,
        max_binary_kb=args.max_binary_kb,
        max_text_kb=args.max_text_kb,
        max_deleted_lines=args.max_deleted_lines,
        max_deletion_ratio=args.max_deletion_ratio,
        min_deletions_for_ratio=args.min_deletions_for_ratio,
        max_total_deleted=args.max_total_deleted,
        ignore=ignore,
    )
    try:
        if args.paths:
            changes = collect_paths(args.paths)
            mode, ref, diff_available = "paths", None, False
        elif args.diff:
            changes = collect_diff(args.diff)
            mode, ref, diff_available = "diff", args.diff, True
        else:
            changes = collect_staged()
            mode, ref, diff_available = "staged", None, True
    except GuardError as exc:
        print(f"git-agent-guard: error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    report = build_report(mode=mode, ref=ref, changes=changes, cfg=cfg, diff_available=diff_available)

    use_color = not args.no_color and not args.output and _stdout_supports_color(sys.stdout)
    if args.format == "json":
        text = render_json(report)
    elif args.format == "markdown":
        text = render_markdown(report)
    else:
        text = render_text(report, color=use_color)

    if args.output:
        try:
            Path(args.output).write_text(text, encoding="utf-8")
        except OSError as exc:
            print(f"git-agent-guard: error: cannot write {args.output}: {exc}", file=sys.stderr)
            return EXIT_ERROR
    if not args.quiet:
        sys.stdout.write(text)
    return report.exit_code


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "version":
        print(f"git-agent-guard {__version__}")
        return EXIT_OK
    if args.command == "rules":
        return _cmd_rules(args)
    if args.command == "install-hook":
        return _cmd_install_hook(args)
    return _cmd_check(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
