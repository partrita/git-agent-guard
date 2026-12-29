"""Text, Markdown and JSON renderers for guard reports and the rule catalog."""

from __future__ import annotations

import json
from collections import Counter
from typing import Any

from . import __version__
from .rules import RULES, RULES_BY_ID, SEVERITY_ORDER
from .scanning import Finding, Report, failing_count

SEVERITY_ICON = {"high": "🔴", "medium": "🟠", "low": "🟡"}
ANSI = {
    "high": "\033[31m",
    "medium": "\033[33m",
    "low": "\033[36m",
    "pass": "\033[32m",
    "blocked": "\033[31m",
    "dim": "\033[2m",
    "reset": "\033[0m",
}


def _paint(text: str, color: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{ANSI[color]}{text}{ANSI['reset']}"


def severity_counts(report: Report) -> dict[str, int]:
    counts = Counter(f.rule.severity for f in report.findings)
    return {severity: counts.get(severity, 0) for severity in ("high", "medium", "low")}


def rule_counts(report: Report) -> list[tuple[str, int]]:
    counts = Counter(f.rule_id for f in report.findings)
    return sorted(counts.items(), key=lambda item: (-SEVERITY_ORDER[RULES_BY_ID[item[0]].severity], item[0]))


def mode_label(report: Report) -> str:
    if report.mode == "diff" and report.ref:
        return f"diff {report.ref}"
    return report.mode


def _change_word(report: Report) -> str:
    return "scanned" if report.mode == "paths" else "changed"


# --------------------------------------------------------------------------- text


def render_text(report: Report, color: bool = False) -> str:
    lines: list[str] = []
    counts = severity_counts(report)
    total = len(report.findings)
    header = f"git-agent-guard {__version__} · mode: {mode_label(report)} · {report.files_count} file(s) {_change_word(report)}"
    if report.diff_available:
        header += f" · {report.added_total} line(s) added · {report.deleted_total} line(s) deleted"
    else:
        header += f" · {report.added_total} line(s) read"
    lines.append(header)
    lines.append("")

    status = _paint(report.status.upper(), report.status, color)
    if not report.changes:
        lines.append("No changes to check.")
        lines.append("")
    if total == 0:
        lines.append(f"Summary: no findings · fail-on: {report.fail_on} → {status}")
    else:
        lines.append(
            f"Summary: {total} finding(s) — {counts['high']} high, {counts['medium']} medium, {counts['low']} low "
            f"· fail-on: {report.fail_on} → {status}"
        )
        lines.append("")
        for rule_id, count in rule_counts(report):
            rule = RULES_BY_ID[rule_id]
            label = _paint(f"{rule.severity:<6}", rule.severity, color)
            lines.append(f"  {rule_id} {rule.name:<28} {label} x{count}")
        lines.append("")
        for finding in report.findings:
            rule = finding.rule
            tag = _paint(f"[{rule.severity:<6}]", rule.severity, color)
            location = f"{finding.path}:{finding.line}" if finding.line else finding.path
            if finding.pattern and rule.id == "GAG102":
                location += f" · {finding.pattern}"
            lines.append(f"  {tag} {finding.rule_id} {rule.name} · {location}")
            lines.append(f"           {finding.message}")
            if finding.evidence:
                lines.append(f"           evidence: {finding.evidence}")
            lines.append(f"           fix: {rule.fix}")

    lines.append("")
    if report.exit_code == 1:
        lines.append(
            f"Result: BLOCKED — {failing_count(report)} finding(s) at or above '{report.fail_on}' (exit 1)"
        )
    else:
        lines.append(f"Result: PASS — 0 finding(s) at or above '{report.fail_on}' (exit 0)")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- markdown


def _md_cell(text: str, limit: int = 110) -> str:
    collapsed = " ".join(str(text).split())
    if len(collapsed) > limit:
        collapsed = collapsed[: limit - 1] + "…"
    return collapsed.replace("|", "\\|").replace("`", "'")


def render_markdown(report: Report) -> str:
    counts = severity_counts(report)
    total = len(report.findings)
    headline = "⛔ BLOCKED" if report.status == "blocked" else "✅ PASS"
    stats = f"{report.files_count} file(s) {_change_word(report)}"
    if report.diff_available:
        stats += f" · {report.added_total} line(s) added · {report.deleted_total} line(s) deleted"
    lines: list[str] = [
        f"## git-agent-guard: {headline} ({total} finding(s))",
        "",
        f"`mode: {mode_label(report)}` · {stats} · fail-on `{report.fail_on}` · exit `{report.exit_code}`",
        "",
        "| Severity | Count |",
        "|---|---|",
        f"| 🔴 high | {counts['high']} |",
        f"| 🟠 medium | {counts['medium']} |",
        f"| 🟡 low | {counts['low']} |",
    ]
    if total:
        lines += [
            "",
            "### Findings by rule",
            "",
            "| Rule | Severity | Count | What it catches |",
            "|---|---|---|---|",
        ]
        for rule_id, count in rule_counts(report):
            rule = RULES_BY_ID[rule_id]
            lines.append(
                f"| `{rule_id}` {rule.name} | {SEVERITY_ICON[rule.severity]} {rule.severity} | {count} | {_md_cell(rule.summary)} |"
            )
        lines += [
            "",
            "### Findings",
            "",
            "| Severity | Rule | Location | Message | Evidence (masked) |",
            "|---|---|---|---|---|",
        ]
        for finding in report.findings:
            rule = finding.rule
            location = f"{finding.path}:{finding.line}" if finding.line else finding.path
            if finding.pattern and rule.id == "GAG102":
                location += f" ({finding.pattern})"
            evidence = f"`{_md_cell(finding.evidence, 70)}`" if finding.evidence else "—"
            lines.append(
                f"| {SEVERITY_ICON[rule.severity]} {rule.severity} | `{finding.rule_id}` {rule.name} "
                f"| `{_md_cell(location, 80)}` | {_md_cell(finding.message, 140)} | {evidence} |"
            )
    if report.changes:
        lines += [
            "",
            "### Changed files",
            "",
            "| File | Status | +lines | -lines | Size | Binary |",
            "|---|---|---|---|---|---|",
        ]
        for change in sorted(report.changes, key=lambda c: c.path):
            lines.append(
                f"| `{_md_cell(change.path, 70)}` | {change.status} | {len(change.added_lines)} "
                f"| {change.deleted_lines} | {change.size} B | {'yes' if change.is_binary else 'no'} |"
            )
    lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------- json


def finding_to_dict(finding: Finding) -> dict[str, Any]:
    rule = finding.rule
    return {
        "rule": finding.rule_id,
        "name": rule.name,
        "severity": rule.severity,
        "category": rule.category,
        "path": finding.path,
        "line": finding.line,
        "pattern": finding.pattern,
        "match": finding.match,
        "message": finding.message,
        "evidence": finding.evidence,
        "hint": rule.fix,
    }


def report_to_dict(report: Report) -> dict[str, Any]:
    counts = severity_counts(report)
    return {
        "tool": "git-agent-guard",
        "version": __version__,
        "mode": report.mode,
        "ref": report.ref,
        "fail_on": report.fail_on,
        "status": report.status,
        "exit_code": report.exit_code,
        "summary": {
            "files": report.files_count,
            "findings": len(report.findings),
            "failing": failing_count(report),
            "by_severity": counts,
            "by_rule": [
                {
                    "id": rule_id,
                    "name": RULES_BY_ID[rule_id].name,
                    "severity": RULES_BY_ID[rule_id].severity,
                    "count": count,
                }
                for rule_id, count in rule_counts(report)
            ],
            "added_lines": report.added_total,
            "deleted_lines": report.deleted_total,
        },
        "changes": [
            {
                "path": change.path,
                "status": change.status,
                "old_path": change.old_path,
                "added_lines": len(change.added_lines),
                "deleted_lines": change.deleted_lines,
                "size": change.size,
                "binary": change.is_binary,
            }
            for change in sorted(report.changes, key=lambda c: c.path)
        ],
        "findings": [finding_to_dict(finding) for finding in report.findings],
    }


def render_json(report: Report) -> str:
    return json.dumps(report_to_dict(report), ensure_ascii=False, indent=2) + "\n"


# --------------------------------------------------------------------------- rule catalog


def render_rules_text(rules: tuple | list = RULES) -> str:
    lines = [f"git-agent-guard {__version__} · {len(rules)} rules", ""]
    lines.append(f"{'ID':<7} {'Severity':<8} {'Category':<10} {'Name':<24} Summary")
    lines.append(f"{'-' * 7} {'-' * 8} {'-' * 10} {'-' * 24} {'-' * 40}")
    for rule in rules:
        lines.append(f"{rule.id:<7} {rule.severity:<8} {rule.category:<10} {rule.name:<24} {rule.summary}")
    lines.append("")
    lines.append("Each hit prints a fix hint; silence a rule with --ignore-rule <ID>.")
    return "\n".join(lines) + "\n"


def render_rules_markdown(rules: tuple | list = RULES) -> str:
    lines = [
        f"## git-agent-guard rules ({len(rules)})",
        "",
        "| ID | Severity | Category | Rule | What it catches |",
        "|---|---|---|---|---|",
    ]
    for rule in rules:
        lines.append(
            f"| `{rule.id}` | {SEVERITY_ICON[rule.severity]} {rule.severity} | {rule.category} | {rule.name} | {_md_cell(rule.summary)} |"
        )
    lines.append("")
    return "\n".join(lines)


def render_rules_json(rules: tuple | list = RULES) -> str:
    payload = {
        "tool": "git-agent-guard",
        "version": __version__,
        "rules": [
            {
                "id": rule.id,
                "name": rule.name,
                "severity": rule.severity,
                "category": rule.category,
                "summary": rule.summary,
                "why": rule.why,
                "fix": rule.fix,
            }
            for rule in rules
        ],
    }
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
