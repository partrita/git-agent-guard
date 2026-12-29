"""Turn a change set into findings: sensitive files, secrets, big files, deletions and stubs."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from .config import GuardConfig
from .gitio import Change, old_line_count
from .rules import (
    AGENT_FOOTPRINT_PATTERNS,
    CREDENTIAL_PATTERNS,
    DEBUG_PATTERNS,
    NOT_IMPLEMENTED_PATTERNS,
    PLACEHOLDER_VALUE_RE,
    RULES_BY_ID,
    SEVERITY_ORDER,
    TODO_RE,
    Rule,
    mask_secret,
    sensitive_file_label,
)

SNIPPET_LIMIT = 140


@dataclass
class Finding:
    rule_id: str
    path: str
    message: str
    line: int | None = None
    pattern: str | None = None
    match: str | None = None
    evidence: str = ""
    order: int = 0

    @property
    def rule(self) -> Rule:
        return RULES_BY_ID[self.rule_id]


@dataclass
class Report:
    mode: str  # "staged" | "diff" | "paths"
    ref: str | None
    fail_on: str
    changes: list[Change]
    findings: list[Finding]
    status: str  # "blocked" | "pass"
    exit_code: int
    added_total: int
    deleted_total: int
    diff_available: bool
    by_rule: dict[str, int] = field(default_factory=dict)

    @property
    def files_count(self) -> int:
        return len(self.changes)


def build_report(
    *,
    mode: str,
    ref: str | None,
    changes: list[Change],
    cfg: GuardConfig,
    diff_available: bool,
    line_counter: Callable[[Change], int | None] = old_line_count,
) -> Report:
    findings = collect_findings(changes, cfg, diff_available=diff_available, line_counter=line_counter)
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f.rule.severity], f.path, f.line or 0, f.order))
    for position, finding in enumerate(findings):
        finding.order = position

    threshold = SEVERITY_ORDER[cfg.fail_on]
    failing = [f for f in findings if SEVERITY_ORDER[f.rule.severity] >= threshold]
    added_total = sum(len(change.added_lines) for change in changes)
    deleted_total = sum(change.deleted_lines for change in changes)
    by_rule: dict[str, int] = {}
    for finding in findings:
        by_rule[finding.rule_id] = by_rule.get(finding.rule_id, 0) + 1
    return Report(
        mode=mode,
        ref=ref,
        fail_on=cfg.fail_on,
        changes=list(changes),
        findings=findings,
        status="blocked" if failing else "pass",
        exit_code=1 if failing else 0,
        added_total=added_total,
        deleted_total=deleted_total,
        diff_available=diff_available,
        by_rule=by_rule,
    )


def failing_count(report: Report) -> int:
    threshold = SEVERITY_ORDER[report.fail_on]
    return sum(1 for f in report.findings if SEVERITY_ORDER[f.rule.severity] >= threshold)


def collect_findings(
    changes: list[Change],
    cfg: GuardConfig,
    *,
    diff_available: bool,
    line_counter: Callable[[Change], int | None] = old_line_count,
) -> list[Finding]:
    findings: list[Finding | None] = []
    total_deleted = 0

    for change in sorted(changes, key=lambda item: item.path):
        # ---- sensitive files: block outright and skip the content scans for that file
        if change.status != "D":
            label = sensitive_file_label(change.path)
            if label is not None:
                findings.append(
                    _make(
                        cfg,
                        "GAG101",
                        change.path,
                        None,
                        f'staging "{change.path}" is blocked — it matches the sensitive-file pattern "{label}"',
                    )
                )
                continue

            # ---- size limits
            if change.is_binary:
                limit = cfg.max_binary_kb * 1024
                if change.size > limit:
                    findings.append(
                        _make(
                            cfg,
                            "GAG201",
                            change.path,
                            None,
                            f"binary file is {_kib(change.size)} — above the {cfg.max_binary_kb} KiB limit; "
                            "use Git LFS or keep it out of git",
                            evidence=f"{change.size} bytes",
                        )
                    )
            else:
                limit = cfg.max_text_kb * 1024
                if change.size > limit:
                    findings.append(
                        _make(
                            cfg,
                            "GAG202",
                            change.path,
                            None,
                            f"text file is {_kib(change.size)} — above the {cfg.max_text_kb} KiB limit; "
                            "commit the generator or a sample instead",
                            evidence=f"{change.size} bytes",
                        )
                    )

        # ---- large deletions (only meaningful with real diff statistics)
        total_deleted += change.deleted_lines
        if diff_available and change.deleted_lines > 0:
            old_total = line_counter(change)
            ratio = (change.deleted_lines / old_total) if old_total else 0.0
            over_abs = change.deleted_lines > cfg.max_deleted_lines
            over_ratio = (
                change.deleted_lines >= cfg.min_deletions_for_ratio and ratio >= cfg.max_deletion_ratio
            )
            if over_abs or over_ratio:
                if change.status == "D":
                    detail = f"deletes the whole file ({change.deleted_lines} lines"
                    detail += f", {ratio:.0%} of it)" if old_total else ")"
                else:
                    detail = f"deletes {change.deleted_lines}"
                    detail += f" of {old_total} lines ({ratio:.0%})" if old_total else " lines"
                    detail += " in one change"
                guard_text = (
                    f">{cfg.max_deleted_lines} lines, or ≥{cfg.min_deletions_for_ratio} lines "
                    f"and ≥{cfg.max_deletion_ratio:.0%} of the file"
                )
                findings.append(
                    _make(
                        cfg,
                        "GAG203",
                        change.path,
                        None,
                        f"{detail} — above the deletion guard ({guard_text})",
                        evidence=f"status {change.status}, -{change.deleted_lines} / +{len(change.added_lines)} lines",
                    )
                )

        # ---- added lines
        for line_no, text in change.added_lines:
            findings.extend(_scan_line(change.path, line_no, text, cfg))

    if diff_available and total_deleted > cfg.max_total_deleted:
        findings.append(
            _make(
                cfg,
                "GAG204",
                "(all files)",
                None,
                f"this change deletes {total_deleted} lines across {len(changes)} file(s) — "
                f"above the {cfg.max_total_deleted}-line total guard",
                evidence=f"-{total_deleted} lines",
            )
        )
    return [finding for finding in findings if finding is not None]


def _make(
    cfg: GuardConfig,
    rule_id: str,
    path: str,
    line: int | None,
    message: str,
    *,
    pattern: str | None = None,
    match: str | None = None,
    evidence: str = "",
) -> Finding | None:
    if rule_id in cfg.ignore:
        return None
    return Finding(
        rule_id=rule_id,
        path=path,
        line=line,
        pattern=pattern,
        match=match,
        message=message,
        evidence=evidence,
    )


def _scan_line(path: str, line_no: int, text: str, cfg: GuardConfig) -> list[Finding]:
    out: list[Finding] = []

    # ---- credentials (specific patterns first; later matches must not overlap earlier ones)
    claimed: list[tuple[int, int]] = []
    redactions: list[tuple[int, int, str]] = []
    credential_findings: list[Finding] = []
    for name, pattern, mask_group in CREDENTIAL_PATTERNS:
        for match in pattern.finditer(text):
            start, end = match.span()
            if any(start < other_end and other_start < end for other_start, other_end in claimed):
                continue
            value = match.group(mask_group) if mask_group else match.group(0)
            if name == "generic-assignment" and PLACEHOLDER_VALUE_RE.search(value):
                continue
            if mask_group:
                redact_start, redact_end = match.span(mask_group)
            else:
                redact_start, redact_end = start, end
            masked = mask_secret(value, cfg.mask_reveal)
            claimed.append((start, end))
            redactions.append((redact_start, redact_end, masked))
            finding = _make(
                cfg,
                "GAG102",
                path,
                line_no,
                f"line looks like a plaintext credential ({name}); value masked as {masked}",
                pattern=name,
                match=masked,
            )
            if finding is not None:
                credential_findings.append(finding)

    redacted_line = _apply_redactions(text, redactions) if redactions else text
    credential_evidence = _snippet(redacted_line)
    for finding in credential_findings:
        finding.evidence = credential_evidence
    out.extend(credential_findings)
    line_evidence = credential_evidence if credential_findings else _snippet(text)

    # ---- TODO / FIXME / XXX / HACK / TBD markers
    todo = TODO_RE.search(text)
    if todo:
        keyword = todo.group(1)
        finding = _make(
            cfg,
            "GAG301",
            path,
            line_no,
            f'added line contains a {keyword} marker ("{_snippet(text, 60)}") — stub left behind?',
            pattern=keyword,
            match=keyword,
            evidence=line_evidence,
        )
        if finding is not None:
            out.append(finding)

    # ---- not-implemented stubs
    for pattern in NOT_IMPLEMENTED_PATTERNS:
        match = pattern.search(text)
        if match:
            snippet = _snippet(match.group(0), 60)
            finding = _make(
                cfg,
                "GAG302",
                path,
                line_no,
                f"added line leaves an unimplemented stub: {snippet}",
                match=snippet,
                evidence=line_evidence,
            )
            if finding is not None:
                out.append(finding)
            break

    # ---- debug leftovers
    for pattern in DEBUG_PATTERNS:
        match = pattern.search(text)
        if match:
            snippet = _snippet(match.group(0), 60)
            finding = _make(
                cfg,
                "GAG303",
                path,
                line_no,
                f"added line leaves a debug leftover: {snippet}",
                match=snippet,
                evidence=line_evidence,
            )
            if finding is not None:
                out.append(finding)
            break

    # ---- AI-agent attribution footers
    for pattern in AGENT_FOOTPRINT_PATTERNS:
        match = pattern.search(text)
        if match:
            snippet = _snippet(match.group(0), 60)
            finding = _make(
                cfg,
                "GAG304",
                path,
                line_no,
                f"added line carries an AI-agent attribution footer: {snippet}",
                match=snippet,
                evidence=line_evidence,
            )
            if finding is not None:
                out.append(finding)
            break

    return out


def _apply_redactions(text: str, redactions: list[tuple[int, int, str]]) -> str:
    result = text
    for start, end, replacement in sorted(redactions, key=lambda item: item[0], reverse=True):
        result = result[:start] + replacement + result[end:]
    return result


def _snippet(text: str, limit: int = SNIPPET_LIMIT) -> str:
    collapsed = " ".join(text.split())
    if len(collapsed) <= limit:
        return collapsed
    return collapsed[: limit - 1] + "…"


def _kib(size: int) -> str:
    kib = size / 1024
    if kib >= 1024:
        return f"{kib / 1024:.1f} MiB ({size} bytes, {kib:.0f} KiB)"
    return f"{kib:.1f} KiB ({size} bytes)"
