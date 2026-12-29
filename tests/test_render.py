from __future__ import annotations

import json

from conftest import FAKE_OPENAI, scan_lines

from git_agent_guard import __version__
from git_agent_guard.config import GuardConfig
from git_agent_guard.gitio import Change
from git_agent_guard.render import (
    render_json,
    render_markdown,
    render_rules_json,
    render_rules_markdown,
    render_rules_text,
    render_text,
    report_to_dict,
)
from git_agent_guard.rules import RULES
from git_agent_guard.scanning import build_report


def _staged_report(findings_lines: list[str] | None = None, **config_kwargs):
    changes = [
        Change(
            path="src/app.py",
            status="M",
            added_lines=list(enumerate(findings_lines or ["x = 1", "y = 2"], start=1)),
            deleted_lines=120,
            size=64,
        ),
        Change(path="assets/logo.bin", status="A", size=2048, is_binary=True),
    ]
    cfg = GuardConfig(**config_kwargs)
    return build_report(
        mode="staged", ref=None, changes=changes, cfg=cfg, diff_available=True, line_counter=lambda c: 500
    )


def test_render_text_blocked(tmp_path):
    report = scan_lines(["# TODO: finish", f'key = "{FAKE_OPENAI}"'])
    text = render_text(report)
    assert f"git-agent-guard {__version__}" in text
    assert "Summary: 2 finding(s) — 1 high, 1 medium, 0 low · fail-on: medium → BLOCKED" in text
    assert "GAG102 credential-pattern" in text
    assert "GAG301 todo-stub" in text
    assert "Result: BLOCKED — 2 finding(s) at or above 'medium' (exit 1)" in text
    assert "\033[" not in text
    assert "fix:" in text


def test_render_text_pass():
    report = scan_lines(["x = 1", "y = 2"])
    text = render_text(report)
    assert "Summary: no findings · fail-on: medium → PASS" in text
    assert "Result: PASS — 0 finding(s) at or above 'medium' (exit 0)" in text


def test_render_text_no_changes():
    cfg = GuardConfig()
    report = build_report(mode="staged", ref=None, changes=[], cfg=cfg, diff_available=True)
    text = render_text(report)
    assert "No changes to check." in text
    assert "0 file(s) changed" in text


def test_render_text_staged_header_with_counts():
    report = _staged_report()
    text = render_text(report)
    assert "mode: staged · 2 file(s) changed · 2 line(s) added · 120 line(s) deleted" in text


def test_render_text_diff_mode_label():
    cfg = GuardConfig()
    report = build_report(mode="diff", ref="origin/main...HEAD", changes=[], cfg=cfg, diff_available=True)
    text = render_text(report)
    assert "mode: diff origin/main...HEAD" in text


def test_render_text_paths_mode_label():
    report = scan_lines(["x = 1"])
    text = render_text(report, color=False)
    assert "mode: paths" in text
    assert "1 file(s) scanned" in text
    assert "line(s) read" in text


def test_render_text_color_toggle():
    report = scan_lines(["# TODO: finish"])
    plain = render_text(report, color=False)
    colored = render_text(report, color=True)
    assert "\033[" not in plain
    assert "\033[" in colored
    assert "BLOCKED" in colored


def test_render_text_credential_location_includes_pattern():
    report = scan_lines([f'OPENAI_API_KEY = "{FAKE_OPENAI}"'])
    text = render_text(report)
    assert "src/example.py:1 · openai-api-key" in text


def test_render_markdown_blocked_structure():
    report = _staged_report(["# TODO: finish", f'key = "{FAKE_OPENAI}"'])
    markdown = render_markdown(report)
    assert markdown.startswith("## git-agent-guard: ⛔ BLOCKED (2 finding(s))")
    assert "| Severity | Count |" in markdown
    assert "### Findings by rule" in markdown
    assert "### Findings" in markdown
    assert "### Changed files" in markdown
    assert "| `GAG102` credential-pattern |" in markdown
    assert "sk-e…0000" in markdown
    assert FAKE_OPENAI not in markdown
    assert "| `assets/logo.bin` | A |" in markdown
    assert "| yes |" in markdown  # binary column


def test_render_markdown_pass():
    report = scan_lines(["x = 1"])
    markdown = render_markdown(report)
    assert markdown.startswith("## git-agent-guard: ✅ PASS (0 finding(s))")
    assert "### Findings by rule" not in markdown


def test_render_markdown_escapes_pipes():
    report = scan_lines(["# TODO: fix a | b"])
    markdown = render_markdown(report)
    row = next(line for line in markdown.splitlines() if "GAG301" in line and line.startswith("| 🟠"))
    assert "\\|" in row


def test_render_json_is_valid():
    report = _staged_report(["# TODO: finish"])
    payload = json.loads(render_json(report))
    assert payload["tool"] == "git-agent-guard"
    assert payload["version"] == __version__
    assert payload["mode"] == "staged"
    assert payload["ref"] is None
    assert payload["fail_on"] == "medium"
    assert payload["status"] == "blocked"
    assert payload["exit_code"] == 1
    assert payload["summary"]["files"] == 2
    assert payload["summary"]["findings"] == len(payload["findings"]) == 1
    assert payload["summary"]["added_lines"] == 1
    assert payload["summary"]["deleted_lines"] == 120
    assert payload["summary"]["by_severity"]["medium"] == 1
    assert payload["summary"]["by_rule"][0]["id"] == "GAG301"
    assert [c["path"] for c in payload["changes"]] == ["assets/logo.bin", "src/app.py"]
    assert payload["changes"][0]["binary"] is True


def test_json_finding_fields():
    payload = report_to_dict(scan_lines([f'OPENAI_API_KEY = "{FAKE_OPENAI}"']))
    finding = payload["findings"][0]
    assert set(finding) == {
        "rule",
        "name",
        "severity",
        "category",
        "path",
        "line",
        "pattern",
        "match",
        "message",
        "evidence",
        "hint",
    }
    assert finding["rule"] == "GAG102"
    assert finding["pattern"] == "openai-api-key"
    assert finding["match"] == "sk-e…0000"
    assert finding["line"] == 1
    assert finding["hint"]


def test_rules_text_lists_every_rule():
    text = render_rules_text()
    for rule in RULES:
        assert rule.id in text
        assert rule.name in text
    assert f"{len(RULES)} rules" in text


def test_rules_markdown_is_a_table():
    markdown = render_rules_markdown()
    assert markdown.startswith(f"## git-agent-guard rules ({len(RULES)})")
    assert markdown.count("\n| `GAG") == len(RULES)


def test_rules_json_lists_every_rule():
    payload = json.loads(render_rules_json())
    assert payload["tool"] == "git-agent-guard"
    assert [entry["id"] for entry in payload["rules"]] == [rule.id for rule in RULES]
    assert set(payload["rules"][0]) == {"id", "name", "severity", "category", "summary", "why", "fix"}
