from __future__ import annotations

import json

from conftest import FAKE_OPENAI, rule_ids, scan_lines

from git_agent_guard.config import GuardConfig
from git_agent_guard.gitio import Change
from git_agent_guard.render import render_json
from git_agent_guard.scanning import build_report


def _report(changes, *, diff_available: bool = True, line_counter=None, **config_kwargs):
    cfg = GuardConfig(**config_kwargs)
    kwargs = {}
    if line_counter is not None:
        kwargs["line_counter"] = line_counter
    return build_report(
        mode="staged", ref=None, changes=changes, cfg=cfg, diff_available=diff_available, **kwargs
    )


# --------------------------------------------------------------------------- sensitive files


def test_sensitive_file_is_blocked_and_content_skipped():
    change = Change(path=".env", status="A", added_lines=[(1, f'OPENAI_API_KEY = "{FAKE_OPENAI}"')], size=40)
    report = _report([change])
    assert rule_ids(report) == ["GAG101"]
    finding = report.findings[0]
    assert finding.line is None
    assert ".env" in finding.message
    assert finding.rule.severity == "high"


def test_env_example_is_not_blocked():
    change = Change(path=".env.example", status="A", added_lines=[(1, "OPENAI_API_KEY=")], size=16)
    report = _report([change])
    assert report.findings == []


def test_deleted_sensitive_file_is_not_flagged():
    report = _report([Change(path=".env", status="D", deleted_lines=3)])
    assert report.findings == []


# --------------------------------------------------------------------------- size rules


def test_large_binary_is_flagged():
    change = Change(path="models/blob.bin", status="A", is_binary=True, size=600 * 1024)
    report = _report([change])
    assert rule_ids(report) == ["GAG201"]
    assert "600.0 KiB" in report.findings[0].message


def test_binary_at_the_limit_is_allowed():
    change = Change(path="models/blob.bin", status="A", is_binary=True, size=512 * 1024)
    assert _report([change]).findings == []
    assert rule_ids(_report([change], max_binary_kb=256)) == ["GAG201"]


def test_large_text_is_flagged_as_medium():
    change = Change(path="data/export.csv", status="A", size=2 * 1024 * 1024)
    report = _report([change])
    assert rule_ids(report) == ["GAG202"]
    assert report.findings[0].rule.severity == "medium"
    assert "2.0 MiB" in report.findings[0].message


def test_small_binary_and_text_pass():
    changes = [
        Change(path="a.bin", status="A", is_binary=True, size=1024),
        Change(path="b.txt", status="A", size=1024),
    ]
    assert _report(changes).findings == []


def test_size_rules_skip_deleted_files():
    report = _report(
        [Change(path="a.bin", status="D", is_binary=False, size=0, deleted_lines=1)], line_counter=lambda c: 5
    )
    assert report.findings == []


# --------------------------------------------------------------------------- deletion rules


def test_large_deletion_by_absolute_threshold():
    change = Change(path="src/big.py", status="M", deleted_lines=201)
    report = _report([change], line_counter=lambda c: 1000)
    assert "GAG203" in rule_ids(report)
    message = report.findings[0].message
    assert "deletes 201 of 1000 lines (20%)" in message


def test_deletion_at_absolute_limit_passes():
    change = Change(path="src/big.py", status="M", deleted_lines=200)
    report = _report([change], line_counter=lambda c: 1000)
    assert "GAG203" not in rule_ids(report)


def test_large_deletion_by_ratio():
    change = Change(path="src/small.py", status="M", deleted_lines=60)
    report = _report([change], line_counter=lambda c: 100)
    assert "GAG203" in rule_ids(report)
    assert "60 of 100 lines (60%)" in report.findings[0].message


def test_ratio_requires_minimum_deletions():
    change = Change(path="src/tiny.py", status="M", deleted_lines=40)
    report = _report([change], line_counter=lambda c: 60)
    assert "GAG203" not in rule_ids(report)


def test_ratio_threshold_is_inclusive_and_configurable():
    change = Change(path="src/half.py", status="M", deleted_lines=55)
    report = _report([change], line_counter=lambda c: 110)  # exactly 50%
    assert "GAG203" in rule_ids(report)
    assert "GAG203" not in rule_ids(_report([change], line_counter=lambda c: 110, max_deletion_ratio=0.6))


def test_whole_file_deletion_message():
    change = Change(path="src/gone.py", status="D", deleted_lines=80)
    report = _report([change], line_counter=lambda c: 80)
    assert "GAG203" in rule_ids(report)
    assert "deletes the whole file (80 lines, 100% of it)" in report.findings[0].message


def test_small_file_deletion_is_not_flagged():
    report = _report([Change(path="src/tiny.py", status="D", deleted_lines=20)], line_counter=lambda c: 20)
    assert "GAG203" not in rule_ids(report)


def test_deletion_without_old_size_uses_absolute_rule_only():
    change = Change(path="src/mod.py", status="M", deleted_lines=80)
    report = _report([change], line_counter=lambda c: None)
    assert "GAG203" not in rule_ids(report)
    change_big = Change(path="src/mod.py", status="M", deleted_lines=250)
    assert "GAG203" in rule_ids(_report([change_big], line_counter=lambda c: None))


def test_deletion_rules_need_diff_statistics():
    change = Change(path="src/big.py", status="M", deleted_lines=500)
    report = _report([change], diff_available=False, line_counter=lambda c: 1000)
    assert "GAG203" not in rule_ids(report)
    assert "GAG204" not in rule_ids(report)


def test_bulk_deletion_total_is_flagged():
    changes = [Change(path=f"src/f{i}.py", status="M", deleted_lines=150) for i in range(3)]
    report = _report(changes, line_counter=lambda c: 5000)
    assert "GAG204" in rule_ids(report)
    assert "deletes 450 lines across 3 file(s)" in next(
        f.message for f in report.findings if f.rule_id == "GAG204"
    )
    assert report.findings[-1].path == "(all files)"


def test_bulk_deletion_at_limit_passes():
    changes = [Change(path="src/a.py", status="M", deleted_lines=400)]
    report = _report(changes, line_counter=lambda c: 5000)
    assert "GAG204" not in rule_ids(report)


def test_bulk_total_is_configurable():
    changes = [Change(path="src/a.py", status="M", deleted_lines=100)]
    assert "GAG204" in rule_ids(_report(changes, line_counter=lambda c: 5000, max_total_deleted=50))


# --------------------------------------------------------------------------- line findings & report


def test_ignore_rule_removes_findings():
    report = scan_lines(["# TODO: later", "    breakpoint()"], ignore=("GAG301", "GAG303"))
    assert report.findings == []


def test_fail_on_thresholds_control_exit_code():
    todo_line = ["# TODO: wire the retry queue"]
    assert scan_lines(todo_line, fail_on="medium").exit_code == 1
    assert scan_lines(todo_line, fail_on="high").exit_code == 0
    debug_line = ["    breakpoint()"]
    assert scan_lines(debug_line, fail_on="low").exit_code == 1
    assert scan_lines(debug_line, fail_on="medium").exit_code == 0


def test_findings_are_sorted_by_severity_then_path_then_line():
    changes = [
        Change(
            path="src/b.py",
            status="A",
            added_lines=[(3, "# TODO: beta"), (1, f'key = "{FAKE_OPENAI}"')],
        ),
        Change(path="src/a.py", status="A", added_lines=[(2, "    breakpoint()"), (1, "# FIXME: alpha")]),
    ]
    report = _report(changes, diff_available=False)
    order = [(f.rule_id, f.path, f.line) for f in report.findings]
    assert order[0] == ("GAG102", "src/b.py", 1)
    assert [f.rule.severity for f in report.findings] == ["high", "medium", "medium", "low"]


def test_report_counts_and_rule_summary():
    report = scan_lines(
        [f'key = "{FAKE_OPENAI}"', "# TODO: finish", "    breakpoint()"],
        diff_available=False,
    )
    assert report.by_rule == {"GAG102": 1, "GAG301": 1, "GAG303": 1}
    assert report.added_total == 3
    assert report.deleted_total == 0
    assert report.status == "blocked"
    assert report.files_count == 1


def test_clean_report_passes():
    report = scan_lines(["x = 1", "y = 2"])
    assert report.findings == []
    assert report.status == "pass"
    assert report.exit_code == 0


def test_raw_secret_never_appears_in_json_report():
    secret = FAKE_OPENAI
    report = scan_lines([f'OPENAI_API_KEY = "{secret}"', 'password = "my-very-real-secret-value"'])
    payload = render_json(report)
    assert secret not in payload
    assert "NOT-REAL" not in payload
    assert "my-very-real-secret-value" not in payload
    parsed = json.loads(payload)
    assert all("…" in f["match"] for f in parsed["findings"] if f["rule"] == "GAG102")


def test_multiple_secrets_on_one_line_are_all_masked():
    line = f'A = "{FAKE_OPENAI}", B = "{FAKE_OPENAI.replace("0000", "1111")}"'
    report = scan_lines([line])
    credentials = [f for f in report.findings if f.rule_id == "GAG102"]
    assert len(credentials) == 2
    assert "NOT-REAL" in line  # sanity: the raw line really does contain the secrets
    for finding in credentials:
        assert "NOT-REAL" not in finding.evidence
        assert "NOT-REAL" not in finding.message


def test_evidence_is_redacted_but_keeps_context():
    report = scan_lines([f'client = OpenAI(api_key="{FAKE_OPENAI}")  # local demo'])
    finding = next(f for f in report.findings if f.rule_id == "GAG102")
    assert "client = OpenAI(api_key=" in finding.evidence
    assert "sk-e…0000" in finding.evidence
    assert "# local demo" in finding.evidence
    assert finding.pattern == "openai-api-key"


def test_long_lines_are_snippet_truncated():
    line = "x = '" + "a" * 400 + "'  # TODO: trim this later"
    report = scan_lines([line])
    finding = next(f for f in report.findings if f.rule_id == "GAG301")
    assert len(finding.evidence) <= 140
    assert finding.evidence.endswith("…")
