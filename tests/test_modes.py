from __future__ import annotations

import os
from pathlib import Path

from conftest import FAKE_OPENAI, git, rule_ids, scan_paths, write_files

from git_agent_guard.config import GuardConfig
from git_agent_guard.gitio import collect_diff, collect_staged
from git_agent_guard.scanning import Report, build_report


def _diff_report(repo: Path, mode: str, ref: str | None = None, **config_kwargs) -> Report:
    previous = Path.cwd()
    os.chdir(repo)
    try:
        changes = collect_staged() if mode == "staged" else collect_diff(ref or "HEAD")
        return build_report(
            mode=mode, ref=ref, changes=changes, cfg=GuardConfig(**config_kwargs), diff_available=True
        )
    finally:
        os.chdir(previous)


def test_staged_flags_todo_in_new_file(make_repo):
    repo = make_repo({"src/app.py": "x = 1\n"})
    write_files(repo, {"src/feature.py": "def work():\n    # TODO: finish this\n    pass\n"})
    git(repo, "add", "-A")
    report = _diff_report(repo, "staged")
    assert rule_ids(report) == ["GAG301"]
    assert report.findings[0].path == "src/feature.py"
    assert report.findings[0].line == 2
    assert report.exit_code == 1


def test_staged_passes_a_clean_change(make_repo):
    repo = make_repo({"src/app.py": "x = 1\n"})
    write_files(repo, {"src/clean.py": "def double(value):\n    return value * 2\n"})
    git(repo, "add", "-A")
    report = _diff_report(repo, "staged")
    assert report.findings == []
    assert report.status == "pass"
    assert report.exit_code == 0
    assert report.added_total == 2


def test_staged_ignores_preexisting_markers_and_secrets(make_repo):
    baseline = (
        "# TODO: legacy note that predates the agent\n"
        f'OLD_KEY = "{FAKE_OPENAI}"\n'
        "    breakpoint()\n"
        "value = 1\n"
    )
    repo = make_repo({"src/legacy.py": baseline})
    write_files(repo, {"src/legacy.py": baseline + "value = 2\n"})
    git(repo, "add", "-A")
    report = _diff_report(repo, "staged")
    assert report.findings == []
    assert report.added_total == 1


def test_staged_only_flags_the_added_line(make_repo):
    baseline = "# TODO: keep me\nvalue = 1\n"
    repo = make_repo({"src/legacy.py": baseline})
    write_files(repo, {"src/legacy.py": "# TODO: keep me\nvalue = 1\n# TODO: new one\n"})
    git(repo, "add", "-A")
    report = _diff_report(repo, "staged")
    assert rule_ids(report) == ["GAG301"]
    assert report.findings[0].line == 3


def test_staged_large_deletion_is_flagged(make_repo):
    baseline = "".join(f"row_{i} = {i}\n" for i in range(100))
    repo = make_repo({"data/table.py": baseline})
    write_files(repo, {"data/table.py": "row_0 = 0\nrow_1 = 1\n"})
    git(repo, "add", "-A")
    report = _diff_report(repo, "staged")
    assert "GAG203" in rule_ids(report)
    finding = next(f for f in report.findings if f.rule_id == "GAG203")
    assert "deletes 98 of 100 lines (98%)" in finding.message


def test_staged_whole_file_deletion_is_flagged(make_repo):
    baseline = "".join(f"line {i}\n" for i in range(120))
    repo = make_repo({"docs/notes.txt": baseline})
    git(repo, "rm", "-q", "docs/notes.txt")
    report = _diff_report(repo, "staged")
    assert "GAG203" in rule_ids(report)
    finding = next(f for f in report.findings if f.rule_id == "GAG203")
    assert "deletes the whole file (120 lines, 100% of it)" in finding.message
    assert report.deleted_total == 120


def test_staged_small_deletion_is_not_flagged(make_repo):
    baseline = "".join(f"row_{i} = {i}\n" for i in range(100))
    repo = make_repo({"data/table.py": baseline})
    write_files(repo, {"data/table.py": "".join(f"row_{i} = {i}\n" for i in range(95))})
    git(repo, "add", "-A")
    report = _diff_report(repo, "staged")
    assert report.deleted_total == 5
    assert "GAG203" not in rule_ids(report)


def test_staged_large_binary_is_flagged(make_repo):
    repo = make_repo({"src/app.py": "x = 1\n"})
    (repo / "models").mkdir()
    (repo / "models" / "blob.bin").write_bytes(b"\x00" + b"x" * (600 * 1024))
    git(repo, "add", "-A")
    report = _diff_report(repo, "staged")
    assert rule_ids(report) == ["GAG201"]
    assert report.findings[0].path == "models/blob.bin"


def test_staged_sensitive_and_credential_files(make_repo):
    repo = make_repo({"src/app.py": "x = 1\n"})
    write_files(
        repo,
        {
            ".env": f"OPENAI_API_KEY={FAKE_OPENAI}\n",
            "deploy/server.pem": "-----BEGIN PRIVATE KEY-----\nPLACEHOLDER\n-----END PRIVATE KEY-----\n",
            "deploy/id_rsa": "-----BEGIN OPENSSH PRIVATE KEY-----\nPLACEHOLDER\n-----END OPENSSH PRIVATE KEY-----\n",
            "src/settings.py": f'API_TOKEN = "{FAKE_OPENAI}"\n',
        },
    )
    git(repo, "add", "-A")
    report = _diff_report(repo, "staged")
    sensitive = sorted(f.path for f in report.findings if f.rule_id == "GAG101")
    assert sensitive == [".env", "deploy/id_rsa", "deploy/server.pem"]
    credentials = [f for f in report.findings if f.rule_id == "GAG102"]
    assert [(f.path, f.pattern) for f in credentials] == [("src/settings.py", "openai-api-key")]
    # the sensitive contents are never scanned/echoed
    assert all(f.path != ".env" for f in credentials)


def test_staged_pure_rename_does_not_refire(make_repo):
    repo = make_repo({"src/moved.py": "# TODO: legacy marker\n    breakpoint()\nx = 1\n" * 5})
    git(repo, "mv", "src/moved.py", "src/renamed.py")
    report = _diff_report(repo, "staged")
    assert report.findings == []
    assert report.deleted_total == 0


def test_staged_rename_with_edit_flags_only_the_new_lines(make_repo):
    repo = make_repo({"src/moved.py": "line one\nline two\n"})
    git(repo, "mv", "src/moved.py", "src/renamed.py")
    write_files(repo, {"src/renamed.py": "line one\nline two\n# TODO: new line after rename\n"})
    git(repo, "add", "-A")
    report = _diff_report(repo, "staged")
    assert rule_ids(report) == ["GAG301"]
    assert report.findings[0].line == 3


def test_diff_mode_flags_only_the_new_commit(make_repo):
    repo = make_repo({"src/app.py": "# TODO: baseline note\nx = 1\n"})
    write_files(repo, {"src/app.py": "# TODO: baseline note\nx = 1\ny = 2\n# TODO: added in second commit\n"})
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "second commit")
    report = _diff_report(repo, "diff", "HEAD~1")
    assert rule_ids(report) == ["GAG301"]
    assert report.findings[0].line == 4
    assert report.mode == "diff"
    assert report.ref == "HEAD~1"


def test_diff_mode_supports_three_dot_range(make_repo):
    repo = make_repo({"src/app.py": "x = 1\n"})
    git(repo, "checkout", "-q", "-b", "feature")
    write_files(repo, {"src/app.py": "x = 1\n# TODO: feature work\n"})
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "feature")
    report = _diff_report(repo, "diff", "main...feature")
    assert rule_ids(report) == ["GAG301"]


def test_paths_mode_scans_every_line(make_repo):
    repo = make_repo(
        {
            "src/app.py": "# TODO: legacy\n" + 'API_KEY = "sk-example-NOT-REAL-0000"\n',
            ".env": "OPENAI_API_KEY=sk-example-NOT-REAL-0000\n",
            "src/clean.py": "value = 1\n",
        }
    )
    report = scan_paths(repo, ["src", ".env"])
    ids = sorted(rule_ids(report))
    assert ids == ["GAG101", "GAG102", "GAG301"]
    assert report.mode == "paths"
    assert report.added_total == 4


def test_paths_mode_detects_large_binary_and_text(make_repo):
    repo = make_repo(commit=False)
    (repo / "blob.bin").write_bytes(b"\x00" * (600 * 1024))
    (repo / "big.txt").write_text("x" * (1100 * 1024), encoding="utf-8")
    report = scan_paths(repo, ["."])
    assert sorted(rule_ids(report)) == ["GAG201", "GAG202"]


def test_paths_mode_never_reports_deletions(make_repo):
    repo = make_repo({"src/a.py": "value = 1\n"})
    report = scan_paths(repo, ["src"])
    assert report.findings == []


def test_staged_with_nothing_staged_passes(make_repo):
    repo = make_repo({"src/app.py": "x = 1\n"})
    report = _diff_report(repo, "staged")
    assert report.changes == []
    assert report.findings == []
    assert report.exit_code == 0
