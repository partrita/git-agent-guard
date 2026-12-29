from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import FAKE_OPENAI, git, write_files

from git_agent_guard import __version__
from git_agent_guard.cli import main


def _files(tmp_path: Path, mapping: dict[str, str]) -> Path:
    root = tmp_path / "work"
    root.mkdir(exist_ok=True)
    write_files(root, mapping)
    return root


def test_version_command(capsys):
    assert main(["version"]) == 0
    assert capsys.readouterr().out.strip() == f"git-agent-guard {__version__}"


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert f"git-agent-guard {__version__}" in capsys.readouterr().out


def test_no_subcommand_is_a_usage_error(capsys):
    with pytest.raises(SystemExit) as excinfo:
        main([])
    assert excinfo.value.code == 2


# --------------------------------------------------------------------------- check --paths


def test_check_paths_todo_exits_1(tmp_path: Path, monkeypatch, capsys):
    root = _files(tmp_path, {"feature.py": "def work():\n    # TODO: finish me\n"})
    monkeypatch.chdir(root)
    code = main(["check", "--paths", "feature.py", "--no-color"])
    captured = capsys.readouterr()
    assert code == 1
    assert "GAG301" in captured.out
    assert "Result: BLOCKED" in captured.out


def test_check_paths_clean_exits_0(tmp_path: Path, monkeypatch, capsys):
    root = _files(tmp_path, {"clean.py": "def double(x):\n    return x * 2\n"})
    monkeypatch.chdir(root)
    code = main(["check", "--paths", "clean.py", "--no-color"])
    captured = capsys.readouterr()
    assert code == 0
    assert "Result: PASS" in captured.out


def test_check_paths_directory(tmp_path: Path, monkeypatch, capsys):
    root = _files(tmp_path, {"src/a.py": "x = 1\n", "src/b.txt": f'key = "{FAKE_OPENAI}"\n'})
    monkeypatch.chdir(root)
    code = main(["check", "--paths", "src", "--quiet"])
    captured = capsys.readouterr()
    assert code == 1
    assert captured.out == ""


def test_check_paths_missing_path_exits_2(tmp_path: Path, monkeypatch, capsys):
    root = _files(tmp_path, {"a.py": "x = 1\n"})
    monkeypatch.chdir(root)
    code = main(["check", "--paths", "nope.py"])
    captured = capsys.readouterr()
    assert code == 2
    assert "path not found" in captured.err
    assert captured.out == ""


def test_check_paths_secret_is_masked_in_output(tmp_path: Path, monkeypatch, capsys):
    root = _files(tmp_path, {"config.py": f'OPENAI_API_KEY = "{FAKE_OPENAI}"\n'})
    monkeypatch.chdir(root)
    code = main(["check", "--paths", "config.py", "--format", "json"])
    captured = capsys.readouterr()
    assert code == 1
    assert FAKE_OPENAI not in captured.out
    payload = json.loads(captured.out)
    assert payload["findings"][0]["match"] == "sk-e…0000"
    assert payload["mode"] == "paths"


def test_fail_on_thresholds(tmp_path: Path, monkeypatch, capsys):
    root = _files(tmp_path, {"dbg.py": "    breakpoint()\n"})
    monkeypatch.chdir(root)
    assert main(["check", "--paths", "dbg.py", "--fail-on", "low", "--quiet"]) == 1
    assert main(["check", "--paths", "dbg.py", "--fail-on", "medium", "--quiet"]) == 0
    assert main(["check", "--paths", "dbg.py", "--fail-on", "high", "--quiet"]) == 0
    capsys.readouterr()


def test_ignore_rule(tmp_path: Path, monkeypatch, capsys):
    root = _files(tmp_path, {"todo.py": "# TODO: finish me\n"})
    monkeypatch.chdir(root)
    assert main(["check", "--paths", "todo.py", "--ignore-rule", "GAG301", "--quiet"]) == 0
    capsys.readouterr()


def test_ignore_rule_case_insensitive(tmp_path: Path, monkeypatch, capsys):
    root = _files(tmp_path, {"todo.py": "# TODO: finish me\n"})
    monkeypatch.chdir(root)
    assert main(["check", "--paths", "todo.py", "--ignore-rule", "gag301", "--quiet"]) == 0
    capsys.readouterr()


def test_unknown_ignore_rule_exits_2(tmp_path: Path, monkeypatch, capsys):
    root = _files(tmp_path, {"a.py": "x = 1\n"})
    monkeypatch.chdir(root)
    code = main(["check", "--paths", "a.py", "--ignore-rule", "GAG999"])
    captured = capsys.readouterr()
    assert code == 2
    assert "unknown rule id" in captured.err


def test_format_markdown(tmp_path: Path, monkeypatch, capsys):
    root = _files(tmp_path, {"todo.py": "# TODO: finish me\n"})
    monkeypatch.chdir(root)
    code = main(["check", "--paths", "todo.py", "--format", "markdown"])
    out = capsys.readouterr().out
    assert code == 1
    assert out.startswith("## git-agent-guard: ⛔ BLOCKED")


def test_output_file_is_plain(tmp_path: Path, monkeypatch, capsys):
    root = _files(tmp_path, {"todo.py": "# TODO: finish me\n"})
    monkeypatch.chdir(root)
    out_file = tmp_path / "report.txt"
    code = main(["check", "--paths", "todo.py", "--output", str(out_file)])
    captured = capsys.readouterr()
    assert code == 1
    content = out_file.read_text(encoding="utf-8")
    assert content == captured.out
    assert "\033[" not in content
    assert "GAG301" in content


def test_threshold_flags_pass_through(tmp_path: Path, monkeypatch, capsys):
    root = _files(tmp_path, {"blob.bin": "x"})
    (root / "blob.bin").write_bytes(b"\x00" * (600 * 1024))
    monkeypatch.chdir(root)
    assert main(["check", "--paths", "blob.bin", "--fail-on", "high", "--quiet"]) == 1
    assert (
        main(["check", "--paths", "blob.bin", "--max-binary-kb", "1024", "--fail-on", "high", "--quiet"]) == 0
    )
    capsys.readouterr()


def test_output_to_unwritable_path_exits_2(tmp_path: Path, monkeypatch, capsys):
    root = _files(tmp_path, {"a.py": "x = 1\n"})
    monkeypatch.chdir(root)
    code = main(["check", "--paths", "a.py", "--output", str(tmp_path / "nope" / "out.txt")])
    captured = capsys.readouterr()
    assert code == 2
    assert "cannot write" in captured.err


# --------------------------------------------------------------------------- git modes through the CLI


def test_check_staged_outside_repo_exits_2(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    code = main(["check", "--staged"])
    captured = capsys.readouterr()
    assert code == 2
    assert "not inside a git working tree" in captured.err


def test_check_staged_in_repo(make_repo, monkeypatch, capsys):
    repo = make_repo({"src/app.py": "x = 1\n"})
    write_files(repo, {"src/app.py": "x = 1\ny = 2\n# FIXME: added stub\n"})
    git(repo, "add", "-A")
    monkeypatch.chdir(repo)
    code = main(["check", "--staged", "--format", "json"])
    captured = capsys.readouterr()
    assert code == 1
    payload = json.loads(captured.out)
    assert payload["mode"] == "staged"
    assert [f["rule"] for f in payload["findings"]] == ["GAG301"]
    assert payload["findings"][0]["line"] == 3


def test_check_default_mode_is_staged(make_repo, monkeypatch, capsys):
    repo = make_repo({"src/app.py": "x = 1\n"})
    write_files(repo, {"src/new.py": "# TODO: later\n"})
    git(repo, "add", "-A")
    monkeypatch.chdir(repo)
    code = main(["check", "--quiet"])
    assert code == 1
    capsys.readouterr()


def test_check_staged_clean_repo_exits_0(make_repo, monkeypatch, capsys):
    repo = make_repo({"src/app.py": "x = 1\n"})
    monkeypatch.chdir(repo)
    code = main(["check", "--staged", "--no-color"])
    captured = capsys.readouterr()
    assert code == 0
    assert "No changes to check." in captured.out


def test_check_diff_mode(make_repo, monkeypatch, capsys):
    repo = make_repo({"src/app.py": "x = 1\n"})
    write_files(repo, {"src/app.py": "x = 1\n# TODO: committed stub\n"})
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "second")
    monkeypatch.chdir(repo)
    code = main(["check", "--diff", "HEAD~1", "--no-color"])
    captured = capsys.readouterr()
    assert code == 1
    assert "mode: diff HEAD~1" in captured.out


def test_check_diff_bad_ref_exits_2(make_repo, monkeypatch, capsys):
    repo = make_repo({"src/app.py": "x = 1\n"})
    monkeypatch.chdir(repo)
    code = main(["check", "--diff", "nope-ref"])
    captured = capsys.readouterr()
    assert code == 2
    assert "git-agent-guard: error:" in captured.err


def test_staged_and_diff_are_mutually_exclusive(tmp_path: Path, capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["check", "--staged", "--diff", "HEAD"])
    assert excinfo.value.code == 2


def test_paths_and_staged_are_mutually_exclusive(tmp_path: Path, capsys):
    with pytest.raises(SystemExit) as excinfo:
        main(["check", "--staged", "--paths", "a.py"])
    assert excinfo.value.code == 2


# --------------------------------------------------------------------------- rules command


def test_rules_command_text(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert "GAG101" in out
    assert "10 rules" in out


def test_rules_command_json(capsys):
    assert main(["rules", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert len(payload["rules"]) == 10


def test_rules_command_markdown_and_severity(capsys):
    assert main(["rules", "--format", "markdown", "--severity", "high"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("## git-agent-guard rules")
    assert "GAG101" in out
    assert "GAG301" not in out  # medium rule filtered out
