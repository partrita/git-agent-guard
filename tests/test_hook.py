from __future__ import annotations

import os
import stat
from pathlib import Path

from git_agent_guard import __version__
from git_agent_guard.cli import main
from git_agent_guard.hook import GUIDANCE, hook_script, install_hook


def test_hook_script_contents():
    script = hook_script()
    assert script.startswith("#!/usr/bin/env sh\n")
    assert f"(v{__version__})" in script
    assert "git-agent-guard check --staged" in script
    assert "uvx --from git+https://github.com/partrita/git-agent-guard" in script
    assert "python3 -m git_agent_guard" in script
    assert script.endswith("exit 1\n")
    assert "\r" not in script


def test_hook_script_has_no_absolute_paths():
    assert "/workspace" not in hook_script()
    assert "/home/" not in hook_script()


def test_install_hook_creates_executable_file(tmp_path: Path):
    code, message = install_hook(str(tmp_path / "hooks"))
    assert code == 0
    target = tmp_path / "hooks" / "pre-commit"
    assert target.is_file()
    assert target.read_text(encoding="utf-8") == hook_script()
    mode = target.stat().st_mode
    assert mode & stat.S_IXUSR
    assert "installed pre-commit hook" in message


def test_install_hook_is_idempotent(tmp_path: Path):
    hooks_dir = tmp_path / "hooks"
    assert install_hook(str(hooks_dir))[0] == 0
    code, message = install_hook(str(hooks_dir))
    assert code == 0
    assert "already installed" in message
    assert (hooks_dir / "pre-commit").read_text(encoding="utf-8") == hook_script()


def test_install_hook_refuses_to_overwrite_foreign_hook(tmp_path: Path):
    hooks_dir = tmp_path / "hooks"
    hooks_dir.mkdir()
    target = hooks_dir / "pre-commit"
    original = "#!/bin/sh\necho my own hook\n"
    target.write_text(original, encoding="utf-8")
    code, message = install_hook(str(hooks_dir))
    assert code == 1
    assert "refusing to overwrite" in message
    assert target.read_text(encoding="utf-8") == original


def test_install_hook_refuses_to_overwrite_modified_guard_hook(tmp_path: Path):
    hooks_dir = tmp_path / "hooks"
    assert install_hook(str(hooks_dir))[0] == 0
    target = hooks_dir / "pre-commit"
    target.write_text(hook_script() + "# local tweak\n", encoding="utf-8")
    code, message = install_hook(str(hooks_dir))
    assert code == 1
    assert "refusing to overwrite" in message
    assert target.read_text(encoding="utf-8").endswith("# local tweak\n")


def test_cli_install_hook_prints_script_and_guidance(capsys):
    code = main(["install-hook"])
    captured = capsys.readouterr()
    assert code == 0
    assert captured.out == hook_script()
    assert "install-hook --install" in captured.err
    assert "never overwrites" in captured.err
    assert GUIDANCE in captured.err


def test_cli_install_hook_install_with_hooks_dir(tmp_path: Path, capsys):
    hooks_dir = tmp_path / "my-hooks"
    code = main(["install-hook", "--install", "--hooks-dir", str(hooks_dir)])
    captured = capsys.readouterr()
    assert code == 0
    assert "installed pre-commit hook" in captured.out
    assert (hooks_dir / "pre-commit").is_file()
    # second run: already up to date
    assert main(["install-hook", "--install", "--hooks-dir", str(hooks_dir)]) == 0
    assert "already installed" in capsys.readouterr().out


def test_cli_install_hook_conflict_exits_1(tmp_path: Path, capsys):
    hooks_dir = tmp_path / "hooks"
    hooks_dir.mkdir()
    (hooks_dir / "pre-commit").write_text("#!/bin/sh\necho custom\n", encoding="utf-8")
    code = main(["install-hook", "--install", "--hooks-dir", str(hooks_dir)])
    captured = capsys.readouterr()
    assert code == 1
    assert "refusing to overwrite" in captured.err
    assert (hooks_dir / "pre-commit").read_text(encoding="utf-8") == "#!/bin/sh\necho custom\n"


def test_cli_install_hook_in_repo_uses_git_hooks_dir(make_repo, monkeypatch, capsys):
    repo = make_repo()
    monkeypatch.chdir(repo)
    code = main(["install-hook", "--install"])
    captured = capsys.readouterr()
    assert code == 0
    hook = repo / ".git" / "hooks" / "pre-commit"
    assert hook.is_file()
    assert os.access(hook, os.X_OK)
    assert str(hook) in captured.out


def test_cli_install_hook_outside_repo_exits_2(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    code = main(["install-hook", "--install"])
    captured = capsys.readouterr()
    assert code == 2
    assert "git-agent-guard: error:" in captured.err
