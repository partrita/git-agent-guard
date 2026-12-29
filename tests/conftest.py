from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest

from git_agent_guard.config import GuardConfig
from git_agent_guard.gitio import Change
from git_agent_guard.scanning import Report, build_report

# Test-only placeholder secrets. Every value is an obvious non-functional dummy.
FAKE_OPENAI = "sk-example-NOT-REAL-0000"
FAKE_GITHUB = "ghp_EXAMPLE0000NOTREAL0000placehold"
FAKE_AWS = "AKIAIOSFODNN7EXAMPLE"
FAKE_SENDGRID = "SG.exampleNOTREAL0000.placeholderNOTREAL00000000"
FAKE_SLACK = "xoxb-example-0000-notreal"
FAKE_STRIPE = "sk_live_example0000NOTREAL"
FAKE_GOOGLE = "AIzaSyEXAMPLE0000NOTREAL0000placeholder00"
FAKE_HF = "hf_EXAMPLE0000NOTREAL0000"
FAKE_ANTHROPIC = "sk-ant-example0000NOTREAL0000placeholder"
FAKE_JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJleGFtcGxlIn0.EXAMPLE0000notREAL0000signature"


def git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True)


def write_files(repo: Path, files: dict[str, str | bytes]) -> None:
    for relative, content in files.items():
        path = repo / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")


@pytest.fixture
def make_repo(tmp_path: Path):
    """Create a temp git repo with an optional committed baseline."""

    def _make(files: dict[str, str | bytes] | None = None, *, commit: bool = True) -> Path:
        repo = tmp_path / "repo"
        repo.mkdir()
        git(repo, "init", "-q", "-b", "main")
        git(repo, "config", "user.name", "Test")
        git(repo, "config", "user.email", "test@example.invalid")
        git(repo, "config", "commit.gpgsign", "false")
        if files:
            write_files(repo, files)
            if commit:
                git(repo, "add", "-A")
                git(repo, "commit", "-q", "-m", "baseline")
        return repo

    return _make


def scan_paths(repo: Path, paths: list[str], **config_kwargs: Any) -> Report:
    """Run collect_paths + build_report inside ``repo`` (paths relative to it)."""

    import os

    previous = Path.cwd()
    os.chdir(repo)
    try:
        from git_agent_guard.gitio import collect_paths

        changes = collect_paths(paths)
        cfg = GuardConfig(**config_kwargs)
        return build_report(mode="paths", ref=None, changes=changes, cfg=cfg, diff_available=False)
    finally:
        os.chdir(previous)


def scan_lines(
    lines: list[str],
    path: str = "src/example.py",
    **config_kwargs: Any,
) -> Report:
    """Build a synthetic added-lines change and run the report builder on it."""

    diff_available = bool(config_kwargs.pop("diff_available", False))
    change = Change(
        path=path, status="A", added_lines=list(enumerate(lines, start=1)), size=sum(len(x) for x in lines)
    )
    cfg = GuardConfig(**config_kwargs)
    return build_report(
        mode="staged" if diff_available else "paths",
        ref=None,
        changes=[change],
        cfg=cfg,
        diff_available=diff_available,
    )


def rule_ids(report: Report) -> list[str]:
    return [finding.rule_id for finding in report.findings]
